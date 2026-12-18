import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from app.modules.queue import ingestion
from app.modules.queue.ingestion import DEDUP_KEY_PREFIX, SOURCE_IDEM_KEY_PREFIX, submit_alert
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.queue import InvestigationRecord


def _make_alert(alert_id: str = "Q-ALT-1", **overrides) -> AlertSchema:
    base = {
        "alert_id": alert_id,
        "rule_id": "RULE-Q-1",
        "rule_type": "web",
        "alert_type": "sqli_attempt",
        "severity": "high",
        "timestamp": datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
        "source": Source(ip="198.51.100.10"),
        "target": Target(ip="203.0.113.5", asset="web-01"),
        "evidence": [],
        "details": {},
    }
    base.update(overrides)
    return AlertSchema(**base)


def _make_record(inv_id: str, alert_ids: list[str], alert: AlertSchema) -> InvestigationRecord:
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    return InvestigationRecord(
        investigation_id=inv_id,
        dedup_key=f"{DEDUP_KEY_PREFIX}198.51.100.10:web-01:sqli_attempt",
        status="queued",
        alert_ids=alert_ids,
        primary_alert=alert,
        created_at=now,
        updated_at=now,
    )


class FakePipeline:
    def __init__(self, redis):
        self.redis = redis
        self._watched_key = None
        self._ops = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def watch(self, key):
        self._watched_key = key

    async def get(self, key):
        return self.redis.data.get(key)

    async def unwatch(self):
        self._watched_key = None

    def multi(self):
        self._ops = []

    def expire(self, key, ttl):
        self._ops.append(("expire", key, ttl))

    def delete(self, key):
        self._ops.append(("delete", key))

    async def execute(self):
        results = []
        for op in self._ops:
            if op[0] == "expire":
                results.append(op[1] in self.redis.data)
            elif op[0] == "delete":
                existed = op[1] in self.redis.data
                self.redis.data.pop(op[1], None)
                results.append(1 if existed else 0)
        return results


class FakeRedis:
    def __init__(self, initial: dict | None = None, set_sequence: list[bool] | None = None):
        self.data = dict(initial or {})
        self._set_sequence = list(set_sequence) if set_sequence is not None else None
        self.published = []

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, nx=False, ex=None):
        if nx:
            if self._set_sequence is not None:
                ok = self._set_sequence.pop(0)
                if ok:
                    self.data[key] = value
                return ok
            if key in self.data:
                return False
            self.data[key] = value
            return True
        self.data[key] = value
        return True

    def pipeline(self, transaction=True):
        return FakePipeline(self)


class FakeStore:
    def __init__(self, records: dict[str, InvestigationRecord] | None = None, fail_create: bool = False):
        self.records = dict(records or {})
        self.fail_create = fail_create
        self.status_updates = []

    async def get(self, inv_id: str):
        return self.records.get(inv_id)

    async def create(self, record: InvestigationRecord):
        if self.fail_create:
            raise RuntimeError("redis store create failed")
        self.records[record.investigation_id] = record

    async def append_alert(self, inv_id: str, alert_id: str):
        rec = self.records.get(inv_id)
        if rec is None:
            return None
        if alert_id not in rec.alert_ids:
            rec.alert_ids.append(alert_id)
        return rec

    async def update_status(self, inv_id: str, status: str, error: str | None = None):
        self.status_updates.append((inv_id, status, error))
        if inv_id in self.records:
            self.records[inv_id].status = status
            self.records[inv_id].error = error


# ---------------------------------------------------------------------------
# Test 9: submit_alert()
# ---------------------------------------------------------------------------


def test_submit_alert_new_alert_queues_and_sets_idem(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(details={"matched_fields": {"kibana_alert_doc_id": "es-doc-1"}})
    redis = FakeRedis()
    store = FakeStore()
    arq_pool = AsyncMock()

    res = asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))

    assert res.status == "queued"
    assert res.deduplicated is False
    assert res.linked_alert_ids == ["Q-ALT-1"]
    assert res.investigation_id in store.records
    assert redis.data[f"{SOURCE_IDEM_KEY_PREFIX}es-doc-1"] == res.investigation_id
    arq_pool.enqueue_job.assert_awaited_once()
    ingestion.publish_event.assert_awaited_once()


def test_submit_alert_idempotent_source_doc_id_short_circuits(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(details={"matched_fields": {"kibana_alert_doc_id": "es-doc-1"}})
    existing = _make_record("INV-EXISTING", ["Q-ALT-0"], alert)
    redis = FakeRedis(initial={f"{SOURCE_IDEM_KEY_PREFIX}es-doc-1": b"INV-EXISTING"})
    store = FakeStore(records={"INV-EXISTING": existing})
    arq_pool = AsyncMock()

    res = asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))

    assert res.status == "deduplicated"
    assert res.deduplicated is True
    assert res.investigation_id == "INV-EXISTING"
    assert res.linked_alert_ids == ["Q-ALT-0"]
    arq_pool.enqueue_job.assert_not_called()


def test_submit_alert_repository_reassigns_existing_investigation(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(details={"matched_fields": {"kibana_alert_doc_id": "es-doc-2"}})
    existing = _make_record("INV-PG-1", ["Q-ALT-0"], alert)
    redis = FakeRedis()
    store = FakeStore(records={"INV-PG-1": existing})
    arq_pool = AsyncMock()
    repo = AsyncMock()
    repo.create_alert_with_investigation = AsyncMock(return_value="INV-PG-1")

    res = asyncio.run(
        submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60, repository=repo)
    )

    assert res.status == "deduplicated"
    assert res.investigation_id == "INV-PG-1"
    assert redis.data[f"{SOURCE_IDEM_KEY_PREFIX}es-doc-2"] == "INV-PG-1"
    arq_pool.enqueue_job.assert_not_called()


def test_submit_alert_arq_failure_marks_failed_and_cleans_dedup_key(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert()
    redis = FakeRedis()
    store = FakeStore()
    arq_pool = AsyncMock()
    arq_pool.enqueue_job = AsyncMock(side_effect=RuntimeError("arq down"))
    repo = AsyncMock()
    repo.create_alert_with_investigation = AsyncMock(return_value=None)
    repo.update_investigation_status = AsyncMock()

    with pytest.raises(RuntimeError, match="arq down"):
        asyncio.run(
            submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60, repository=repo)
        )

    assert len(store.status_updates) == 1
    assert store.status_updates[0][1] == "failed"
    repo.update_investigation_status.assert_awaited_once()
    assert not any(k.startswith(DEDUP_KEY_PREFIX) for k in redis.data)


def test_submit_alert_store_create_failure_cleans_dedup_without_status_update(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert()
    redis = FakeRedis()
    store = FakeStore(fail_create=True)
    arq_pool = AsyncMock()

    with pytest.raises(RuntimeError, match="redis store create failed"):
        asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))

    assert store.status_updates == []
    assert not any(k.startswith(DEDUP_KEY_PREFIX) for k in redis.data)


def test_submit_alert_duplicate_burst_appends_and_publishes(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    first_alert = _make_alert(alert_id="Q-ALT-1")
    second_alert = _make_alert(
        alert_id="Q-ALT-2",
        details={"matched_fields": {"kibana_alert_doc_id": "es-doc-dup"}},
    )
    dedup_key = f"{DEDUP_KEY_PREFIX}198.51.100.10:web-01:sqli_attempt"
    existing = _make_record("INV-ACTIVE", ["Q-ALT-1"], first_alert)
    redis = FakeRedis(initial={dedup_key: b"INV-ACTIVE"})
    store = FakeStore(records={"INV-ACTIVE": existing})
    arq_pool = AsyncMock()
    repo = AsyncMock()
    repo.increment_duplicate = AsyncMock(return_value=2)

    res = asyncio.run(
        submit_alert(second_alert, redis, arq_pool, store, dedup_ttl_seconds=60, repository=repo)
    )

    assert res.status == "deduplicated"
    assert res.deduplicated is True
    assert res.investigation_id == "INV-ACTIVE"
    assert res.linked_alert_ids == ["Q-ALT-1", "Q-ALT-2"]
    assert redis.data[f"{SOURCE_IDEM_KEY_PREFIX}es-doc-dup"] == "INV-ACTIVE"
    arq_pool.enqueue_job.assert_not_called()
    ingestion.publish_event.assert_awaited_once()


def test_submit_alert_duplicate_same_alert_id_returns_early(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(
        alert_id="Q-ALT-1",
        details={"matched_fields": {"kibana_alert_doc_id": "es-doc-same"}},
    )
    dedup_key = f"{DEDUP_KEY_PREFIX}198.51.100.10:web-01:sqli_attempt"
    existing = _make_record("INV-ACTIVE", ["Q-ALT-1"], alert)
    redis = FakeRedis(initial={dedup_key: "INV-ACTIVE"})
    store = FakeStore(records={"INV-ACTIVE": existing})
    arq_pool = AsyncMock()

    res = asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))

    assert res.status == "deduplicated"
    assert res.linked_alert_ids == ["Q-ALT-1"]
    assert redis.data[f"{SOURCE_IDEM_KEY_PREFIX}es-doc-same"] == "INV-ACTIVE"
    ingestion.publish_event.assert_not_called()


def test_submit_alert_dedup_race_exhausts_retries_raises_runtime_error(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert()
    # Both NX attempts fail, and redis.get(dedup_key) returns None each time.
    redis = FakeRedis(set_sequence=[False, False])
    store = FakeStore()
    arq_pool = AsyncMock()

    with pytest.raises(RuntimeError, match="Failed to resolve deduplication state"):
        asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))


def test_submit_alert_without_idem_key_and_without_repository_paths(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert1 = _make_alert(alert_id="Q-NOIDEM-1")
    alert2 = _make_alert(alert_id="Q-NOIDEM-2")
    redis = FakeRedis()
    store = FakeStore()
    arq_pool = AsyncMock()

    # Uses default TTL from get_settings() and idem_key=None
    res1 = asyncio.run(submit_alert(alert1, redis, arq_pool, store))
    assert res1.status == "queued"

    # Duplicate same alert_id with idem_key=None
    res_same = asyncio.run(submit_alert(alert1, redis, arq_pool, store, dedup_ttl_seconds=60))
    assert res_same.status == "deduplicated"
    assert res_same.linked_alert_ids == ["Q-NOIDEM-1"]

    # Duplicate burst with repository=None and idem_key=None
    res_dup = asyncio.run(submit_alert(alert2, redis, arq_pool, store, dedup_ttl_seconds=60))
    assert res_dup.status == "deduplicated"
    assert res_dup.linked_alert_ids == ["Q-NOIDEM-1", "Q-NOIDEM-2"]


def test_submit_alert_repository_reassignment_without_idem_key(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(alert_id="Q-REASSIGN-NOIDEM")
    existing = _make_record("INV-PG-2", ["Q-OLD"], alert)
    redis = FakeRedis()
    store = FakeStore(records={"INV-PG-2": existing})
    arq_pool = AsyncMock()
    repo = AsyncMock()
    repo.create_alert_with_investigation = AsyncMock(return_value="INV-PG-2")

    res = asyncio.run(
        submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60, repository=repo)
    )

    assert res.status == "deduplicated"
    assert res.investigation_id == "INV-PG-2"


def test_submit_alert_idem_hit_when_store_record_missing(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(
        alert_id="Q-IDEM-MISS",
        details={"matched_fields": {"kibana_alert_doc_id": "es-doc-missing"}},
    )
    redis = FakeRedis(initial={f"{SOURCE_IDEM_KEY_PREFIX}es-doc-missing": "INV-GONE"})
    store = FakeStore(records={})
    arq_pool = AsyncMock()

    res = asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))

    assert res.status == "deduplicated"
    assert res.investigation_id == "INV-GONE"
    assert res.linked_alert_ids == ["Q-IDEM-MISS"]
    arq_pool.enqueue_job.assert_not_called()


def test_submit_alert_dedup_race_succeeds_on_second_attempt(monkeypatch):
    monkeypatch.setattr(ingestion, "publish_event", AsyncMock())
    alert = _make_alert(alert_id="Q-RACE-OK")
    redis = FakeRedis(set_sequence=[False, True])
    store = FakeStore()
    arq_pool = AsyncMock()

    res = asyncio.run(submit_alert(alert, redis, arq_pool, store, dedup_ttl_seconds=60))

    assert res.status == "queued"
    assert res.deduplicated is False
    arq_pool.enqueue_job.assert_awaited_once()
