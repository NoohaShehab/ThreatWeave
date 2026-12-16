"""Tests for sliding-window deduplication, idempotency, concurrency, and forwarder checkpoints."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import fakeredis
import fakeredis.aioredis as fakeredis_async
import pytest

from app.modules.queue.ingestion import (
    _delete_dedup_if_owner,
    _refresh_dedup_ttl,
    build_dedup_key,
    submit_alert,
)
from app.modules.queue.store import InvestigationStore
from app.schemas.alerts import AlertSchema, Source, Target


class _FakeArqPool:
    def __init__(self) -> None:
        self.enqueued: list[tuple[str, tuple[Any, ...]]] = []
        self.fail = False

    async def enqueue_job(self, fn_name: str, *args: Any, **kwargs: Any) -> None:
        if self.fail:
            raise RuntimeError("ARQ unavailable")
        self.enqueued.append((fn_name, args))


class _StatefulRepo:
    """In-memory PostgreSQL stand-in mirroring PersistenceRepository semantics."""

    def __init__(self, *, fail_create: bool = False) -> None:
        self.fail_create = fail_create
        self.alerts: dict[str, dict[str, Any]] = {}
        self.investigations: dict[str, dict[str, Any]] = {}
        self.alert_to_inv: dict[str, str] = {}
        self.increment_calls: int = 0
        self.status_updates: list[tuple[str, str]] = []

    async def create_alert_with_investigation(
        self,
        alert: AlertSchema,
        *,
        investigation_id: str,
        dedup_key: str,
        created_at: datetime | None = None,
    ) -> str:
        if self.fail_create:
            raise RuntimeError("PostgreSQL transaction failed")
        now = created_at or datetime.now(timezone.utc)
        if alert.alert_id not in self.alerts:
            self.alerts[alert.alert_id] = {
                "alert_id": alert.alert_id,
                "duplicate_count": 1,
                "first_seen_at": now,
                "last_seen_at": now,
            }
        if alert.alert_id not in self.alert_to_inv:
            self.investigations[investigation_id] = {
                "investigation_id": investigation_id,
                "alert_id": alert.alert_id,
                "dedup_key": dedup_key,
                "status": "queued",
                "linked_alert_ids": [],
            }
            self.alert_to_inv[alert.alert_id] = investigation_id
        return self.alert_to_inv[alert.alert_id]

    async def increment_duplicate(
        self,
        investigation_id: str,
        alert_id: str,
        *,
        seen_at: datetime | None = None,
    ) -> int | None:
        self.increment_calls += 1
        inv = self.investigations.get(investigation_id)
        if inv is None:
            return None
        primary_id = inv["alert_id"]
        if alert_id == primary_id or alert_id in inv["linked_alert_ids"]:
            return self.alerts[primary_id]["duplicate_count"]
        now = seen_at or datetime.now(timezone.utc)
        inv["linked_alert_ids"].append(alert_id)
        self.alerts[primary_id]["duplicate_count"] += 1
        self.alerts[primary_id]["last_seen_at"] = now
        return self.alerts[primary_id]["duplicate_count"]

    async def update_investigation_status(
        self,
        investigation_id: str,
        status: str,
        *,
        error: str | None = None,
    ) -> None:
        self.status_updates.append((investigation_id, status))
        if investigation_id in self.investigations:
            self.investigations[investigation_id]["status"] = status


def _make_alert(
    alert_id: str,
    *,
    alert_type: str = "w_03",
    source_ip: str = "192.168.100.128",
    target_asset: str = "web-server",
    kibana_alert_doc_id: str | None = None,
    es_doc_id: str | None = None,
) -> AlertSchema:
    details: dict[str, Any] = {}
    if kibana_alert_doc_id is not None:
        details["matched_fields"] = {"kibana_alert_doc_id": kibana_alert_doc_id}
    evidence = [{"doc_id": es_doc_id}] if es_doc_id else []
    return AlertSchema(
        alert_id=alert_id,
        rule_id="W-03" if alert_type == "w_03" else "7745c2ea",
        rule_type="custom" if alert_type == "w_03" else "sigma",
        alert_type=alert_type,
        severity="high",
        timestamp=datetime.now(timezone.utc),
        source=Source(ip=source_ip),
        target=Target(asset=target_asset),
        evidence=evidence,
        details=details,
    )


def _new_redis() -> fakeredis_async.FakeRedis:
    server = fakeredis.FakeServer()
    return fakeredis_async.FakeRedis(server=server, decode_responses=True)


def test_1_and_2_first_alert_creates_and_second_merges() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo()
        try:
            r1 = await submit_alert(
                _make_alert("cst-1", kibana_alert_doc_id="kb-1"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            r2 = await submit_alert(
                _make_alert("cst-2", kibana_alert_doc_id="kb-2"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            assert r1.status == "queued"
            assert r1.deduplicated is False
            assert r2.status == "deduplicated"
            assert r2.deduplicated is True
            assert r2.investigation_id == r1.investigation_id
            assert repo.alerts["cst-1"]["duplicate_count"] == 2
            assert len(arq.enqueued) == 1
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_3_and_4_sliding_ttl_refreshes_and_merges_past_original_window() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo()
        try:
            a1 = _make_alert("cst-1", kibana_alert_doc_id="kb-1")
            dedup_key = build_dedup_key(a1)
            r1 = await submit_alert(
                a1, redis, arq, store, dedup_ttl_seconds=2, repository=repo
            )
            # Simulate 1.5s elapsed (0.5s left on original 2s fixed window)
            await redis.expire(dedup_key, 1)
            r2 = await submit_alert(
                _make_alert("cst-2", kibana_alert_doc_id="kb-2"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=2,
                repository=repo,
            )
            assert r2.investigation_id == r1.investigation_id
            # Sliding TTL must have been refreshed back to ~2s
            assert await redis.ttl(dedup_key) >= 2

            # Wait 1.1s: past the simulated 1s remaining of the original window,
            # but still inside the refreshed 2s sliding window.
            await asyncio.sleep(1.1)
            r3 = await submit_alert(
                _make_alert("cst-3", kibana_alert_doc_id="kb-3"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=2,
                repository=repo,
            )
            assert r3.status == "deduplicated"
            assert r3.investigation_id == r1.investigation_id
            assert repo.alerts["cst-1"]["duplicate_count"] == 3
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_5_alert_after_sliding_ttl_expires_creates_new_incident() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo()
        try:
            r1 = await submit_alert(
                _make_alert("cst-1", kibana_alert_doc_id="kb-1"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=1,
                repository=repo,
            )
            await asyncio.sleep(1.15)
            r2 = await submit_alert(
                _make_alert("cst-2", kibana_alert_doc_id="kb-2"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=1,
                repository=repo,
            )
            assert r2.status == "queued"
            assert r2.deduplicated is False
            assert r2.investigation_id != r1.investigation_id
            assert len(repo.investigations) == 2
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_6_and_11_same_es_alert_doc_and_retries_are_idempotent() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo()
        try:
            a1 = _make_alert("cst-1", kibana_alert_doc_id="kb-same-doc")
            dedup_key = build_dedup_key(a1)
            r1 = await submit_alert(
                a1, redis, arq, store, dedup_ttl_seconds=10, repository=repo
            )
            # Simulate partial TTL elapsed, then retry exact same ES alert doc
            await redis.expire(dedup_key, 3)
            r_retry = await submit_alert(
                _make_alert("cst-1", kibana_alert_doc_id="kb-same-doc"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=10,
                repository=repo,
            )
            assert r_retry.status == "deduplicated"
            assert r_retry.investigation_id == r1.investigation_id
            assert repo.alerts["cst-1"]["duplicate_count"] == 1
            assert repo.increment_calls == 0
            # Exact retry must NOT extend sliding TTL
            assert await redis.ttl(dedup_key) <= 3

            # Exact alert_id retry without kibana_alert_doc_id is also idempotent
            a_no_doc = _make_alert("cst-no-doc", source_ip="192.168.100.129")
            r_first = await submit_alert(
                a_no_doc, redis, arq, store, dedup_ttl_seconds=10, repository=repo
            )
            r_second = await submit_alert(
                a_no_doc, redis, arq, store, dedup_ttl_seconds=10, repository=repo
            )
            assert r_second.investigation_id == r_first.investigation_id
            assert repo.alerts["cst-no-doc"]["duplicate_count"] == 1
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_7_and_8_different_es_docs_count_and_alert_types_stay_separate() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo()
        try:
            w1 = await submit_alert(
                _make_alert("cst-1", alert_type="w_03", kibana_alert_doc_id="kb-w1"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            w2 = await submit_alert(
                _make_alert("cst-2", alert_type="w_03", kibana_alert_doc_id="kb-w2"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            s1 = await submit_alert(
                _make_alert("sig-1", alert_type="sig_w_03", kibana_alert_doc_id="kb-s1"),
                redis,
                arq,
                store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            assert w2.investigation_id == w1.investigation_id
            assert s1.investigation_id != w1.investigation_id
            assert s1.status == "queued"
            assert repo.alerts["cst-1"]["duplicate_count"] == 2
            assert repo.alerts["sig-1"]["duplicate_count"] == 1
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_9_concurrent_identical_submissions_create_single_incident() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo()
        try:
            alerts = [
                _make_alert("cst-same", kibana_alert_doc_id="kb-same")
                for _ in range(5)
            ]
            responses = await asyncio.gather(
                *(
                    submit_alert(
                        a, redis, arq, store, dedup_ttl_seconds=60, repository=repo
                    )
                    for a in alerts
                )
            )
            queued = [r for r in responses if not r.deduplicated]
            assert len(queued) == 1
            assert len(repo.investigations) == 1
            assert repo.alerts["cst-same"]["duplicate_count"] == 1
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_10_ownership_checked_ttl_refresh_and_delete_on_expiration_race() -> None:
    async def _run() -> None:
        redis = _new_redis()
        try:
            key = "tw:dedup:192.168.100.128:web-server:w_03"
            await redis.set(key, "INV-new-owner", ex=30)

            # Old owner must NOT refresh or delete new owner's key
            refreshed = await _refresh_dedup_ttl(redis, key, "INV-old-owner", 300)
            deleted = await _delete_dedup_if_owner(redis, key, "INV-old-owner")
            assert refreshed is False
            assert deleted is False
            assert await redis.get(key) == "INV-new-owner"

            # Actual owner CAN refresh and delete
            assert await _refresh_dedup_ttl(redis, key, "INV-new-owner", 120) is True
            assert await redis.ttl(key) > 30
            assert await _delete_dedup_if_owner(redis, key, "INV-new-owner") is True
            assert await redis.get(key) is None
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_12_failed_postgres_transaction_leaves_no_stale_redis_state() -> None:
    async def _run() -> None:
        redis = _new_redis()
        store = InvestigationStore(redis)
        arq = _FakeArqPool()
        repo = _StatefulRepo(fail_create=True)
        try:
            a1 = _make_alert("cst-pg-fail", kibana_alert_doc_id="kb-pg-fail")
            with pytest.raises(RuntimeError, match="PostgreSQL transaction failed"):
                await submit_alert(
                    a1, redis, arq, store, dedup_ttl_seconds=60, repository=repo
                )
            assert await redis.keys("tw:dedup:*") == []
            assert await redis.keys("tw:idem:es:*") == []
            assert arq.enqueued == []
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_forwarder_checkpoint_only_advances_on_success_and_tracks_same_ts_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rules_dir = Path(__file__).resolve().parents[2] / "rules"
    if str(rules_dir) not in sys.path:
        sys.path.insert(0, str(rules_dir))
    scripts_dir = rules_dir / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))

    spec = importlib.util.spec_from_file_location(
        "alert_forwarder", scripts_dir / "alert_forwarder.py"
    )
    assert spec is not None and spec.loader is not None
    fwd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fwd)

    hits = [
        {
            "_id": "kb-doc-1",
            "_index": ".alerts-security.alerts-default",
            "_source": {
                "@timestamp": "2026-12-16T21:04:36.306Z",
                "kibana.alert.rule.rule_id": "W-03",
                "kibana.alert.rule.tags": ["catalog:W-03", "ds:logs-webserver-default"],
                "kibana.alert.rule.name": "[W-03] LFI",
                "kibana.alert.severity": "high",
                "kibana.alert.ancestors": [{"id": "log-1", "index": "logs-webserver-default"}],
                "source": {"ip": "192.168.100.128"},
                "host": {"name": "web-server"},
            },
        },
        {
            "_id": "kb-doc-2",
            "_index": ".alerts-security.alerts-default",
            "_source": {
                "@timestamp": "2026-12-16T21:04:36.306Z",
                "kibana.alert.rule.rule_id": "W-03",
                "kibana.alert.rule.tags": ["catalog:W-03", "ds:logs-webserver-default"],
                "kibana.alert.rule.name": "[W-03] LFI",
                "kibana.alert.severity": "high",
                "kibana.alert.ancestors": [{"id": "log-2", "index": "logs-webserver-default"}],
                "source": {"ip": "192.168.100.128"},
                "host": {"name": "web-server"},
            },
        },
    ]

    class _FakeEsClient:
        def es(self, method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            return 200, {"hits": {"hits": hits}}

    state_file = str(tmp_path / "state.json")
    quar_file = str(tmp_path / "quar.jsonl")
    sent_file = str(tmp_path / "sent.jsonl")
    state = {
        "last_ts": "2026-12-16T21:04:00.000Z",
        "last_ts_ids": [],
        "seen_ids": [],
        "total_sent": 0,
        "total_quarantined": 0,
    }

    # First poll: kb-doc-1 succeeds, kb-doc-2 fails -> checkpoint must stop at kb-doc-1
    calls: list[str] = []

    def _post_flaky(url: str, payload: dict[str, Any], retries: int = 3) -> tuple[bool, str]:
        doc_id = payload["details"]["matched_fields"]["kibana_alert_doc_id"]
        calls.append(doc_id)
        if doc_id == "kb-doc-2":
            return False, "HTTP 503"
        return True, "HTTP 202"

    monkeypatch.setattr(fwd, "post_alert", _post_flaky)
    state = fwd.poll_once(_FakeEsClient(), "http://localhost/alerts", state_file, quar_file, sent_file, state)
    assert calls == ["kb-doc-1", "kb-doc-2"]
    assert state["total_sent"] == 1
    assert state["last_ts_ids"] == ["kb-doc-1"]

    # Second poll: kb-doc-1 is skipped via last_ts_ids, kb-doc-2 is retried and succeeds
    calls.clear()
    monkeypatch.setattr(fwd, "post_alert", lambda u, p, retries=3: (calls.append(p["details"]["matched_fields"]["kibana_alert_doc_id"]) or True, "HTTP 202"))
    state = fwd.poll_once(_FakeEsClient(), "http://localhost/alerts", state_file, quar_file, sent_file, state)
    assert calls == ["kb-doc-2"]
    assert state["total_sent"] == 2
    assert set(state["last_ts_ids"]) == {"kb-doc-1", "kb-doc-2"}
