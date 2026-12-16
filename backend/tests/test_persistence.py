"""Durable persistence tests: SQL shape, ingestion dual-write, worker writes."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

import fakeredis.aioredis as fakeredis_async
import pytest

from app.modules.persistence.repository import PersistenceRepository
from app.modules.queue.ingestion import submit_alert
from app.modules.queue.store import InvestigationStore
from tests.fakes import FakeArqPool, FakePersistenceRepository, make_alert


class RecordingTransaction:
    def __init__(self, connection: "RecordingConnection") -> None:
        self._connection = connection

    async def __aenter__(self) -> "RecordingConnection":
        self._connection.transactions.append("begin")
        return self._connection

    async def __aexit__(self, exc_type, *args: object) -> bool:
        self._connection.transactions.append(
            "rollback" if exc_type else "commit"
        )
        return False


class RecordingConnection:
    """Records SQL and returns canned values for repository calls."""

    def __init__(
        self,
        *,
        fetchval: Any = None,
        fetchrow: Any = None,
        fetch: Any = None,
    ) -> None:
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.transactions: list[str] = []
        self._fetchval = fetchval
        self._fetchrow = fetchrow
        self._fetch = fetch or []

    async def execute(self, query: str, *args: Any) -> str:
        self.statements.append((query, args))
        return "INSERT 0 1"

    async def fetchval(self, query: str, *args: Any) -> Any:
        self.statements.append((query, args))
        return self._fetchval

    async def fetchrow(self, query: str, *args: Any) -> Any:
        self.statements.append((query, args))
        return self._fetchrow

    async def fetch(self, query: str, *args: Any) -> Any:
        self.statements.append((query, args))
        return self._fetch

    def transaction(self) -> RecordingTransaction:
        return RecordingTransaction(self)


class RecordingAcquire:
    def __init__(self, connection: RecordingConnection) -> None:
        self._connection = connection

    async def __aenter__(self) -> RecordingConnection:
        return self._connection

    async def __aexit__(self, *args: object) -> None:
        return None


class RecordingPool:
    def __init__(self, connection: RecordingConnection) -> None:
        self.connection = connection

    def acquire(self) -> RecordingAcquire:
        return RecordingAcquire(self.connection)


def _run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------- SQL shape


def test_create_alert_inserts_alert_and_queued_investigation() -> None:
    connection = RecordingConnection()
    repository = PersistenceRepository(RecordingPool(connection))
    alert = make_alert("ALT-1")

    owner = _run(
        repository.create_alert_with_investigation(
            alert,
            investigation_id="INV-1",
            dedup_key="dedup-1",
            created_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
        )
    )

    assert connection.transactions == ["begin", "commit"]
    assert len(connection.statements) == 3
    alert_sql, alert_args = connection.statements[0]
    investigation_sql, investigation_args = connection.statements[1]
    lookup_sql, lookup_args = connection.statements[2]

    assert "INSERT INTO alerts" in alert_sql
    assert alert_args[0] == "ALT-1"
    assert "INSERT INTO investigations" in investigation_sql
    assert "'queued'" in investigation_sql
    assert investigation_args[0] == "INV-1"
    assert investigation_args[1] == "ALT-1"
    assert "SELECT investigation_id FROM investigations" in lookup_sql
    assert lookup_args[0] == "ALT-1"
    assert owner == "INV-1"


def test_create_alert_reuses_existing_investigation_for_same_identity() -> None:
    connection = RecordingConnection(fetchval="INV-existing")
    repository = PersistenceRepository(RecordingPool(connection))

    owner = _run(
        repository.create_alert_with_investigation(
            make_alert("ALT-1"),
            investigation_id="INV-new",
            dedup_key="dedup-2",
        )
    )

    assert owner == "INV-existing"
    insert_sql = connection.statements[1][0]
    assert "ON CONFLICT DO NOTHING" in insert_sql


def test_increment_duplicate_is_atomic_and_appends_link() -> None:
    connection = RecordingConnection(fetchval=4)
    repository = PersistenceRepository(RecordingPool(connection))

    count = _run(repository.increment_duplicate("INV-1", "ALT-dup-3"))

    assert count == 4
    update_sql, update_args = connection.statements[0]
    link_sql, link_args = connection.statements[1]
    assert "duplicate_count = duplicate_count + 1" in update_sql
    assert "RETURNING duplicate_count" in update_sql
    assert update_args[0] == "INV-1"
    assert "array_append(linked_alert_ids" in link_sql
    assert "ANY(linked_alert_ids)" in link_sql
    assert link_args[1] == "ALT-dup-3"


def test_terminal_status_sets_completed_at() -> None:
    connection = RecordingConnection()
    repository = PersistenceRepository(RecordingPool(connection))

    _run(repository.update_investigation_status("INV-1", "completed"))

    sql, args = connection.statements[0]
    assert "completed_at = CASE WHEN $4" in sql
    assert args[1] == "completed"
    assert args[3] is True


def test_non_terminal_status_leaves_completed_at_alone() -> None:
    connection = RecordingConnection()
    repository = PersistenceRepository(RecordingPool(connection))

    _run(repository.update_investigation_status("INV-1", "running"))

    sql, args = connection.statements[0]
    assert args[1] == "running"
    assert args[3] is False


def test_finish_investigation_writes_status_and_report_in_one_transaction() -> None:
    connection = RecordingConnection()
    repository = PersistenceRepository(RecordingPool(connection))

    _run(
        repository.finish_investigation(
            "INV-1",
            "failed",
            {"status": "failed", "error": "boom"},
            error="boom",
        )
    )

    assert connection.transactions == ["begin", "commit"]
    assert len(connection.statements) == 2
    status_sql, status_args = connection.statements[0]
    report_sql, report_args = connection.statements[1]
    assert "UPDATE investigations SET status" in status_sql
    assert status_args[1] == "failed"
    assert status_args[4] == "boom"
    assert "INSERT INTO reports" in report_sql
    assert report_args[1] == "failed"


def test_report_upsert_is_idempotent() -> None:
    connection = RecordingConnection()
    repository = PersistenceRepository(RecordingPool(connection))

    _run(
        repository.upsert_report(
            "INV-1",
            "completed",
            {
                "results": [{"summary": "ok", "confidence": 0.8}],
                "outcomes": [],
                "llm_events": [],
            },
        )
    )
    _run(
        repository.upsert_report(
            "INV-1",
            "completed",
            {
                "results": [{"summary": "ok", "confidence": 0.8}],
                "outcomes": [],
                "llm_events": [],
            },
        )
    )

    sql, args = connection.statements[0]
    assert "ON CONFLICT (investigation_id) DO UPDATE" in sql
    assert len(connection.statements) == 2
    assert args[0] == "INV-1"
    assert args[1] == "completed"
    assert json.loads(args[2])[0]["summary"] == "ok"
    assert args[5] == 0.8


# ------------------------------------------------------- ingestion dual write


def _ingest(alert, store, repo, arq_pool):
    redis = fakeredis_async.FakeRedis(decode_responses=True)

    async def _run_flow():
        try:
            return await submit_alert(
                alert=alert,
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
        finally:
            await redis.aclose()

    return _run(_run_flow())


def test_new_alert_writes_alert_and_investigation() -> None:
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    store = InvestigationStore(redis)
    repo = FakePersistenceRepository(duplicate_count=1)
    arq_pool = FakeArqPool()

    async def _run_flow():
        try:
            return await submit_alert(
                alert=make_alert("ALT-new"),
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
        finally:
            await redis.aclose()

    response = _run(_run_flow())

    assert response.status == "queued"
    assert repo.call_names() == ["create_alert_with_investigation"]
    _, args, kwargs = repo.calls[0]
    assert args[0].alert_id == "ALT-new"
    assert kwargs["investigation_id"] == response.investigation_id
    assert "dedup_key" in kwargs


def test_duplicate_identity_reuses_existing_investigation() -> None:
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    store = InvestigationStore(redis)
    repo = FakePersistenceRepository(duplicate_count=1)
    arq_pool = FakeArqPool()

    async def reuse(*args, **kwargs):
        repo._record("create_alert_with_investigation", *args, **kwargs)
        return "INV-existing"

    repo.create_alert_with_investigation = reuse  # type: ignore[assignment]

    async def _run_flow():
        try:
            return await submit_alert(
                alert=make_alert("ALT-identity"),
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
        finally:
            await redis.aclose()

    response = _run(_run_flow())

    assert response.investigation_id == "INV-existing"
    assert response.status == "deduplicated"
    assert arq_pool.enqueued == []


def test_duplicate_only_increments_existing_alert() -> None:
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    store = InvestigationStore(redis)
    repo = FakePersistenceRepository(duplicate_count=2)
    arq_pool = FakeArqPool()

    async def _run_flow():
        try:
            first = await submit_alert(
                alert=make_alert("ALT-dup-1"),
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            second = await submit_alert(
                alert=make_alert("ALT-dup-2"),
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            return first, second
        finally:
            await redis.aclose()

    first, second = _run(_run_flow())

    assert second.investigation_id == first.investigation_id
    assert second.status == "deduplicated"
    assert repo.call_names() == [
        "create_alert_with_investigation",
        "increment_duplicate",
    ]
    _, args, _ = repo.calls[1]
    assert args[0] == first.investigation_id
    assert args[1] == "ALT-dup-2"


def test_enqueue_failure_rolls_back_dedup_key() -> None:
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    store = InvestigationStore(redis)
    repo = FakePersistenceRepository()
    arq_pool = FakeArqPool()
    arq_pool.fail = True

    async def _run_flow():
        try:
            with pytest.raises(RuntimeError):
                await submit_alert(
                    alert=make_alert("ALT-fail"),
                    redis=redis,
                    arq_pool=arq_pool,
                    store=store,
                    dedup_ttl_seconds=60,
                    repository=repo,
                )
            keys = await redis.keys("tw:dedup:*")
            return keys
        finally:
            await redis.aclose()

    keys = _run(_run_flow())

    assert keys == []
    assert "update_investigation_status" in repo.call_names()


def test_duplicate_persist_failure_keeps_ingestion_alive() -> None:
    redis = fakeredis_async.FakeRedis(decode_responses=True)
    store = InvestigationStore(redis)
    repo = FakePersistenceRepository()

    async def boom(*args, **kwargs):
        repo._record("increment_duplicate_failed")
        raise RuntimeError("postgres down")

    repo.increment_duplicate = boom  # type: ignore[assignment]
    arq_pool = FakeArqPool()

    async def _run_flow():
        try:
            await submit_alert(
                alert=make_alert("ALT-dup-a"),
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
            return await submit_alert(
                alert=make_alert("ALT-dup-b"),
                redis=redis,
                arq_pool=arq_pool,
                store=store,
                dedup_ttl_seconds=60,
                repository=repo,
            )
        finally:
            await redis.aclose()

    response = _run(_run_flow())

    assert response.status == "deduplicated"
    assert "increment_duplicate_failed" in repo.call_names()


# ------------------------------------------------------------ worker writes


def _worker_record(alert):
    now = datetime.now(timezone.utc)
    return {
        "investigation_id": "INV-worker-1",
        "dedup_key": "dedup-worker-1",
        "status": "queued",
        "alert_ids": [alert.alert_id],
        "primary_alert": alert.model_dump(mode="json"),
        "progress": [],
        "report": None,
        "error": None,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
        "completed_at": None,
    }


def test_worker_persists_running_then_terminal_report() -> None:
    from app.modules.queue.worker import run_investigation_job
    from app.schemas.queue import InvestigationRecord

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        store = InvestigationStore(redis)
        alert = make_alert("ALT-worker-1")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        await store.create(record)
        repo = FakePersistenceRepository()

        async def fake_runner(_alert, _progress):
            return {
                "status": "completed",
                "results": [{"summary": "done", "confidence": 0.9}],
                "outcomes": [],
                "llm_events": [],
            }

        ctx = {
            "redis": redis,
            "store": store,
            "persistence_repository": repo,
            "orchestrator_runner": fake_runner,
            "max_jobs": 2,
        }
        try:
            return await run_investigation_job(
                ctx,
                "INV-worker-1",
                alert.model_dump(mode="json"),
            ), repo
        finally:
            await redis.aclose()

    result, repo = _run(_run_flow())

    assert result["status"] == "completed"
    names = repo.call_names()
    assert names[0] == "update_investigation_status"
    assert repo.calls[0][1][1] == "running"
    assert "finish_investigation" in names
    statuses = [
        call[1][1]
        for call in repo.calls
        if call[0] == "update_investigation_status"
    ]
    assert statuses == ["running"]
    finish_calls = [call for call in repo.calls if call[0] == "finish_investigation"]
    assert len(finish_calls) == 1
    assert finish_calls[0][1][1] == "completed"


def _orch_result_for_worker(alert) -> Any:
    from app.modules.orchestration.models import OrchestratorResult
    from app.schemas.investigations import InvestigationResultSchema

    return OrchestratorResult(
        alert_id=alert.alert_id,
        status="COMPLETED",
        results=[
            InvestigationResultSchema(
                result_id="RES-worker-1",
                alert_id=alert.alert_id,
                agent_id="WEB",
                status="COMPLETED",
                findings=["observed"],
                evidence=[{"event_id": "EV-1"}],
                confidence=0.9,
                recommended_actions=[],
                details={},
            )
        ],
        outcomes=[],
        rounds_executed=1,
        current_round=0,
        stopped_at_stage="completed",
    )


def test_default_worker_persists_orchestrator_before_correlator() -> None:
    """Default (no injected runner) worker path: Orchestrator -> persist -> Correlator."""
    from unittest.mock import patch

    from app.modules.correlation.schemas.reports import CorrelationResult
    from app.modules.queue.worker import run_investigation_job
    from app.schemas.queue import InvestigationRecord

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        store = InvestigationStore(redis)
        alert = make_alert("ALT-worker-default")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        await store.create(record)
        repo = FakePersistenceRepository()
        order: list[str] = []

        orig_upsert = repo.upsert_report

        async def recording_upsert(inv_id, status, report):
            order.append("upsert_report")
            return await orig_upsert(inv_id, status, report)

        repo.upsert_report = recording_upsert  # type: ignore[method-assign]
        orch_result = _orch_result_for_worker(alert)

        async def fake_ainvestigate(_alert, _deps=None, on_progress=None):
            order.append("orchestrate")
            return orch_result

        async def fake_acorrelate(_output, _deps=None, alert=None, ingestion_time=None):
            order.append("correlate")
            assert "upsert_report" in repo.call_names()
            return CorrelationResult(
                correlation_run_id="CORR-worker-1",
                alert_id=alert.alert_id,
                status="COMPLETED",
                created_incident_ids=["INC-0001"],
            )

        ctx = {
            "redis": redis,
            "store": store,
            "persistence_repository": repo,
            "correlator_dependencies": object(),
            "max_jobs": 2,
        }
        try:
            with (
                patch(
                    "app.modules.orchestration.graph.ainvestigate_alert",
                    side_effect=fake_ainvestigate,
                ),
                patch(
                    "app.modules.correlation.agent.acorrelate_orchestrator_output",
                    side_effect=fake_acorrelate,
                ),
            ):
                outcome = await run_investigation_job(
                    ctx,
                    "INV-worker-1",
                    alert.model_dump(mode="json"),
                )
            stored = await store.get("INV-worker-1")
            return outcome, repo, order, stored
        finally:
            await redis.aclose()

    outcome, repo, order, stored = _run(_run_flow())

    assert outcome["status"] == "completed"
    assert outcome["orchestrator_status"] == "completed"
    assert outcome["correlation_status"] == "completed"
    assert outcome["correlation_result"]["created_incident_ids"] == ["INC-0001"]
    assert order.index("orchestrate") < order.index("upsert_report") < order.index("correlate")
    finish_calls = [c for c in repo.calls if c[0] == "finish_investigation"]
    assert len(finish_calls) == 1
    assert finish_calls[0][1][1] == "completed"
    assert finish_calls[0][1][2]["results"]
    assert stored is not None and stored.status == "completed"


def test_default_worker_correlator_failure_is_partial_not_success() -> None:
    """Orchestrator persisted, Correlator raises -> partial job, investigation retained."""
    from unittest.mock import patch

    from app.modules.queue.worker import run_investigation_job
    from app.schemas.queue import InvestigationRecord

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        store = InvestigationStore(redis)
        alert = make_alert("ALT-worker-corr-fail")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        await store.create(record)
        repo = FakePersistenceRepository()
        orch_result = _orch_result_for_worker(alert)

        async def fake_ainvestigate(_alert, _deps=None, on_progress=None):
            return orch_result

        async def fake_acorrelate(_output, _deps=None, alert=None, ingestion_time=None):
            raise RuntimeError("correlator boom")

        ctx = {
            "redis": redis,
            "store": store,
            "persistence_repository": repo,
            "correlator_dependencies": object(),
            "max_jobs": 2,
        }
        try:
            with (
                patch(
                    "app.modules.orchestration.graph.ainvestigate_alert",
                    side_effect=fake_ainvestigate,
                ),
                patch(
                    "app.modules.correlation.agent.acorrelate_orchestrator_output",
                    side_effect=fake_acorrelate,
                ),
            ):
                outcome = await run_investigation_job(
                    ctx,
                    "INV-worker-1",
                    alert.model_dump(mode="json"),
                )
            stored = await store.get("INV-worker-1")
            return outcome, repo, stored
        finally:
            await redis.aclose()

    outcome, repo, stored = _run(_run_flow())

    assert outcome["status"] == "partial"
    assert outcome["orchestrator_status"] == "completed"
    assert outcome["correlation_status"] == "failed"
    assert stored is not None and stored.status == "partial"
    finish_calls = [c for c in repo.calls if c[0] == "finish_investigation"]
    assert finish_calls and finish_calls[-1][1][1] == "partial"


def test_worker_persistence_failure_is_not_reported_success() -> None:
    """finish_investigation raising must fail the job, never report completed."""
    from app.modules.queue.worker import run_investigation_job
    from app.schemas.queue import InvestigationRecord

    class _FailingRepo(FakePersistenceRepository):
        async def finish_investigation(self, investigation_id, status, report, **kwargs):
            raise RuntimeError("db down")

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        store = InvestigationStore(redis)
        alert = make_alert("ALT-worker-db-fail")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        await store.create(record)
        repo = _FailingRepo()

        async def fake_runner(_alert, _progress):
            return {"status": "completed", "results": [], "outcomes": [], "llm_events": []}

        ctx = {
            "redis": redis,
            "store": store,
            "persistence_repository": repo,
            "orchestrator_runner": fake_runner,
            "max_jobs": 2,
        }
        try:
            outcome = await run_investigation_job(
                ctx,
                "INV-worker-1",
                alert.model_dump(mode="json"),
            )
            stored = await store.get("INV-worker-1")
            return outcome, stored
        finally:
            await redis.aclose()

    outcome, stored = _run(_run_flow())

    assert outcome["status"] == "failed"
    assert stored is not None and stored.status == "failed"


def test_production_rejects_custom_orchestrator_runner_override() -> None:
    """APP_ENV=production: custom runners cannot bypass the Correlator."""
    from types import SimpleNamespace

    from app.modules.queue import worker as worker_mod

    async def _custom(_alert, _progress):
        return {"status": "completed"}

    original = worker_mod.get_settings
    worker_mod.get_settings = lambda: SimpleNamespace(  # type: ignore[assignment]
        is_production=True, durable_enabled=True
    )
    try:
        with pytest.raises(RuntimeError, match="integrated"):
            worker_mod.set_orchestrator_runner(_custom)
    finally:
        worker_mod.get_settings = original  # type: ignore[assignment]


def test_production_job_cannot_bypass_correlator_with_custom_runner() -> None:
    """Ctx-injected Orchestrator-only runner fails closed in production."""
    from types import SimpleNamespace

    from app.modules.queue import worker as worker_mod
    from app.modules.queue.worker import run_investigation_job
    from app.schemas.queue import InvestigationRecord

    invoked: list[str] = []

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        store = InvestigationStore(redis)
        alert = make_alert("ALT-worker-prod-bypass")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        await store.create(record)
        repo = FakePersistenceRepository()

        async def custom_runner(_alert, _progress):
            invoked.append("called")
            return {"status": "completed", "results": [], "outcomes": [], "llm_events": []}

        ctx = {
            "redis": redis,
            "store": store,
            "persistence_repository": repo,
            "orchestrator_runner": custom_runner,
            "max_jobs": 2,
        }
        original = worker_mod.get_settings
        worker_mod.get_settings = lambda: SimpleNamespace(  # type: ignore[assignment]
            is_production=True, durable_enabled=True, arq_max_jobs=2
        )
        try:
            outcome = await run_investigation_job(
                ctx,
                "INV-worker-1",
                alert.model_dump(mode="json"),
            )
        finally:
            worker_mod.get_settings = original  # type: ignore[assignment]
            await redis.aclose()
        return outcome

    outcome = _run(_run_flow())

    assert outcome["status"] == "failed"
    assert invoked == []


def _stuck_ctx(repo, redis, investigation_id: str) -> dict[str, Any]:
    return {
        "persistence_repository": repo,
        "redis": redis,
        "job_id": investigation_id,
    }


def test_on_job_end_fails_stuck_investigation() -> None:
    from app.modules.queue.worker import on_job_end
    from app.schemas.queue import InvestigationRecord

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        alert = make_alert("ALT-stuck")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        repo = FakePersistenceRepository(investigations=[record], status="running")
        try:
            await on_job_end(_stuck_ctx(repo, redis, "INV-worker-1"))
        finally:
            await redis.aclose()
        return repo

    repo = _run(_run_flow())

    names = repo.call_names()
    assert names[0] == "get_investigation_status"
    finish_calls = [
        call for call in repo.calls if call[0] == "finish_investigation"
    ]
    assert len(finish_calls) == 1
    _, finish_args, finish_kwargs = finish_calls[0]
    assert finish_args[1] == "failed"
    assert "timed out or cancelled" in finish_kwargs["error"]
    assert "timed out or cancelled" in finish_args[2]["error"]


def test_on_job_end_skips_terminal_investigation() -> None:
    from app.modules.queue.worker import on_job_end
    from app.schemas.queue import InvestigationRecord

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        alert = make_alert("ALT-done")
        record = InvestigationRecord.model_validate(_worker_record(alert))
        repo = FakePersistenceRepository(
            investigations=[record], status="completed"
        )
        try:
            await on_job_end(_stuck_ctx(repo, redis, "INV-worker-1"))
        finally:
            await redis.aclose()
        return repo

    repo = _run(_run_flow())

    assert repo.call_names() == ["get_investigation_status"]


def test_on_job_end_ignores_unconfigured_and_unknown_jobs() -> None:
    from app.modules.queue.worker import on_job_end

    async def _run_flow():
        redis = fakeredis_async.FakeRedis(decode_responses=True)
        try:
            await on_job_end({"persistence_repository": None, "job_id": "INV-x"})
            repo = FakePersistenceRepository()
            await on_job_end({"persistence_repository": repo, "job_id": None})
        finally:
            await redis.aclose()
        return repo

    repo = _run(_run_flow())

    assert repo.call_names() == []
