"""Tests for async alert ingestion, Redis deduplication, ARQ worker, and SSE streaming."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

import fakeredis
import fakeredis.aioredis as fakeredis_async
import httpx
import pytest

from app.core.config import get_settings, load_settings
from app.core.redis import (
    ACTIVE_WORKERS_KEY,
    ARQ_QUEUE_KEY,
    get_active_workers,
    get_arq_pool,
    get_queued_jobs_count,
    get_redis,
)
from app.main import app
from app.modules.auth.dependencies import get_current_user
from app.modules.orchestration.graph import run_orchestrator_and_correlate
from app.modules.queue.events import (
    format_sse_event,
    iter_sse_events,
    publish_event,
)
from app.modules.queue.ingestion import build_dedup_key, submit_alert
from app.modules.queue.store import InvestigationStore
from app.modules.queue.worker import (
    get_orchestrator_runner,
    run_investigation_job,
    set_orchestrator_runner,
)
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.auth import UserView


def _api_user() -> UserView:
    """Signed-in principal used to exercise session-gated routes."""

    return UserView(
        id="00000000-0000-0000-0000-000000000001",
        username="test-admin",
        full_name="Test Admin",
        role="admin",
        status="active",
        created_at=datetime.now(timezone.utc),
    )


class FakeArqPool:
    """In-memory stand-in for arq.connections.ArqRedis that records jobs and updates arq:queue."""

    def __init__(self, redis) -> None:
        self.redis = redis
        self.enqueued: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    async def enqueue_job(
        self,
        function_name: str,
        *args: Any,
        **kwargs: Any,
    ) -> dict[str, Any]:
        job_id = kwargs.get("_job_id") or f"job-{len(self.enqueued) + 1}"
        self.enqueued.append((function_name, args, kwargs))
        await self.redis.zadd(ARQ_QUEUE_KEY, {job_id: float(len(self.enqueued))})
        return {"job_id": job_id, "function": function_name}


def _make_alert(
    alert_id: str = "ALT-001",
    *,
    source_ip: str = "203.0.113.50",
    target_ip: str | None = "10.0.0.10",
    target_asset: str | None = "linux-server-01",
    alert_type: str = "ssh_brute_force",
    severity: str = "high",
) -> AlertSchema:
    return AlertSchema(
        alert_id=alert_id,
        rule_id="RULE-SSH-001",
        rule_type="sigma",
        alert_type=alert_type,
        severity=severity,
        timestamp=datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc),
        source=Source(ip=source_ip),
        target=Target(ip=target_ip, asset=target_asset),
        evidence=["E1"],
        details={"failed_attempts": 10},
    )


async def _collect_pubsub_messages(pubsub, expected_count: int) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    for _ in range(expected_count * 4):
        msg = await pubsub.get_message(ignore_subscribe_messages=False, timeout=0.05)
        if msg is None:
            continue
        if msg.get("type") == "message":
            messages.append(json.loads(msg["data"]))
            if len(messages) >= expected_count:
                break
    return messages


def test_config_defaults_and_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "REDIS_URL",
        "ALERT_DEDUP_TTL_SECONDS",
        "ARQ_MAX_JOBS",
        "ARQ_JOB_TIMEOUT_SECONDS",
        "SSE_EVENTS_CHANNEL",
    ):
        monkeypatch.delenv(key, raising=False)

    defaults = load_settings()
    assert defaults.redis_url == "redis://localhost:6379/0"
    assert defaults.alert_dedup_ttl_seconds == 300
    assert defaults.arq_max_jobs == 2
    assert defaults.arq_job_timeout_seconds == 120
    assert defaults.sse_events_channel == "tw:events:stream"

    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/3")
    monkeypatch.setenv("ALERT_DEDUP_TTL_SECONDS", "600")
    monkeypatch.setenv("ARQ_MAX_JOBS", "4")
    monkeypatch.setenv("ARQ_JOB_TIMEOUT_SECONDS", "180")
    monkeypatch.setenv("SSE_EVENTS_CHANNEL", "tw:events:custom")

    overridden = load_settings()
    assert overridden.redis_url == "redis://redis:6379/3"
    assert overridden.alert_dedup_ttl_seconds == 600
    assert overridden.arq_max_jobs == 4
    assert overridden.arq_job_timeout_seconds == 180
    assert overridden.sse_events_channel == "tw:events:custom"


def test_redis_telemetry_helpers() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        try:
            await redis.sadd(ACTIVE_WORKERS_KEY, "INV-bbb", "INV-aaa")
            await redis.zadd(ARQ_QUEUE_KEY, {"INV-ccc": 1.0, "INV-ddd": 2.0})

            worker_ids, count = await get_active_workers(redis)
            queued_count = await get_queued_jobs_count(redis)

            assert worker_ids == ["INV-aaa", "INV-bbb"]
            assert count == 2
            assert queued_count == 2
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_atomic_deduplication_burst_links_five_alerts_to_one_job() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        pubsub = redis.pubsub()
        channel = get_settings().sse_events_channel
        await pubsub.subscribe(channel)

        try:
            responses = []
            for idx in range(5):
                resp = await submit_alert(
                    _make_alert(alert_id=f"ALT-{idx + 1:03d}"),
                    redis,
                    arq_pool,
                    store,
                )
                responses.append(resp)

            assert responses[0].status == "queued"
            assert responses[0].deduplicated is False
            inv_id = responses[0].investigation_id
            assert inv_id.startswith("INV-")

            for idx, resp in enumerate(responses[1:], start=2):
                assert resp.status == "deduplicated"
                assert resp.deduplicated is True
                assert resp.investigation_id == inv_id
                assert resp.alert_id == f"ALT-{idx:03d}"

            assert len(arq_pool.enqueued) == 1
            assert arq_pool.enqueued[0][0] == "run_investigation_job"
            assert arq_pool.enqueued[0][1][0] == inv_id

            record = await store.get(inv_id)
            assert record is not None
            assert record.status == "queued"
            assert record.alert_ids == [
                "ALT-001",
                "ALT-002",
                "ALT-003",
                "ALT-004",
                "ALT-005",
            ]
            assert responses[-1].linked_alert_ids == record.alert_ids

            events = await _collect_pubsub_messages(pubsub, 5)
            assert [e["event"] for e in events] == [
                "investigation_queued",
                "alert_deduplicated",
                "alert_deduplicated",
                "alert_deduplicated",
                "alert_deduplicated",
            ]
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()
            await redis.aclose()

    asyncio.run(_run())


def test_concurrent_burst_deduplication_does_not_drop_alerts() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        try:
            alerts = [_make_alert(alert_id=f"CONC-{i}") for i in range(5)]
            responses = await asyncio.gather(
                *(submit_alert(a, redis, arq_pool, store) for a in alerts)
            )
            queued = [r for r in responses if not r.deduplicated]
            deduped = [r for r in responses if r.deduplicated]
            assert len(queued) == 1
            assert len(deduped) == 4
            assert len(arq_pool.enqueued) == 1

            record = await store.get(queued[0].investigation_id)
            assert record is not None
            assert set(record.alert_ids) == {f"CONC-{i}" for i in range(5)}
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_distinct_alerts_and_canonical_keys() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        try:
            a1 = _make_alert("A1", source_ip="203.0.113.50", target_asset="web-01", alert_type="sqli")
            a2 = _make_alert("A2", source_ip="203.0.113.51", target_asset="web-01", alert_type="sqli")
            a3 = _make_alert("A3", source_ip="203.0.113.50", target_asset="web-02", alert_type="sqli")
            a4 = _make_alert("A4", source_ip="203.0.113.50", target_asset="web-01", alert_type="xss")
            a5 = _make_alert("A5", source_ip="2001:0db8:0000:0000::1", target_asset=None, target_ip="10.0.0.20", alert_type="scan")
            a6 = _make_alert("A6", source_ip="2001:db8::1", target_asset="   ", target_ip="10.0.0.20", alert_type="scan")
            a7 = _make_alert("A7", source_ip="198.51.100.7", target_asset=None, target_ip=None, alert_type="scan")

            assert build_dedup_key(a5) == build_dedup_key(a6)
            assert build_dedup_key(a7) == "tw:dedup:198.51.100.7:unknown:scan"

            res = [
                await submit_alert(alert, redis, arq_pool, store)
                for alert in (a1, a2, a3, a4, a5, a6, a7)
            ]
            assert [r.deduplicated for r in res] == [
                False, False, False, False, False, True, False
            ]
            assert len(arq_pool.enqueued) == 6
            assert res[5].investigation_id == res[4].investigation_id
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_worker_lifecycle_completed_and_partial() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        pubsub = redis.pubsub()
        channel = get_settings().sse_events_channel
        await pubsub.subscribe(channel)

        try:
            ingested = await submit_alert(_make_alert("ALT-W1"), redis, arq_pool, store)
            inv_id = ingested.investigation_id

            async def fake_runner(alert: AlertSchema, on_progress) -> dict[str, Any]:
                worker_ids, active_count = await get_active_workers(redis)
                assert inv_id in worker_ids
                assert active_count == 1
                await on_progress("orchestrator_routed", {"agents": ["os_agent"]})
                return {
                    "status": "completed",
                    "summary": "Confirmed SSH brute force.",
                    "confidence": 0.91,
                }

            ctx = {
                "redis": redis,
                "store": store,
                "max_jobs": 2,
                "orchestrator_runner": fake_runner,
            }
            outcome = await run_investigation_job(
                ctx,
                inv_id,
                _make_alert("ALT-W1").model_dump(mode="json"),
            )
            assert outcome["status"] == "completed"

            worker_ids_after, count_after = await get_active_workers(redis)
            assert worker_ids_after == []
            assert count_after == 0

            record = await store.get(inv_id)
            assert record is not None
            assert record.status == "completed"
            assert record.completed_at is not None
            assert record.report == {
                "status": "completed",
                "summary": "Confirmed SSH brute force.",
                "confidence": 0.91,
            }
            assert len(record.progress) == 1
            assert record.progress[0]["step"] == "orchestrator_routed"

            events = await _collect_pubsub_messages(pubsub, 4)
            assert [e["event"] for e in events] == [
                "investigation_queued",
                "worker_started",
                "investigation_progress",
                "investigation_completed",
            ]
            assert events[1]["active_workers"] == 1
            assert events[1]["max_jobs"] == 2

            # Verify partial status handling
            ingested_partial = await submit_alert(
                _make_alert("ALT-W2", alert_type="web_attack"),
                redis,
                arq_pool,
                store,
            )
            partial_id = ingested_partial.investigation_id

            async def partial_runner(_alert, _on_progress):
                return {
                    "agent_results": [
                        {"agent_id": "os_agent", "status": "completed"},
                        {"agent_id": "network_agent", "status": "failed"},
                    ]
                }

            ctx["orchestrator_runner"] = partial_runner
            partial_outcome = await run_investigation_job(
                ctx,
                partial_id,
                _make_alert("ALT-W2", alert_type="web_attack").model_dump(mode="json"),
            )
            assert partial_outcome["status"] == "partial"
            partial_record = await store.get(partial_id)
            assert partial_record is not None
            assert partial_record.status == "partial"
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()
            await redis.aclose()

    asyncio.run(_run())


def test_worker_exception_cleans_active_workers_and_dedup_key() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        pubsub = redis.pubsub()
        channel = get_settings().sse_events_channel
        await pubsub.subscribe(channel)

        try:
            alert = _make_alert("ALT-FAIL-1")
            ingested = await submit_alert(alert, redis, arq_pool, store)
            inv_id = ingested.investigation_id
            dedup_key = build_dedup_key(alert)
            assert await redis.get(dedup_key) == inv_id

            async def failing_runner(_alert, _on_progress):
                raise RuntimeError("Groq TPM quota exhausted")

            ctx = {
                "redis": redis,
                "store": store,
                "max_jobs": 2,
                "orchestrator_runner": failing_runner,
            }
            outcome = await run_investigation_job(
                ctx,
                inv_id,
                alert.model_dump(mode="json"),
            )
            assert outcome["status"] == "failed"
            assert "Groq TPM quota exhausted" in outcome["error"]

            # tw:active_workers must be cleaned up even on exception
            worker_ids, active_count = await get_active_workers(redis)
            assert worker_ids == []
            assert active_count == 0

            # dedup key must be deleted so retries aren't blocked
            assert await redis.get(dedup_key) is None

            record = await store.get(inv_id)
            assert record is not None
            assert record.status == "failed"
            assert record.error == "Groq TPM quota exhausted"
            assert record.completed_at is not None

            events = await _collect_pubsub_messages(pubsub, 3)
            assert [e["event"] for e in events] == [
                "investigation_queued",
                "worker_started",
                "investigation_failed",
            ]
            assert events[2]["error"] == "Groq TPM quota exhausted"

            # Subsequent alert with same signature can now queue cleanly
            retried = await submit_alert(
                _make_alert("ALT-FAIL-RETRY"),
                redis,
                arq_pool,
                store,
            )
            assert retried.status == "queued"
            assert retried.deduplicated is False
            assert retried.investigation_id != inv_id
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()
            await redis.aclose()

    asyncio.run(_run())


def test_orchestrator_runner_registration_and_job_invocation() -> None:
    assert get_orchestrator_runner() is run_orchestrator_and_correlate

    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        pubsub = redis.pubsub()
        channel = get_settings().sse_events_channel
        await pubsub.subscribe(channel)

        invoked_alerts: list[str] = []

        async def custom_runner(alert: AlertSchema, on_progress) -> dict[str, Any]:
            invoked_alerts.append(alert.alert_id)
            if on_progress is not None:
                await on_progress("routing_completed", {"selected_agents": ["os_agent"]})
                await on_progress("synthesizing", {"alert_id": alert.alert_id})
            return {
                "status": "completed",
                "overall_assessment": "confirmed_compromise",
                "summary": "Custom orchestrator runner completed.",
                "confidence": 0.92,
            }

        try:
            set_orchestrator_runner(custom_runner)
            assert get_orchestrator_runner() is custom_runner

            alert = _make_alert("ALT-ORCH-1")
            ingested = await submit_alert(alert, redis, arq_pool, store)
            inv_id = ingested.investigation_id

            ctx = {
                "redis": redis,
                "store": store,
                "max_jobs": 2,
            }
            outcome = await run_investigation_job(
                ctx,
                inv_id,
                alert.model_dump(mode="json"),
            )

            assert invoked_alerts == ["ALT-ORCH-1"]
            assert outcome["status"] == "completed"

            record = await store.get(inv_id)
            assert record is not None
            assert record.status == "completed"
            assert [p["step"] for p in record.progress] == [
                "routing_completed",
                "synthesizing",
            ]
            assert record.report == {
                "status": "completed",
                "overall_assessment": "confirmed_compromise",
                "summary": "Custom orchestrator runner completed.",
                "confidence": 0.92,
            }

            events = await _collect_pubsub_messages(pubsub, 5)
            assert [e["event"] for e in events] == [
                "investigation_queued",
                "worker_started",
                "investigation_progress",
                "investigation_progress",
                "investigation_completed",
            ]
            assert events[2]["step"] == "routing_completed"
            assert events[3]["step"] == "synthesizing"
            assert events[4]["status"] == "completed"
        finally:
            set_orchestrator_runner(None)
            assert get_orchestrator_runner() is run_orchestrator_and_correlate
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()
            await redis.aclose()

    asyncio.run(_run())


def test_pending_retry_resolves_to_failed_with_stop_reason_and_releases_dedup() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)
        pubsub = redis.pubsub()
        channel = get_settings().sse_events_channel
        await pubsub.subscribe(channel)

        try:
            alert = _make_alert("ALT-RETRY-1")
            ingested = await submit_alert(alert, redis, arq_pool, store)
            inv_id = ingested.investigation_id
            dedup_key = build_dedup_key(alert)
            assert await redis.get(dedup_key) == inv_id

            async def pending_retry_runner(_alert, _on_progress) -> dict[str, Any]:
                return {
                    "status": "pending_retry",
                    "stop_reason": "Both Groq and Gemini exhausted during triage",
                    "retry_required": True,
                }

            ctx = {
                "redis": redis,
                "store": store,
                "max_jobs": 2,
                "orchestrator_runner": pending_retry_runner,
            }
            outcome = await run_investigation_job(
                ctx,
                inv_id,
                alert.model_dump(mode="json"),
            )
            assert outcome["status"] == "failed"
            assert outcome["error"] == "Both Groq and Gemini exhausted during triage"
            assert await redis.get(dedup_key) is None

            record = await store.get(inv_id)
            assert record is not None
            assert record.status == "failed"
            assert record.error == "Both Groq and Gemini exhausted during triage"

            events = await _collect_pubsub_messages(pubsub, 3)
            assert [e["event"] for e in events] == [
                "investigation_queued",
                "worker_started",
                "investigation_failed",
            ]
            assert events[2]["error"] == "Both Groq and Gemini exhausted during triage"
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()
            await redis.aclose()

    asyncio.run(_run())


def test_failed_job_does_not_delete_dedup_key_owned_by_another_investigation() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)

        try:
            alert = _make_alert("ALT-OWN-1")
            ingested = await submit_alert(alert, redis, arq_pool, store)
            inv_id = ingested.investigation_id
            dedup_key = build_dedup_key(alert)

            # Simulate a newer investigation having taken ownership of dedup_key.
            await redis.set(dedup_key, "INV-NEWER-999")

            async def failing_runner(_alert, _on_progress) -> dict[str, Any]:
                return {
                    "status": "failed",
                    "error": "Timed out",
                }

            ctx = {
                "redis": redis,
                "store": store,
                "max_jobs": 2,
                "orchestrator_runner": failing_runner,
            }
            outcome = await run_investigation_job(
                ctx,
                inv_id,
                alert.model_dump(mode="json"),
            )
            assert outcome["status"] == "failed"
            assert await redis.get(dedup_key) == "INV-NEWER-999"

            # Also verify exception path preserves newer owner's dedup_key.
            ingested_exc = await submit_alert(
                _make_alert("ALT-OWN-2", target_asset="linux-server-02"),
                redis,
                arq_pool,
                store,
            )
            exc_inv_id = ingested_exc.investigation_id
            exc_dedup_key = build_dedup_key(
                _make_alert("ALT-OWN-2", target_asset="linux-server-02")
            )
            await redis.set(exc_dedup_key, "INV-NEWER-888")

            async def raising_runner(_alert, _on_progress) -> dict[str, Any]:
                raise RuntimeError("Unexpected crash")

            ctx["orchestrator_runner"] = raising_runner
            exc_outcome = await run_investigation_job(
                ctx,
                exc_inv_id,
                _make_alert("ALT-OWN-2", target_asset="linux-server-02").model_dump(mode="json"),
            )
            assert exc_outcome["status"] == "failed"
            assert await redis.get(exc_dedup_key) == "INV-NEWER-888"
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_build_dedup_key_is_case_insensitive_for_asset_and_alert_type() -> None:
    a1 = _make_alert("ALT-CASE-1", target_asset="Web-Prod-01", alert_type="SSH_Brute_Force")
    a2 = _make_alert("ALT-CASE-2", target_asset="  web-prod-01 ", alert_type="ssh_brute_force")
    assert build_dedup_key(a1) == build_dedup_key(a2)
    assert build_dedup_key(a1) == "tw:dedup:203.0.113.50:web-prod-01:ssh_brute_force"


def test_submit_alert_marks_record_failed_and_cleans_dedup_on_enqueue_failure() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)

        class BrokenArqPool:
            async def enqueue_job(self, *_args: Any, **_kwargs: Any) -> None:
                raise ConnectionError("Redis ARQ enqueue failed")

        try:
            alert = _make_alert("ALT-ENQ-FAIL")
            dedup_key = build_dedup_key(alert)

            with pytest.raises(ConnectionError, match="Redis ARQ enqueue failed"):
                await submit_alert(alert, redis, BrokenArqPool(), store)

            assert await redis.get(dedup_key) is None
            records = await store.list_recent()
            assert len(records) == 1
            assert records[0].status == "failed"
            assert records[0].error == "Redis ARQ enqueue failed"
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_outcomes_status_resolution_in_worker() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        store = InvestigationStore(redis)
        arq_pool = FakeArqPool(redis)

        try:
            alert = _make_alert("ALT-OUTCOME-1")
            ingested = await submit_alert(alert, redis, arq_pool, store)
            inv_id = ingested.investigation_id

            async def outcomes_partial_runner(_alert, _on_progress) -> dict[str, Any]:
                return {
                    "outcomes": [
                        {"agent_key": "web", "execution_status": "COMPLETED"},
                        {"agent_key": "network", "execution_status": "TIMED_OUT"},
                    ]
                }

            ctx = {
                "redis": redis,
                "store": store,
                "max_jobs": 2,
                "orchestrator_runner": outcomes_partial_runner,
            }
            outcome = await run_investigation_job(
                ctx,
                inv_id,
                alert.model_dump(mode="json"),
            )
            assert outcome["status"] == "partial"

            record = await store.get(inv_id)
            assert record is not None
            assert record.status == "partial"
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_api_routes_alerts_and_investigations() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        arq_pool = FakeArqPool(redis)

        app.dependency_overrides[get_redis] = lambda: redis
        app.dependency_overrides[get_arq_pool] = lambda: arq_pool
        app.dependency_overrides[get_current_user] = _api_user

        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as client:
                health = await client.get("/health")
                assert health.status_code == 200

                a1 = _make_alert("ALT-API-1").model_dump(mode="json")
                a2 = _make_alert("ALT-API-2").model_dump(mode="json")
                a3 = _make_alert(
                    "ALT-API-3",
                    alert_type="web_sqli",
                    target_asset="web-prod-01",
                ).model_dump(mode="json")

                r1 = await client.post("/api/v1/alerts", json=a1)
                assert r1.status_code == 202
                b1 = r1.json()
                assert b1["status"] == "queued"
                assert b1["deduplicated"] is False

                r2 = await client.post("/api/v1/alerts", json=a2)
                assert r2.status_code == 202
                b2 = r2.json()
                assert b2["status"] == "deduplicated"
                assert b2["deduplicated"] is True
                assert b2["investigation_id"] == b1["investigation_id"]
                assert b2["linked_alert_ids"] == ["ALT-API-1", "ALT-API-2"]

                r3 = await client.post("/api/v1/alerts", json=a3)
                assert r3.status_code == 202
                b3 = r3.json()
                assert b3["status"] == "queued"
                assert b3["investigation_id"] != b1["investigation_id"]

                await redis.sadd(ACTIVE_WORKERS_KEY, b1["investigation_id"])

                listed = await client.get("/api/v1/investigations")
                assert listed.status_code == 200
                list_body = listed.json()
                assert len(list_body["investigations"]) == 2
                assert list_body["investigations"][0]["investigation_id"] == b3["investigation_id"]
                assert list_body["stats"]["queued_jobs"] == 2
                assert list_body["stats"]["active_workers"] == 1
                assert list_body["stats"]["active_investigation_ids"] == [b1["investigation_id"]]

                detail = await client.get(
                    f"/api/v1/investigations/{b1['investigation_id']}"
                )
                assert detail.status_code == 200
                assert detail.json()["alert_ids"] == ["ALT-API-1", "ALT-API-2"]

                missing = await client.get("/api/v1/investigations/INV-doesnotexist")
                assert missing.status_code == 404
        finally:
            app.dependency_overrides.clear()
            await redis.aclose()

    asyncio.run(_run())


def test_sse_formatting_and_streaming_with_keepalive_and_cancel() -> None:
    async def _run() -> None:
        frame = format_sse_event("worker_started", {"investigation_id": "INV-1"})
        assert frame.startswith("event: worker_started\ndata: ")
        assert frame.endswith("\n\n")

        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        try:
            gen = iter_sse_events(
                redis,
                channel="tw:events:test",
                keepalive_seconds=0.06,
                poll_timeout_seconds=0.02,
            )
            first = await gen.__anext__()
            assert first.startswith("event: connected\ndata: ")

            await publish_event(
                redis,
                "investigation_queued",
                {"investigation_id": "INV-42"},
                channel="tw:events:test",
            )

            received_event = None
            received_ping = False
            for _ in range(10):
                chunk = await gen.__anext__()
                if chunk.startswith("event: investigation_queued"):
                    received_event = chunk
                elif chunk == ": ping\n\n":
                    received_ping = True
                if received_event and received_ping:
                    break

            assert received_event is not None
            data_line = received_event.splitlines()[1]
            parsed = json.loads(data_line.removeprefix("data: "))
            assert parsed["event"] == "investigation_queued"
            assert parsed["investigation_id"] == "INV-42"
            assert received_ping is True

            with pytest.raises(asyncio.CancelledError):
                await gen.athrow(asyncio.CancelledError())
        finally:
            await redis.aclose()

    asyncio.run(_run())


def test_sse_endpoint_headers_and_initial_frame() -> None:
    async def _run() -> None:
        server = fakeredis.FakeServer()
        redis = fakeredis_async.FakeRedis(server=server, decode_responses=True)
        app.dependency_overrides[get_redis] = lambda: redis
        app.dependency_overrides[get_current_user] = _api_user

        disconnected = asyncio.Event()
        sent_messages: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            if not disconnected.is_set():
                await disconnected.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            sent_messages.append(message)
            if (
                message["type"] == "http.response.body"
                and b"event: connected" in message.get("body", b"")
            ):
                await publish_event(
                    redis,
                    "worker_started",
                    {"investigation_id": "INV-ASGI-1"},
                )
            elif (
                message["type"] == "http.response.body"
                and b"event: worker_started" in message.get("body", b"")
            ):
                disconnected.set()

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/v1/events/stream",
            "raw_path": b"/api/v1/events/stream",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }

        try:
            await asyncio.wait_for(app(scope, receive, send), timeout=5.0)

            start_msg = next(
                m for m in sent_messages if m["type"] == "http.response.start"
            )
            assert start_msg["status"] == 200
            headers = {
                k.decode("latin1").lower(): v.decode("latin1")
                for k, v in start_msg["headers"]
            }
            assert headers["content-type"].startswith("text/event-stream")
            assert headers["cache-control"] == "no-cache"
            assert headers["x-accel-buffering"] == "no"

            body = b"".join(
                m.get("body", b"")
                for m in sent_messages
                if m["type"] == "http.response.body"
            ).decode("utf-8")
            assert "event: connected\n" in body
            assert "event: worker_started\n" in body
            assert "INV-ASGI-1" in body
        finally:
            app.dependency_overrides.clear()
            await redis.aclose()

    asyncio.run(_run())
