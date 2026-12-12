"""ARQ worker pool and pluggable Orchestrator integration boundary."""

from __future__ import annotations

import logging
from typing import Any, Protocol

from arq.connections import RedisSettings
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import (
    ACTIVE_WORKERS_KEY,
    get_active_workers,
    get_redis,
)
from app.modules.orchestration.graph import (
    ProgressCallback,
    run_orchestrator,
)
from app.modules.queue.events import publish_event
from app.modules.queue.ingestion import build_dedup_key
from app.modules.queue.store import InvestigationStore
from app.schemas.alerts import AlertSchema
from app.schemas.queue import InvestigationStatus


logger = logging.getLogger(__name__)


class OrchestratorRunner(Protocol):
    """Contract expected by the ARQ worker to execute a full investigation."""

    async def __call__(
        self,
        alert: AlertSchema,
        on_progress: ProgressCallback | None = None,
    ) -> dict[str, Any]: ...


_orchestrator_runner: OrchestratorRunner = run_orchestrator


def set_orchestrator_runner(runner: OrchestratorRunner | None) -> None:
    """Register a custom orchestrator runner (or restore default when None)."""

    global _orchestrator_runner
    _orchestrator_runner = runner or run_orchestrator


def get_orchestrator_runner() -> OrchestratorRunner:
    """Return the currently configured orchestrator runner."""

    return _orchestrator_runner


def _resolve_report_status(report: dict[str, Any]) -> InvestigationStatus:
    """Derive investigation status from an orchestrator report payload."""

    explicit = report.get("status")
    if explicit in ("completed", "partial", "failed"):
        return explicit
    if explicit == "pending_retry":
        return "failed"
    if explicit == "inconclusive" or report.get("partial") is True:
        return "partial"

    agent_results = report.get("agent_results")
    if isinstance(agent_results, list) and agent_results:
        statuses = [
            item.get("status")
            for item in agent_results
            if isinstance(item, dict)
        ]
        if statuses and all(s == "failed" for s in statuses):
            return "failed"
        if any(
            s in ("failed", "partial", "inconclusive", "error")
            for s in statuses
        ):
            return "partial"

    outcomes = report.get("outcomes")
    if isinstance(outcomes, list) and outcomes:
        exec_statuses = [
            item.get("execution_status")
            for item in outcomes
            if isinstance(item, dict)
        ]
        if exec_statuses:
            if all(s in ("FAILED", "TIMED_OUT", "SKIPPED") for s in exec_statuses):
                return "failed"
            if any(s in ("FAILED", "TIMED_OUT", "SKIPPED") for s in exec_statuses):
                return "partial"
            if all(s == "COMPLETED" for s in exec_statuses):
                return "completed"

    return "completed"


async def _release_dedup_key_if_owned(
    redis: Redis,
    dedup_key: str,
    investigation_id: str,
) -> None:
    """Delete dedup_key only if it still points to investigation_id."""

    owner_raw = await redis.get(dedup_key)
    if owner_raw is None:
        return
    owner = owner_raw.decode("utf-8") if isinstance(owner_raw, bytes) else str(owner_raw)
    if owner == investigation_id:
        await redis.delete(dedup_key)


async def run_investigation_job(
    ctx: dict[str, Any],
    investigation_id: str,
    alert_payload: dict[str, Any],
) -> dict[str, Any]:
    """Execute an investigation job within the bounded ARQ worker pool."""

    redis: Redis = ctx.get("redis") or await get_redis()
    store: InvestigationStore = ctx.get("store") or InvestigationStore(redis)
    alert = AlertSchema.model_validate(alert_payload)
    max_jobs = int(ctx.get("max_jobs", get_settings().arq_max_jobs))

    existing = await store.get(investigation_id)
    dedup_key = existing.dedup_key if existing is not None else build_dedup_key(alert)

    await redis.sadd(ACTIVE_WORKERS_KEY, investigation_id)
    try:
        await store.update_status(investigation_id, "running")
        _, active_count = await get_active_workers(redis)
        await publish_event(
            redis,
            "worker_started",
            {
                "investigation_id": investigation_id,
                "alert_id": alert.alert_id,
                "active_workers": active_count,
                "max_jobs": max_jobs,
            },
        )

        async def on_progress(step: str, data: dict[str, Any]) -> None:
            await store.append_progress(investigation_id, step, data)
            await publish_event(
                redis,
                "investigation_progress",
                {
                    "investigation_id": investigation_id,
                    "step": step,
                    "data": data,
                },
            )

        runner: OrchestratorRunner = (
            ctx.get("orchestrator_runner") or get_orchestrator_runner()
        )
        report = await runner(alert, on_progress)
        final_status = _resolve_report_status(report)

        if final_status == "failed":
            error_msg = str(
                report.get("error")
                or report.get("stop_reason")
                or "Investigation reported failed status"
            )
            await store.update_status(
                investigation_id,
                "failed",
                error=error_msg,
                report=report,
            )
            await _release_dedup_key_if_owned(redis, dedup_key, investigation_id)
            await publish_event(
                redis,
                "investigation_failed",
                {
                    "investigation_id": investigation_id,
                    "alert_id": alert.alert_id,
                    "error": error_msg,
                },
            )
            return {
                "investigation_id": investigation_id,
                "status": "failed",
                "error": error_msg,
            }

        await store.save_report(
            investigation_id,
            report,
            status=final_status,
        )
        await publish_event(
            redis,
            "investigation_completed",
            {
                "investigation_id": investigation_id,
                "alert_id": alert.alert_id,
                "status": final_status,
                "report": report,
            },
        )
        return {
            "investigation_id": investigation_id,
            "status": final_status,
            "report": report,
        }
    except Exception as exc:
        logger.exception(
            "Investigation job %s failed for alert %s",
            investigation_id,
            alert.alert_id,
        )
        await store.update_status(
            investigation_id,
            "failed",
            error=str(exc),
        )
        await _release_dedup_key_if_owned(redis, dedup_key, investigation_id)
        await publish_event(
            redis,
            "investigation_failed",
            {
                "investigation_id": investigation_id,
                "alert_id": alert.alert_id,
                "error": str(exc),
            },
        )
        return {
            "investigation_id": investigation_id,
            "status": "failed",
            "error": str(exc),
        }
    finally:
        await redis.srem(ACTIVE_WORKERS_KEY, investigation_id)


async def on_startup(ctx: dict[str, Any]) -> None:
    """Initialize shared Redis client, InvestigationStore, and orchestrator runner."""

    settings = get_settings()
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    ctx["redis"] = redis
    ctx["store"] = InvestigationStore(redis)
    ctx["max_jobs"] = settings.arq_max_jobs
    ctx["orchestrator_runner"] = get_orchestrator_runner()


async def on_shutdown(ctx: dict[str, Any]) -> None:
    """Close worker Redis client gracefully on shutdown."""

    redis: Redis | None = ctx.get("redis")
    if redis is not None:
        await redis.aclose()


_settings = get_settings()


class WorkerSettings:
    """ARQ worker configuration (`arq app.modules.queue.worker.WorkerSettings`)."""

    functions = [run_investigation_job]
    redis_settings = RedisSettings.from_dsn(_settings.redis_url)
    max_jobs = _settings.arq_max_jobs
    job_timeout = _settings.arq_job_timeout_seconds
    retry_jobs = False
    max_tries = 1
    on_startup = on_startup
    on_shutdown = on_shutdown


__all__ = [
    "OrchestratorRunner",
    "ProgressCallback",
    "WorkerSettings",
    "get_orchestrator_runner",
    "on_shutdown",
    "on_startup",
    "run_investigation_job",
    "set_orchestrator_runner",
]