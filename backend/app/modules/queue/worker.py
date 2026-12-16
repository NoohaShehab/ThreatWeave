"""ARQ worker pool and pluggable Orchestrator integration boundary."""

from __future__ import annotations

import logging
import os
from typing import Any, Protocol

from arq.connections import RedisSettings
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.db import (
    apply_schema,
    close_db_pool,
    init_db_pool,
    verify_schema,
)
from app.core.redis import (
    ACTIVE_WORKERS_KEY,
    get_active_workers,
    get_redis,
)
from app.modules.orchestration.graph import (
    ProgressCallback,
    run_orchestrator_and_correlate,
    serialize_orchestrator_result,
)
from app.modules.persistence.repository import (
    TERMINAL_STATUSES,
    PersistenceRepository,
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


# Production default: Orchestrator -> Correlator integrated pipeline.
_orchestrator_runner: OrchestratorRunner = run_orchestrator_and_correlate


def _is_production() -> bool:
    try:
        return bool(getattr(get_settings(), "is_production", False))
    except Exception:  # noqa: BLE001 - settings failure must not weaken the gate silently
        return False


def set_orchestrator_runner(runner: OrchestratorRunner | None) -> None:
    """Register a custom runner (or restore the integrated default when None).

    In production (``APP_ENV=production``) custom/Orchestrator-only runners
    are rejected: production must always run the integrated
    Orchestrator → persistence → Correlator pipeline. Test injection
    remains available in development/test mode.
    """

    if (
        runner is not None
        and runner is not run_orchestrator_and_correlate
        and _is_production()
    ):
        raise RuntimeError(
            "Production execution requires the integrated "
            "Orchestrator -> Correlator runner; custom orchestrator "
            "runner overrides are development/test only."
        )
    global _orchestrator_runner
    _orchestrator_runner = runner or run_orchestrator_and_correlate


def get_orchestrator_runner() -> OrchestratorRunner:
    """Return the currently configured orchestrator runner."""

    return _orchestrator_runner


def _resolve_report_status(report: dict[str, Any]) -> InvestigationStatus:
    """Derive investigation status from an orchestrator report payload."""

    explicit = report.get("status")
    if explicit == "pending_retry":
        return "failed"

    # Integrated pipeline: never conflate Orchestrator and Correlator status.
    # Orchestrator partial/failed dominates; a Correlator failure/partial on
    # an otherwise completed Orchestrator result degrades to partial.
    corr_raw = report.get("correlation_status")
    if not isinstance(corr_raw, str):
        corr_obj = report.get("correlation")
        corr_raw = corr_obj.get("status") if isinstance(corr_obj, dict) else None
    corr_status = corr_raw.lower() if isinstance(corr_raw, str) else None
    if corr_status in ("failed", "partial") and explicit in (
        "completed",
        "partial",
        "failed",
    ):
        if explicit == "failed":
            return "failed"
        return "partial"

    if explicit in ("completed", "partial", "failed"):
        return explicit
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


async def _publish_incident_events(
    redis: Redis,
    *,
    investigation_id: str,
    alert_id: str,
    correlation: Any,
) -> None:
    """Publish incident_created / incident_updated SSE events after correlation."""

    if not isinstance(correlation, dict):
        return
    incidents_by_id = {
        item["incident_id"]: item
        for item in (correlation.get("incidents") or [])
        if isinstance(item, dict) and item.get("incident_id")
    }
    for event_name, key in (
        ("incident_created", "created_incident_ids"),
        ("incident_updated", "updated_incident_ids"),
    ):
        for inc_id in correlation.get(key) or []:
            inc = incidents_by_id.get(inc_id, {})
            await publish_event(
                redis,
                event_name,
                {
                    "incident_id": inc_id,
                    "investigation_id": investigation_id,
                    "alert_id": alert_id,
                    "title": inc.get("title"),
                    "severity": inc.get("severity"),
                },
            )


async def _persist_status(
    repository: PersistenceRepository | None,
    investigation_id: str,
    status: str,
    *,
    error: str | None = None,
) -> None:
    """Durable status write; failures propagate (never report false success).

    Redis remains the live queue state, but when a durable repository is
    configured a failed PostgreSQL write must fail the job explicitly.
    """

    if repository is None:
        return
    try:
        await repository.update_investigation_status(
            investigation_id,
            status,
            error=error,
        )
    except Exception:
        logger.exception(
            "Failed to persist status %s for %s", status, investigation_id
        )
        raise


async def _persist_terminal(
    repository: PersistenceRepository | None,
    investigation_id: str,
    status: str,
    report: dict[str, Any],
    *,
    error: str | None = None,
) -> None:
    """Durable write of terminal status and report in one transaction.

    Failures propagate so a job is never reported successfully completed
    when required durable persistence failed.
    """

    if repository is None:
        return
    try:
        await repository.finish_investigation(
            investigation_id,
            status,
            report,
            error=error,
        )
    except Exception:
        logger.exception(
            "Failed to persist terminal state %s for %s",
            status,
            investigation_id,
        )
        raise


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


STUCK_INVESTIGATION_ERROR = (
    "Investigation job ended without reaching a terminal status "
    "(timed out or cancelled)"
)


async def _fail_stuck_investigation(
    repository: PersistenceRepository,
    redis: Redis | None,
    investigation_id: str,
) -> None:
    """Persist a terminal failure for a job that was aborted or timed out."""

    try:
        await repository.finish_investigation(
            investigation_id,
            "failed",
            {
                "status": "failed",
                "error": STUCK_INVESTIGATION_ERROR,
                "investigation_id": investigation_id,
            },
            error=STUCK_INVESTIGATION_ERROR,
        )
    except Exception:  # pragma: no cover - durable best effort
        logger.exception(
            "Failed to persist stuck investigation %s", investigation_id
        )
        return

    if redis is None:
        return
    alert_id: str | None = None
    try:
        record = await repository.get_investigation(investigation_id)
        if record is not None and record.primary_alert is not None:
            alert_id = record.primary_alert.alert_id
    except Exception:  # pragma: no cover - best effort lookup
        logger.exception(
            "Failed to load investigation %s for failure event", investigation_id
        )
    try:
        await publish_event(
            redis,
            "investigation_failed",
            {
                "investigation_id": investigation_id,
                "alert_id": alert_id,
                "error": STUCK_INVESTIGATION_ERROR,
            },
        )
    except Exception:  # pragma: no cover - best effort publish
        logger.exception(
            "Failed to publish failure event for %s", investigation_id
        )


async def on_job_end(ctx: dict[str, Any]) -> None:
    """Reconcile any job that ended without a terminal durable status.

    ARQ raises ``asyncio.CancelledError`` when a job exceeds ``job_timeout``,
    which bypasses the job's ``except Exception`` handler. This hook runs for
    every job after it finishes, so it can mark a stuck investigation failed
    and store a failure report instead of leaving it visibly running.
    """

    repository: PersistenceRepository | None = ctx.get("persistence_repository")
    investigation_id = ctx.get("job_id")
    if repository is None or not investigation_id:
        return

    try:
        current = await repository.get_investigation_status(str(investigation_id))
    except Exception:  # pragma: no cover - durable best effort
        logger.exception(
            "Failed to read status for job %s", investigation_id
        )
        return

    if current is None or current in TERMINAL_STATUSES:
        return

    redis: Redis | None = ctx.get("redis")
    await _fail_stuck_investigation(repository, redis, str(investigation_id))


def _resolve_correlator_dependencies(ctx: dict[str, Any]) -> Any:
    """Resolve Correlator DI for the default pipeline.

    Durable mode always uses the shared PostgreSQL pool repository; there
    is no silent mock fallback when PostgreSQL is configured but the pool
    is unavailable. Mock storage is only for explicit non-durable/dev use
    or when a test/caller injects dependencies/repository via ctx.
    """
    explicit = ctx.get("correlator_dependencies")
    if explicit is not None:
        return explicit

    from app.core.db import get_pool
    from app.modules.correlation.repositories.factory import (
        resolve_correlation_backend,
    )
    from app.modules.correlation.state import CorrelatorDependencies

    repo_override = ctx.get("correlation_repository")
    if repo_override is not None:
        return CorrelatorDependencies(
            repository=repo_override,
            reports_dir=ctx.get("correlation_reports_dir"),
        )

    # Central policy: production/durable modes can never select mock here.
    backend = resolve_correlation_backend()
    if backend == "mock":
        return CorrelatorDependencies(
            storage_backend="mock",
            mock_file_path=ctx.get("correlation_mock_file_path"),
            reports_dir=ctx.get("correlation_reports_dir"),
        )

    pool = ctx.get("db_pool") or get_pool()
    durable = False
    try:
        durable = bool(get_settings().durable_enabled)
    except Exception:  # noqa: BLE001 - settings failure surfaces via pool check
        durable = False
    if durable or pool is not None:
        if pool is None:
            from app.modules.correlation.repositories.base import (
                CorrelationRepositoryError,
            )

            raise CorrelationRepositoryError(
                "Durable persistence is enabled but the shared PostgreSQL "
                "pool is unavailable; refusing mock correlation storage."
            )
        from app.modules.correlation.repositories.postgres_repository import (
            PostgresFindingsRepository,
        )

        return CorrelatorDependencies(
            repository=PostgresFindingsRepository(pool),
            storage_backend="postgres",
            postgres_pool=pool,
            reports_dir=ctx.get("correlation_reports_dir"),
        )
    return CorrelatorDependencies(
        storage_backend="mock",
        mock_file_path=ctx.get("correlation_mock_file_path"),
        reports_dir=ctx.get("correlation_reports_dir"),
    )


async def _invoke_runner(
    runner: OrchestratorRunner,
    alert: AlertSchema,
    on_progress: ProgressCallback | None,
    *,
    investigation_id: str,
    repository: PersistenceRepository | None,
    ctx: dict[str, Any],
) -> dict[str, Any]:
    """Invoke the configured runner.

    Custom/test runners keep the legacy ``(alert, on_progress) -> report``
    protocol. The default integrated runner additionally persists the
    Orchestrator report *before* correlation (durable ordering), and a
    Correlator-stage failure after that persistence degrades to a combined
    partial report instead of losing the investigation.
    """
    if runner is not run_orchestrator_and_correlate:
        if _is_production():
            raise RuntimeError(
                "Production execution requires the integrated "
                "Orchestrator -> Correlator runner; custom runner "
                "overrides cannot bypass Correlator execution."
            )
        return await runner(alert, on_progress)

    corr_deps = _resolve_correlator_dependencies(ctx)
    captured: dict[str, Any] = {}

    async def _persist_before_correlation(orch_result: Any) -> None:
        orch_payload = serialize_orchestrator_result(orch_result)
        captured["orch_result"] = orch_result
        captured["orch_payload"] = orch_payload
        if repository is not None:
            persist_status = orch_payload["status"]
            if persist_status == "pending_retry":
                persist_status = "failed"
            await repository.upsert_report(
                investigation_id, persist_status, orch_payload
            )
        captured["persisted"] = True

    try:
        return await run_orchestrator_and_correlate(
            alert,
            correlator_dependencies=corr_deps,
            on_progress=on_progress,
            on_orchestrator_completed=_persist_before_correlation,
            investigation_id=investigation_id,
        )
    except Exception as exc:
        if not captured.get("persisted"):
            raise
        logger.exception(
            "Correlator stage failed for investigation %s after "
            "Orchestrator persistence; reporting partial result",
            investigation_id,
        )
        from app.modules.correlation.schemas.reports import CorrelationResult

        orch_result = captured["orch_result"]
        orch_payload = captured["orch_payload"]
        message = f"Correlator failed: {type(exc).__name__}: {exc}"
        corr_result = CorrelationResult(
            correlation_run_id=f"CORR-RUN-{investigation_id}",
            alert_id=alert.alert_id,
            status="FAILED",
            errors=[message],
            analysis_summary=message,
        )
        return {
            **orch_payload,
            "status": orch_payload["status"],
            "report": orch_result.model_dump(mode="json"),
            "orchestrator_status": orch_payload["status"],
            "correlation_status": "failed",
            "correlation": corr_result.model_dump(mode="json"),
            "error": message,
        }


async def run_investigation_job(
    ctx: dict[str, Any],
    investigation_id: str,
    alert_payload: dict[str, Any],
) -> dict[str, Any]:
    """Execute an investigation job within the bounded ARQ worker pool."""

    redis: Redis = ctx.get("redis") or await get_redis()
    store: InvestigationStore = ctx.get("store") or InvestigationStore(redis)
    repository: PersistenceRepository | None = ctx.get(
        "persistence_repository"
    )
    alert = AlertSchema.model_validate(alert_payload)
    max_jobs = int(ctx.get("max_jobs", get_settings().arq_max_jobs))

    existing = await store.get(investigation_id)
    dedup_key = existing.dedup_key if existing is not None else build_dedup_key(alert)

    await redis.sadd(ACTIVE_WORKERS_KEY, investigation_id)
    try:
        await store.update_status(investigation_id, "running")
        await _persist_status(repository, investigation_id, "running")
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
        report = await _invoke_runner(
            runner,
            alert,
            on_progress,
            investigation_id=investigation_id,
            repository=repository,
            ctx=ctx,
        )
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
            await _persist_terminal(
                repository,
                investigation_id,
                "failed",
                report,
                error=error_msg,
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
                "orchestrator_status": report.get("orchestrator_status"),
                "correlation_status": report.get("correlation_status"),
                "correlation_result": report.get("correlation"),
            }

        await store.save_report(
            investigation_id,
            report,
            status=final_status,
        )
        await _persist_terminal(
            repository,
            investigation_id,
            final_status,
            report,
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
        await _publish_incident_events(
            redis,
            investigation_id=investigation_id,
            alert_id=alert.alert_id,
            correlation=report.get("correlation"),
        )
        return {
            "investigation_id": investigation_id,
            "status": final_status,
            "report": report,
            "orchestrator_status": report.get("orchestrator_status"),
            "correlation_status": report.get("correlation_status"),
            "correlation_result": report.get("correlation"),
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
        failure_report = {
            "status": "failed",
            "error": str(exc),
            "alert_id": alert.alert_id,
        }
        try:
            await _persist_terminal(
                repository,
                investigation_id,
                "failed",
                failure_report,
                error=str(exc),
            )
        except Exception:
            # Job is already failed in Redis; durable failure is logged by
            # _persist_terminal. Dedup release/publish must still proceed.
            logger.exception(
                "Failed to persist terminal failure state for %s",
                investigation_id,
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
    from app.core.config import validate_production_settings

    validate_production_settings(settings)
    if settings.durable_enabled:
        pool = await init_db_pool(settings.database_url)
        await apply_schema(pool)
        await verify_schema(pool)
        from app.modules.correlation.repositories.factory import (
            create_findings_repository,
            resolve_correlation_backend,
        )

        backend = resolve_correlation_backend()
        if backend != "postgres":  # pragma: no cover - resolve() enforces this
            raise RuntimeError(
                "Durable persistence requires postgres correlation storage."
            )
        ctx["db_pool"] = pool
        ctx["correlation_repository"] = create_findings_repository(
            storage_backend="postgres", postgres_pool=pool
        )
        ctx["persistence_repository"] = PersistenceRepository(pool)
        logger.info("Correlation storage backend: postgres (shared PostgreSQL pool)")
    else:
        ctx["persistence_repository"] = None
        logger.info(
            "Correlation storage backend: mock (durable persistence disabled)"
        )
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
    await close_db_pool()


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
    on_job_end = on_job_end


__all__ = [
    "OrchestratorRunner",
    "ProgressCallback",
    "WorkerSettings",
    "get_orchestrator_runner",
    "on_job_end",
    "on_shutdown",
    "on_startup",
    "run_investigation_job",
    "set_orchestrator_runner",
]