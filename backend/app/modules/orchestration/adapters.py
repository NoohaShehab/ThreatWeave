"""Fault-tolerant adapters for invoking existing ThreatWeave agents."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import inspect
import json
from pathlib import Path
import re
import time
from typing import Any, Callable

from app.modules.agents.network.agent import investigate_network
from app.modules.agents.network.elastic_repository import ElasticNetworkRepository
from app.modules.agents.network.exceptions import (
    NetworkInvestigationError,
    NetworkLLMError,
    NetworkRepositoryError,
    NetworkToolArgumentError,
    NetworkToolExecutionError,
    NetworkToolLimitError,
)
from app.modules.agents.network.repository import DummyNetworkRepository
from app.modules.agents.os_agent.agent import ainvestigate_os_event
from app.modules.agents.web.agent import investigate_web_alert
from app.modules.agents.web.repository import WebRepositoryError
from app.modules.orchestration.models import (
    AgentExecutionRecord,
    AgentKey,
    AgentTask,
    DEFAULT_AGENT_IDS,
    ErrorCategory,
    OrchestratorDependencies,
)
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema

BACKEND_ROOT = Path(__file__).resolve().parents[3]
NETWORK_FIXTURES_DIR = BACKEND_ROOT / "tests" / "fixtures" / "network"

_SAFE_FIXTURE_STEM_RE = re.compile(r"^[a-z0-9_-]+$")


def _sanitize_message(message: str, max_len: int = 300) -> str:
    cleaned = " ".join(str(message).split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def _has_aware_timestamp(alert: AlertSchema) -> bool:
    timestamp = getattr(alert, "timestamp", None)
    return (
        isinstance(timestamp, datetime)
        and timestamp.tzinfo is not None
        and timestamp.utcoffset() is not None
    )


def _categorize_exception(exc: Exception) -> ErrorCategory:
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "timeout"
    if isinstance(exc, NetworkLLMError):
        return "llm_error"
    if isinstance(exc, (NetworkRepositoryError, WebRepositoryError)):
        return "repository_error"
    if isinstance(
        exc,
        (NetworkToolLimitError, NetworkToolArgumentError, NetworkToolExecutionError),
    ):
        return "tool_error"
    if isinstance(exc, NetworkInvestigationError):
        return "agent_error"
    if isinstance(exc, ValueError):
        return "validation_error"
    return "unexpected_error"


def _extract_limitations(result: Any) -> list[str]:
    """Safely extract AI limitation strings from unexpected/nested result details."""
    details = getattr(result, "details", None)
    if not isinstance(details, dict):
        return []

    ai_investigation = details.get("ai_investigation")
    if not isinstance(ai_investigation, dict):
        return []

    limitations = ai_investigation.get("limitations")
    if not isinstance(limitations, list):
        return []

    return [
        str(item).strip()
        for item in limitations
        if item is not None and str(item).strip()
    ]


def _default_network_repository(alert: AlertSchema) -> Any | None:
    """Resolve an exact, validated fixture inside NETWORK_FIXTURES_DIR."""
    try:
        base_dir = NETWORK_FIXTURES_DIR.resolve(strict=True)
    except OSError:
        return None

    if not base_dir.is_dir():
        return None

    raw_type = alert.alert_type if isinstance(alert.alert_type, str) else ""
    alert_type = raw_type.strip().lower()
    if not alert_type or not _SAFE_FIXTURE_STEM_RE.fullmatch(alert_type):
        return None

    candidate = base_dir / f"{alert_type}.json"
    try:
        resolved_candidate = candidate.resolve(strict=True)
    except OSError:
        return None

    if not resolved_candidate.is_relative_to(base_dir) or not resolved_candidate.is_file():
        return None

    try:
        with resolved_candidate.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except json.JSONDecodeError as exc:
        raise NetworkRepositoryError(
            f"Network fixture '{resolved_candidate.name}' contains invalid JSON: {exc.msg}"
        ) from exc
    except OSError as exc:
        raise NetworkRepositoryError(
            f"Network fixture '{resolved_candidate.name}' could not be read: {exc}"
        ) from exc

    if not isinstance(payload, list):
        raise NetworkRepositoryError(
            f"Network fixture '{resolved_candidate.name}' must contain a JSON list."
        )

    return DummyNetworkRepository(resolved_candidate)


async def _run_sync_isolated(
    fn: Callable[..., Any],
    *args: Any,
    timeout_seconds: float,
) -> Any:
    """Run a blocking sync callable in an isolated single-thread pool.

    Python worker threads cannot be forcibly killed after starting; on timeout
    the awaiting coroutine detaches, discards any late result/exception, and
    returns TimeoutError while shutdown(wait=False, cancel_futures=True) runs.
    """
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(
        max_workers=1,
        thread_name_prefix="orchestrator-sync-agent",
    )

    def _consume_late_exception(fut) -> None:
        if fut.cancelled():
            return
        try:
            fut.exception()
        except Exception:  # noqa: BLE001
            pass

    future = loop.run_in_executor(executor, fn, *args)
    future.add_done_callback(_consume_late_exception)

    try:
        return await asyncio.wait_for(future, timeout=timeout_seconds)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def _remaining_timeout_seconds(started_at: float, total_timeout_seconds: float) -> float:
    elapsed = max(0.0, time.perf_counter() - started_at)
    remaining = total_timeout_seconds - elapsed
    if remaining <= 0:
        raise TimeoutError(
            f"Agent execution exceeded {total_timeout_seconds:.2f}s timeout budget."
        )
    return remaining


async def _run_maybe_async_isolated(
    fn: Callable[..., Any],
    *args: Any,
    timeout_seconds: float,
) -> Any:
    """Execute async or sync providers, factories, and runners safely."""
    started_at = time.perf_counter()
    is_async = inspect.iscoroutinefunction(fn) or (
        not inspect.isfunction(fn)
        and not inspect.ismethod(fn)
        and inspect.iscoroutinefunction(getattr(fn, "__call__", None))
    )
    if is_async:
        return await asyncio.wait_for(fn(*args), timeout=timeout_seconds)

    maybe_result = await _run_sync_isolated(
        fn,
        *args,
        timeout_seconds=timeout_seconds,
    )
    if inspect.isawaitable(maybe_result):
        remaining = _remaining_timeout_seconds(started_at, timeout_seconds)
        return await asyncio.wait_for(maybe_result, timeout=remaining)
    return maybe_result


def _skipped_outcome(
    task: AgentTask,
    *,
    error_category: ErrorCategory,
    message: str,
    started_at: float,
) -> tuple[InvestigationResultSchema | None, AgentExecutionRecord]:
    elapsed_ms = max(0.0, (time.perf_counter() - started_at) * 1000.0)
    return None, AgentExecutionRecord(
        task_key=task.dedup_key,
        agent_id=DEFAULT_AGENT_IDS[task.agent_key],
        agent_key=task.agent_key,
        round_number=task.round_number,
        execution_status="SKIPPED",
        error_category=error_category,
        error_message=_sanitize_message(message),
        result_id=None,
        duration_ms=round(elapsed_ms, 2),
        reason=task.reason,
        source_result_id=task.source_result_id,
    )


def _outcome_from_result(
    task: AgentTask,
    result: Any,
    *,
    started_at: float,
) -> tuple[InvestigationResultSchema | None, AgentExecutionRecord]:
    elapsed_ms = max(0.0, (time.perf_counter() - started_at) * 1000.0)
    expected_agent_id = DEFAULT_AGENT_IDS[task.agent_key]

    if not isinstance(result, InvestigationResultSchema):
        return None, AgentExecutionRecord(
            task_key=task.dedup_key,
            agent_id=expected_agent_id,
            agent_key=task.agent_key,
            round_number=task.round_number,
            execution_status="FAILED",
            error_category="agent_error",
            error_message="Agent returned an unexpected result type.",
            result_id=None,
            duration_ms=round(elapsed_ms, 2),
            reason=task.reason,
            source_result_id=task.source_result_id,
        )

    raw_result_id = getattr(result, "result_id", None)
    safe_result_id = raw_result_id if isinstance(raw_result_id, str) else None

    actual_agent_id = getattr(result, "agent_id", None)
    if actual_agent_id != expected_agent_id:
        return result, AgentExecutionRecord(
            task_key=task.dedup_key,
            agent_id=expected_agent_id,
            agent_key=task.agent_key,
            round_number=task.round_number,
            execution_status="FAILED",
            error_category="agent_error",
            error_message=_sanitize_message(
                f"Agent result agent_id mismatch: expected '{expected_agent_id}', "
                f"got '{actual_agent_id}'."
            ),
            result_id=safe_result_id,
            duration_ms=round(elapsed_ms, 2),
            reason=task.reason,
            source_result_id=task.source_result_id,
        )

    actual_alert_id = getattr(result, "alert_id", None)
    if actual_alert_id != task.alert.alert_id:
        return result, AgentExecutionRecord(
            task_key=task.dedup_key,
            agent_id=expected_agent_id,
            agent_key=task.agent_key,
            round_number=task.round_number,
            execution_status="FAILED",
            error_category="agent_error",
            error_message=_sanitize_message(
                f"Agent result alert_id mismatch: expected '{task.alert.alert_id}', "
                f"got '{actual_alert_id}'."
            ),
            result_id=safe_result_id,
            duration_ms=round(elapsed_ms, 2),
            reason=task.reason,
            source_result_id=task.source_result_id,
        )

    raw_status = getattr(result, "status", None)
    normalized_status = (
        raw_status.strip().upper() if isinstance(raw_status, str) else ""
    )
    limitations = _extract_limitations(result)

    if normalized_status in {"COMPLETED", "PARTIAL", "INCONCLUSIVE"}:
        return result, AgentExecutionRecord(
            task_key=task.dedup_key,
            agent_id=expected_agent_id,
            agent_key=task.agent_key,
            round_number=task.round_number,
            execution_status="COMPLETED",
            error_category=None,
            error_message=None,
            result_id=safe_result_id,
            duration_ms=round(elapsed_ms, 2),
            reason=task.reason,
            source_result_id=task.source_result_id,
        )

    if normalized_status == "FAILED":
        msg = "; ".join(limitations) or "Agent returned FAILED status."
        return result, AgentExecutionRecord(
            task_key=task.dedup_key,
            agent_id=expected_agent_id,
            agent_key=task.agent_key,
            round_number=task.round_number,
            execution_status="FAILED",
            error_category="agent_error",
            error_message=_sanitize_message(msg),
            result_id=safe_result_id,
            duration_ms=round(elapsed_ms, 2),
            reason=task.reason,
            source_result_id=task.source_result_id,
        )

    if normalized_status == "SKIPPED":
        msg = "; ".join(limitations) or "Agent returned SKIPPED status."
        return result, AgentExecutionRecord(
            task_key=task.dedup_key,
            agent_id=expected_agent_id,
            agent_key=task.agent_key,
            round_number=task.round_number,
            execution_status="SKIPPED",
            error_category="missing_input",
            error_message=_sanitize_message(msg),
            result_id=safe_result_id,
            duration_ms=round(elapsed_ms, 2),
            reason=task.reason,
            source_result_id=task.source_result_id,
        )

    base_msg = (
        f"Agent returned non-completed status: {raw_status!r}."
        if normalized_status
        else "Agent returned an empty or invalid status."
    )
    detail_msg = "; ".join(limitations)
    msg = f"{base_msg} ({detail_msg})" if detail_msg else base_msg
    return result, AgentExecutionRecord(
        task_key=task.dedup_key,
        agent_id=expected_agent_id,
        agent_key=task.agent_key,
        round_number=task.round_number,
        execution_status="FAILED",
        error_category="agent_error",
        error_message=_sanitize_message(msg),
        result_id=safe_result_id,
        duration_ms=round(elapsed_ms, 2),
        reason=task.reason,
        source_result_id=task.source_result_id,
    )


def _outcome_from_exception(
    task: AgentTask,
    exc: Exception,
    *,
    started_at: float,
) -> tuple[InvestigationResultSchema | None, AgentExecutionRecord]:
    elapsed_ms = max(0.0, (time.perf_counter() - started_at) * 1000.0)
    category = _categorize_exception(exc)
    status = "TIMED_OUT" if category == "timeout" else "FAILED"
    message = (
        f"Agent execution timed out: {exc or 'exceeded timeout limit'}"
        if status == "TIMED_OUT"
        else f"{type(exc).__name__}: {exc}"
    )
    return None, AgentExecutionRecord(
        task_key=task.dedup_key,
        agent_id=DEFAULT_AGENT_IDS[task.agent_key],
        agent_key=task.agent_key,
        round_number=task.round_number,
        execution_status=status,
        error_category=category,
        error_message=_sanitize_message(message),
        result_id=None,
        duration_ms=round(elapsed_ms, 2),
        reason=task.reason,
        source_result_id=task.source_result_id,
    )


def validate_agent_preconditions(
    agent_key: AgentKey,
    alert: AlertSchema,
    deps: OrchestratorDependencies,
) -> tuple[bool, ErrorCategory | None, str | None]:
    """Check each agent's actual required inputs without mutating AlertSchema."""
    if not isinstance(alert, AlertSchema):
        return False, "validation_error", "Input must be an AlertSchema instance."

    timestamp = getattr(alert, "timestamp", None)
    if not isinstance(timestamp, datetime):
        return False, "validation_error", "Alert timestamp must be a datetime."

    if agent_key == "web":
        if not _has_aware_timestamp(alert):
            return (
                False,
                "validation_error",
                "Web Agent requires a timezone-aware alert timestamp.",
            )
        return True, None, None

    if agent_key == "network":
        if not _has_aware_timestamp(alert):
            return (
                False,
                "validation_error",
                "Network Agent requires a timezone-aware alert timestamp.",
            )
        if getattr(alert, "source", None) is None or getattr(alert.source, "ip", None) is None:
            return False, "missing_input", "Network Agent requires alert.source.ip."
        if getattr(alert, "target", None) is None or alert.target.ip is None:
            return (
                False,
                "missing_input",
                "Network Agent requires alert.target.ip.",
            )
        return True, None, None

    if agent_key == "os_agent":
        if getattr(alert, "source", None) is None or getattr(alert.source, "ip", None) is None:
            return False, "missing_input", "OS Agent requires alert.source.ip."
        target = getattr(alert, "target", None)
        has_asset = bool(
            target is not None
            and isinstance(target.asset, str)
            and target.asset.strip()
        )
        has_ip = bool(target is not None and target.ip is not None)
        if not has_asset and not has_ip:
            return (
                False,
                "missing_input",
                "OS Agent requires alert.target.asset or alert.target.ip.",
            )
        return True, None, None

    return False, "validation_error", f"Unsupported agent key: {agent_key}"


class WebAgentAdapter:
    """Adapter for the synchronous Web Agent."""

    agent_key: AgentKey = "web"

    async def run(
        self,
        task: AgentTask,
        deps: OrchestratorDependencies,
    ) -> tuple[InvestigationResultSchema | None, AgentExecutionRecord]:
        started_at = time.perf_counter()
        valid, err_cat, err_msg = validate_agent_preconditions(
            self.agent_key,
            task.alert,
            deps,
        )
        if not valid:
            return _skipped_outcome(
                task,
                error_category=err_cat or "validation_error",
                message=err_msg or "Invalid input for Web Agent.",
                started_at=started_at,
            )

        # Real data only: no dummy/substitute fallback. Without an
        # Elasticsearch-backed provider the Web investigation is skipped
        # explicitly instead of running on fabricated events.
        if deps.web_events_provider is None:
            return _skipped_outcome(
                task,
                error_category="missing_dependency",
                message=(
                    "Web Agent requires an Elasticsearch-backed "
                    "web_events_provider; no dummy events are used."
                ),
                started_at=started_at,
            )

        try:
            events = await _run_maybe_async_isolated(
                deps.web_events_provider,
                task.alert,
                timeout_seconds=deps.agent_timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            return _outcome_from_exception(task, exc, started_at=started_at)

        if not isinstance(events, list) or not all(
            isinstance(item, dict) for item in events
        ):
            return _skipped_outcome(
                task,
                error_category="missing_dependency",
                message="Web Agent HTTP events provider must return a list of dictionaries.",
                started_at=started_at,
            )

        runner = deps.web_runner or investigate_web_alert
        try:
            remaining = _remaining_timeout_seconds(started_at, deps.agent_timeout_seconds)
            result = await _run_maybe_async_isolated(
                runner,
                task.alert,
                events,
                timeout_seconds=remaining,
            )
        except Exception as exc:  # noqa: BLE001
            return _outcome_from_exception(task, exc, started_at=started_at)

        return _outcome_from_result(task, result, started_at=started_at)


class NetworkAgentAdapter:
    """Adapter for the synchronous Network Agent."""

    agent_key: AgentKey = "network"

    async def run(
        self,
        task: AgentTask,
        deps: OrchestratorDependencies,
    ) -> tuple[InvestigationResultSchema | None, AgentExecutionRecord]:
        started_at = time.perf_counter()
        valid, err_cat, err_msg = validate_agent_preconditions(
            self.agent_key,
            task.alert,
            deps,
        )
        if not valid:
            return _skipped_outcome(
                task,
                error_category=err_cat or "validation_error",
                message=err_msg or "Invalid input for Network Agent.",
                started_at=started_at,
            )

        repo_factory = deps.network_repository_factory or _default_network_repository
        try:
            repository = await _run_maybe_async_isolated(
                repo_factory,
                task.alert,
                timeout_seconds=deps.agent_timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            return _outcome_from_exception(task, exc, started_at=started_at)

        if repository is None:
            return _skipped_outcome(
                task,
                error_category="missing_dependency",
                message=(
                    "No NetworkRepository or safe matching fixture is available "
                    f"for alert_type={task.alert.alert_type!r}."
                ),
                started_at=started_at,
            )

        runner = deps.network_runner or investigate_network
        try:
            remaining = _remaining_timeout_seconds(started_at, deps.agent_timeout_seconds)
            result = await _run_maybe_async_isolated(
                runner,
                task.alert,
                repository,
                timeout_seconds=remaining,
            )
        except Exception as exc:  # noqa: BLE001
            return _outcome_from_exception(task, exc, started_at=started_at)
        finally:
            if isinstance(repository, ElasticNetworkRepository):
                try:
                    repository.close()
                except Exception:  # noqa: BLE001 - cleanup must not mask result
                    pass

        return _outcome_from_result(task, result, started_at=started_at)


class OSAgentAdapter:
    """Adapter for the async/sync Linux OS & Authentication Agent."""

    agent_key: AgentKey = "os_agent"

    async def run(
        self,
        task: AgentTask,
        deps: OrchestratorDependencies,
    ) -> tuple[InvestigationResultSchema | None, AgentExecutionRecord]:
        started_at = time.perf_counter()
        valid, err_cat, err_msg = validate_agent_preconditions(
            self.agent_key,
            task.alert,
            deps,
        )
        if not valid:
            return _skipped_outcome(
                task,
                error_category=err_cat or "validation_error",
                message=err_msg or "Invalid input for OS Agent.",
                started_at=started_at,
            )

        if deps.os_repository_factory is not None:
            try:
                repository = await _run_maybe_async_isolated(
                    deps.os_repository_factory,
                    task.alert,
                    timeout_seconds=deps.agent_timeout_seconds,
                )
            except Exception as exc:  # noqa: BLE001
                return _outcome_from_exception(task, exc, started_at=started_at)

            if repository is None:
                return _skipped_outcome(
                    task,
                    error_category="missing_dependency",
                    message="Configured OS repository factory returned None.",
                    started_at=started_at,
                )
        else:
            repository = None

        runner = deps.os_runner or ainvestigate_os_event
        try:
            remaining = _remaining_timeout_seconds(started_at, deps.agent_timeout_seconds)
            result = await _run_maybe_async_isolated(
                runner,
                task.alert,
                repository,
                timeout_seconds=remaining,
            )
        except Exception as exc:  # noqa: BLE001
            return _outcome_from_exception(task, exc, started_at=started_at)

        return _outcome_from_result(task, result, started_at=started_at)


ADAPTER_REGISTRY: dict[AgentKey, WebAgentAdapter | NetworkAgentAdapter | OSAgentAdapter] = {
    "web": WebAgentAdapter(),
    "network": NetworkAgentAdapter(),
    "os_agent": OSAgentAdapter(),
}
