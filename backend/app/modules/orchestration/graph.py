"""Explicit LangGraph workflow for the ThreatWeave Orchestrator."""
from __future__ import annotations
import asyncio
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import logging
import operator
from typing import TYPE_CHECKING, Annotated, Any, TypedDict

if TYPE_CHECKING:
    from app.modules.correlation.schemas.reports import CorrelationResult
    from app.modules.correlation.state import CorrelatorDependencies
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send
from app.modules.orchestration.adapters import ADAPTER_REGISTRY
from app.modules.orchestration.llm import OrchestratorLLMConfig, OrchestratorLLMRouter
from app.modules.orchestration.models import (
    AGENT_NODE_MAP,
    AgentExecutionRecord,
    AgentTask,
    DEFAULT_AGENT_IDS,
    FollowUpDecision,
    LLMProviderEvent,
    OrchestratorDependencies,
    OrchestratorResult,
    OrchestratorStatus,
    StoppedStage,
)
from app.modules.orchestration.routing import (
    plan_followup_tasks,
    plan_initial_tasks,
)
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, dict[str, Any]], Awaitable[None]]

_EXTERNAL_STATUS_MAP: dict[OrchestratorStatus, str] = {
    "COMPLETED": "completed",
    "PARTIAL": "partial",
    "FAILED": "failed",
    "PENDING_RETRY": "pending_retry",
}


async def _emit_progress(
    on_progress: ProgressCallback | None,
    event_name: str,
    payload: dict[str, Any],
) -> None:
    """Deliver an async progress event without letting callback errors corrupt orchestration."""
    if on_progress is None:
        return
    try:
        await on_progress(event_name, payload)
    except Exception:  # noqa: BLE001 - isolate external callback failures from graph state
        logger.warning(
            "Progress callback failed while delivering event %r.",
            event_name,
            exc_info=True,
        )


def _merge_results(
    existing: list[InvestigationResultSchema],
    new: list[InvestigationResultSchema],
) -> list[InvestigationResultSchema]:
    seen_ids = {item.result_id for item in existing if item.result_id}
    merged = list(existing)
    for item in new:
        if item.result_id and item.result_id in seen_ids:
            continue
        if item.result_id:
            seen_ids.add(item.result_id)
        merged.append(item)
    return merged


def _merge_outcomes(
    existing: list[AgentExecutionRecord],
    new: list[AgentExecutionRecord],
) -> list[AgentExecutionRecord]:
    seen = {(item.task_key, item.round_number) for item in existing}
    merged = list(existing)
    for item in new:
        key = (item.task_key, item.round_number)
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
    return merged


def _merge_unique_keys(existing: list[str], new: list[str]) -> list[str]:
    seen = set(existing)
    merged = list(existing)
    for key in new:
        if key not in seen:
            seen.add(key)
            merged.append(key)
    return merged


class OrchestratorState(TypedDict):
    """LangGraph state shared across Orchestrator nodes."""

    alert: AlertSchema
    current_round: int
    max_followup_rounds: int
    pending_tasks: list[AgentTask]
    current_task: AgentTask | None
    dispatched_keys: Annotated[list[str], _merge_unique_keys]
    results: Annotated[list[InvestigationResultSchema], _merge_results]
    outcomes: Annotated[list[AgentExecutionRecord], _merge_outcomes]
    followup_decisions: Annotated[list[FollowUpDecision], operator.add]
    llm_events: Annotated[list[LLMProviderEvent], operator.add]
    retry_required: bool
    stop_reason: str | None
    stopped_at_stage: StoppedStage | None


def _resolve_llm_router(
    deps: OrchestratorDependencies,
) -> Any:
    if deps.llm_router is not None:
        return deps.llm_router
    config = deps.llm_config
    if config is None:
        config = OrchestratorLLMConfig.from_env()
    elif not isinstance(config, OrchestratorLLMConfig):
        config = OrchestratorLLMConfig(
            groq_api_key=config.groq_api_key,
            groq_model=config.groq_model,
            gemini_api_key=config.gemini_api_key,
            gemini_model=config.gemini_model,
            timeout_seconds=config.timeout_seconds,
            max_retries=config.max_retries,
        )
    return OrchestratorLLMRouter(
        config=config,
        groq_client=deps.groq_client,
        gemini_client=deps.gemini_client,
        litellm_client=deps.litellm_client,
    )


def build_orchestrator_graph(
    dependencies: OrchestratorDependencies | None = None,
    *,
    on_progress: ProgressCallback | None = None,
):
    """Compile the fault-tolerant LangGraph Orchestrator workflow."""
    deps = dependencies or OrchestratorDependencies()
    llm_router = _resolve_llm_router(deps)

    async def alert_dispatcher(state: OrchestratorState) -> dict[str, Any]:
        current_round = state.get("current_round", 0)
        already_dispatched = set(state.get("dispatched_keys", []))

        if current_round == 0:
            try:
                plan = await plan_initial_tasks(
                    state["alert"],
                    deps,
                    llm_router,
                )
            except Exception as exc:  # noqa: BLE001 - halt safely with PENDING_RETRY
                return {
                    "pending_tasks": [],
                    "retry_required": True,
                    "stop_reason": f"Initial alert triage failed unexpectedly: {type(exc).__name__}",
                    "stopped_at_stage": "triage",
                }

            if plan.retry_required:
                return {
                    "pending_tasks": [],
                    "llm_events": plan.llm_events,
                    "retry_required": True,
                    "stop_reason": plan.stop_reason or "Initial alert triage requires retry.",
                    "stopped_at_stage": "triage",
                }

            filtered = [
                task for task in plan.tasks if task.dedup_key not in already_dispatched
            ]
            await _emit_progress(
                on_progress,
                "routing_completed",
                {"selected_agents": [task.agent_key for task in filtered]},
            )
            return {
                "pending_tasks": filtered,
                "dispatched_keys": [task.dedup_key for task in filtered],
                "llm_events": plan.llm_events,
            }

        # Follow-up round (> 0): validate staged tasks against deduplication history.
        staged = state.get("pending_tasks", [])
        filtered = [
            task for task in staged if task.dedup_key not in already_dispatched
        ]
        return {
            "pending_tasks": filtered,
            "dispatched_keys": [task.dedup_key for task in filtered],
        }

    def route_from_dispatcher(state: OrchestratorState) -> list[Send] | str:
        if state.get("retry_required"):
            return END

        tasks = state.get("pending_tasks", [])
        if not tasks:
            return "review_followup"

        sends: list[Send] = []
        for task in tasks:
            node_name = AGENT_NODE_MAP.get(task.agent_key)
            if node_name is None:
                continue
            sends.append(Send(node_name, {"current_task": task}))

        return sends if sends else "review_followup"





    async def _run_adapter_node(
        agent_key: str,
        node_state: dict[str, Any],
    ) -> dict[str, Any]:
        task = node_state.get("current_task")
        if task is None:
            return {}

        await _emit_progress(
            on_progress,
            "agent_started",
            {"agent": task.agent_key},
        )

        try:
            adapter = ADAPTER_REGISTRY[agent_key]  # type: ignore[index]
            result, outcome = await adapter.run(task, deps)
        except Exception as exc:  # noqa: BLE001 - absolute node exception boundary
            await _emit_progress(
                on_progress,
                "agent_failed",
                {"agent": task.agent_key, "status": "failed"},
            )
            return {
                "outcomes": [
                    AgentExecutionRecord(
                        task_key=task.dedup_key,
                        agent_id=DEFAULT_AGENT_IDS.get(task.agent_key, agent_key),
                        agent_key=task.agent_key,
                        round_number=task.round_number,
                        execution_status="FAILED",
                        error_category="unexpected_error",
                        error_message=f"{type(exc).__name__}: {exc}"[:300],
                        result_id=None,
                        duration_ms=0.0,
                        reason=task.reason,
                        source_result_id=task.source_result_id,
                    )
                ]
            }

        if outcome.execution_status == "COMPLETED":
            await _emit_progress(
                on_progress,
                "agent_completed",
                {"agent": task.agent_key, "status": "completed"},
            )
        elif outcome.execution_status in ("FAILED", "TIMED_OUT", "SKIPPED"):
            await _emit_progress(
                on_progress,
                "agent_failed",
                {
                    "agent": task.agent_key,
                    "status": outcome.execution_status.lower(),
                },
            )

        update: dict[str, Any] = {"outcomes": [outcome]}
        if result is not None:
            update["results"] = [result]
        return update

    async def web_agent_node(state: OrchestratorState) -> dict[str, Any]:
        return await _run_adapter_node("web", state)

    async def network_agent_node(state: OrchestratorState) -> dict[str, Any]:
        return await _run_adapter_node("network", state)

    async def os_agent_node(state: OrchestratorState) -> dict[str, Any]:
        return await _run_adapter_node("os_agent", state)





    async def collect_responses(state: OrchestratorState) -> dict[str, Any]:
        # Fan-in synchronization barrier after parallel Send branches complete.
        return {
            "pending_tasks": [],
            "current_task": None,
        }




    async def review_followup(state: OrchestratorState) -> dict[str, Any]:
        current_round = state.get("current_round", 0)
        max_rounds = state.get("max_followup_rounds", deps.max_followup_rounds)

        all_outcomes = state.get("outcomes", [])
        all_results = state.get("results", [])

        current_outcomes = [
            outcome for outcome in all_outcomes if outcome.round_number == current_round
        ]
        current_result_ids = {
            outcome.result_id
            for outcome in current_outcomes
            if outcome.result_id is not None
        }
        current_results = [
            result for result in all_results if result.result_id in current_result_ids
        ]

        try:
            plan = await plan_followup_tasks(
                root_alert=state["alert"],
                current_round=current_round,
                max_followup_rounds=max_rounds,
                current_results=current_results,
                current_outcomes=current_outcomes,
                dispatched_keys=set(state.get("dispatched_keys", [])),
                deps=deps,
                llm_router=llm_router,
            )
        except Exception as exc:  # noqa: BLE001 - halt safely with PENDING_RETRY
            stop_msg = f"Follow-up review failed unexpectedly: {type(exc).__name__}"
            return {
                "pending_tasks": [],
                "retry_required": True,
                "stop_reason": stop_msg,
                "stopped_at_stage": "review",
                "followup_decisions": [
                    FollowUpDecision(
                        round_number=current_round,
                        action="stop",
                        decision_source="system",
                        reason=stop_msg,
                        scheduled_agents=[],
                    )
                ],
            }

        if plan.retry_required:
            return {
                "pending_tasks": [],
                "retry_required": True,
                "stop_reason": plan.stop_reason or "Follow-up review requires retry.",
                "stopped_at_stage": "review",
                "followup_decisions": [plan.decision],
                "llm_events": plan.llm_events,
            }

        if plan.tasks and current_round < max_rounds:
            for task in plan.tasks:
                if AGENT_NODE_MAP.get(task.agent_key) is None:
                    continue
                await _emit_progress(
                    on_progress,
                    "pivot_triggered",
                    {
                        "target_agent": task.agent_key,
                        "reason": task.reason or plan.decision.reason,
                    },
                )
            return {
                "pending_tasks": plan.tasks,
                "current_round": current_round + 1,
                "followup_decisions": [plan.decision],
                "llm_events": plan.llm_events,
            }

        return {
            "pending_tasks": [],
            "stopped_at_stage": "completed",
            "followup_decisions": [plan.decision],
            "llm_events": plan.llm_events,
        }

    def route_after_review(state: OrchestratorState) -> str:
        if state.get("retry_required"):
            return END
        tasks = state.get("pending_tasks", [])
        current_round = state.get("current_round", 0)
        max_rounds = state.get("max_followup_rounds", deps.max_followup_rounds)
        if tasks and current_round <= max_rounds:
            return "alert_dispatcher"
        return END

    builder = StateGraph(OrchestratorState)
    builder.add_node("alert_dispatcher", alert_dispatcher)
    builder.add_node("web_agent", web_agent_node)
    builder.add_node("network_agent", network_agent_node)
    builder.add_node("os_agent", os_agent_node)
    builder.add_node("collect_responses", collect_responses)
    builder.add_node("review_followup", review_followup)

    builder.add_edge(START, "alert_dispatcher")
    builder.add_conditional_edges(
        "alert_dispatcher",
        route_from_dispatcher,
        ["web_agent", "network_agent", "os_agent", "review_followup", END],
    )
    builder.add_edge("web_agent", "collect_responses")
    builder.add_edge("network_agent", "collect_responses")
    builder.add_edge("os_agent", "collect_responses")
    builder.add_edge("collect_responses", "review_followup")
    builder.add_conditional_edges(
        "review_followup",
        route_after_review,
        {
            "alert_dispatcher": "alert_dispatcher",
            END: END,
        },
    )

    return builder.compile()


def _compute_orchestrator_status(
    outcomes: list[AgentExecutionRecord],
    *,
    retry_required: bool = False,
) -> OrchestratorStatus:
    if retry_required:
        return "PENDING_RETRY"
    completed = sum(
        1 for outcome in outcomes if outcome.execution_status == "COMPLETED"
    )
    non_completed = sum(
        1
        for outcome in outcomes
        if outcome.execution_status in {"FAILED", "TIMED_OUT", "SKIPPED"}
    )
    if completed == 0:
        return "FAILED"
    if non_completed > 0:
        return "PARTIAL"
    return "COMPLETED"


def _build_orchestrator_result(
    alert: AlertSchema,
    final_state: dict[str, Any],
) -> OrchestratorResult:
    results = list(final_state.get("results", []))
    outcomes = list(final_state.get("outcomes", []))
    rounds_seen = {outcome.round_number for outcome in outcomes}
    followup_rounds = sum(1 for r in rounds_seen if r >= 1)
    retry_required = bool(final_state.get("retry_required", False))
    stopped_at_stage = final_state.get("stopped_at_stage") or (
        "completed" if not retry_required else "review"
    )

    return OrchestratorResult(
        alert_id=alert.alert_id,
        status=_compute_orchestrator_status(outcomes, retry_required=retry_required),
        results=results,
        outcomes=outcomes,
        rounds_executed=len(rounds_seen),
        followup_rounds_executed=followup_rounds,
        current_round=int(final_state.get("current_round", 0)),
        retry_required=retry_required,
        stop_reason=final_state.get("stop_reason"),
        stopped_at_stage=stopped_at_stage,
        followup_decisions=list(final_state.get("followup_decisions", [])),
        llm_events=list(final_state.get("llm_events", [])),
    )


async def ainvestigate_alert(
    alert: AlertSchema,
    dependencies: OrchestratorDependencies | None = None,
    *,
    on_progress: ProgressCallback | None = None,
) -> OrchestratorResult:
    """Run the fault-tolerant LangGraph Orchestrator asynchronously."""
    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema instance.")

    deps = dependencies or OrchestratorDependencies()
    graph = build_orchestrator_graph(deps, on_progress=on_progress)

    initial_state: OrchestratorState = {
        "alert": alert,
        "current_round": 0,
        "max_followup_rounds": deps.max_followup_rounds,
        "pending_tasks": [],
        "current_task": None,
        "dispatched_keys": [],
        "results": [],
        "outcomes": [],
        "followup_decisions": [],
        "llm_events": [],
        "retry_required": False,
        "stop_reason": None,
        "stopped_at_stage": None,
    }

    recursion_limit = (deps.max_followup_rounds + 1) * 6 + 5
    final_state = await graph.ainvoke(
        initial_state,
        config={"recursion_limit": recursion_limit},
    )
    if not final_state.get("retry_required"):
        await _emit_progress(on_progress, "synthesizing", {})
    result = _build_orchestrator_result(alert, final_state)
    return result


async def run_orchestrator(
    alert: AlertSchema,
    on_progress: Callable[[str, dict[str, Any]], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Official async public entry point for external Workers invoking the Orchestrator."""
    result = await ainvestigate_alert(alert, on_progress=on_progress)
    payload = result.model_dump(mode="json")
    payload["status"] = _EXTERNAL_STATUS_MAP[result.status]
    if result.stop_reason:
        payload["error"] = result.stop_reason
    return payload


def investigate_alert(
    alert: AlertSchema,
    dependencies: OrchestratorDependencies | None = None,
) -> OrchestratorResult:
    """Synchronous entry point for the ThreatWeave Orchestrator."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(ainvestigate_alert(alert, dependencies))

    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(
            asyncio.run,
            ainvestigate_alert(alert, dependencies),
        ).result()


async def ainvestigate_and_correlate(
    alert: AlertSchema,
    orchestrator_dependencies: OrchestratorDependencies | None = None,
    correlator_dependencies: CorrelatorDependencies | None = None,
    *,
    on_progress: ProgressCallback | None = None,
    ingestion_time: datetime | None = None,
) -> tuple[OrchestratorResult, CorrelationResult]:
    """Run the full Orchestrator -> Correlator pipeline asynchronously."""
    from app.modules.correlation.agent import acorrelate_orchestrator_output

    orch_result = await ainvestigate_alert(
        alert,
        orchestrator_dependencies,
        on_progress=on_progress,
    )
    await _emit_progress(
        on_progress,
        "correlating",
        {
            "alert_id": orch_result.alert_id,
            "orchestrator_status": orch_result.status,
        },
    )
    corr_result = await acorrelate_orchestrator_output(
        orch_result,
        correlator_dependencies,
        alert=alert,
        ingestion_time=ingestion_time,
    )
    await _emit_progress(
        on_progress,
        "correlation_completed",
        {
            "alert_id": orch_result.alert_id,
            "correlation_status": corr_result.status,
            "incident_ids": [inc.incident_id for inc in corr_result.incidents],
        },
    )
    return orch_result, corr_result


async def run_orchestrator_and_correlate(
    alert: AlertSchema,
    *,
    orchestrator_dependencies: OrchestratorDependencies | None = None,
    correlator_dependencies: CorrelatorDependencies | None = None,
    on_progress: ProgressCallback | None = None,
    ingestion_time: datetime | None = None,
) -> dict[str, Any]:
    """Official async pipeline entry point for Message Queue -> Orchestrator -> Correlator."""
    orch_result, corr_result = await ainvestigate_and_correlate(
        alert,
        orchestrator_dependencies,
        correlator_dependencies,
        on_progress=on_progress,
        ingestion_time=ingestion_time,
    )
    return {
        "status": _EXTERNAL_STATUS_MAP[orch_result.status],
        "report": orch_result.model_dump(mode="json"),
        "correlation_status": corr_result.status.lower(),
        "correlation": corr_result.model_dump(mode="json"),
    }


def investigate_and_correlate(
    alert: AlertSchema,
    orchestrator_dependencies: OrchestratorDependencies | None = None,
    correlator_dependencies: CorrelatorDependencies | None = None,
    *,
    ingestion_time: datetime | None = None,
) -> tuple[OrchestratorResult, CorrelationResult]:
    """Synchronous entry point for the full Orchestrator -> Correlator pipeline."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            ainvestigate_and_correlate(
                alert,
                orchestrator_dependencies,
                correlator_dependencies,
                ingestion_time=ingestion_time,
            )
        )

    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(
            asyncio.run,
            ainvestigate_and_correlate(
                alert,
                orchestrator_dependencies,
                correlator_dependencies,
                ingestion_time=ingestion_time,
            ),
        ).result()
