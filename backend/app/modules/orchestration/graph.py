"""Explicit LangGraph workflow for the ThreatWeave Orchestrator."""
from __future__ import annotations
import asyncio
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import inspect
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
    build_superseded_snapshots_for_selection,
    expected_agent_id_for_outcome,
    match_results_to_outcomes,
    result_identity_mismatch,
    select_authoritative_results_detailed,
)
from app.modules.orchestration.routing import (
    plan_followup_tasks,
    plan_initial_tasks,
)
from app.modules.agents.network.elastic_repository import (
    create_elasticsearch_network_repository_factory,
)
from app.modules.agents.web.repository import (
    create_elasticsearch_web_events_provider,
)
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema

logger = logging.getLogger(__name__)


def _default_dependencies() -> OrchestratorDependencies:
    """Production defaults: real Elasticsearch Web and Network logs, never dummy data."""
    return OrchestratorDependencies(
        web_events_provider=create_elasticsearch_web_events_provider(),
        network_repository_factory=create_elasticsearch_network_repository_factory(),
    )

ProgressCallback = Callable[[str, dict[str, Any]], Awaitable[None]]

_EXTERNAL_STATUS_MAP: dict[OrchestratorStatus, str] = {
    "COMPLETED": "completed",
    "PARTIAL": "partial",
    "FAILED": "failed",
    "PENDING_RETRY": "pending_retry",
}


def serialize_orchestrator_result(result: OrchestratorResult) -> dict[str, Any]:
    """Serialize an OrchestratorResult the way ``run_orchestrator`` does."""
    payload = result.model_dump(mode="json")
    payload["status"] = _EXTERNAL_STATUS_MAP[result.status]
    if result.stop_reason:
        payload["error"] = result.stop_reason
    return payload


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


def _result_content_key(item: InvestigationResultSchema) -> str:
    """Canonical content fingerprint used to distinguish same-ID results."""
    import json

    return json.dumps(item.model_dump(mode="json"), sort_keys=True, default=str)


def _merge_results(
    existing: list[InvestigationResultSchema],
    new: list[InvestigationResultSchema],
) -> list[InvestigationResultSchema]:
    """Merge results, deduplicating only identical result payloads.

    Distinct interpretations that happen to carry the same result_id are
    preserved rather than silently dropped (Web Agent IDs now include the
    interpretation identity, but older/colliding IDs must not erase data).
    """
    seen_keys = (
        {
            (item.result_id, _result_content_key(item))
            for item in existing
            if item.result_id
        }
        if existing
        else set()
    )
    seen_idless = (
        {_result_content_key(item) for item in existing if not item.result_id}
        if existing
        else set()
    )
    merged = list(existing)
    for item in new:
        if item.result_id:
            key = (item.result_id, _result_content_key(item))
            if key in seen_keys:
                continue
            seen_keys.add(key)
        else:
            key = _result_content_key(item)
            if key in seen_idless:
                continue
            seen_idless.add(key)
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
            primary=getattr(config, "primary", None),
            fallback=getattr(config, "fallback", None),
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
    deps = dependencies or _default_dependencies()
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
        # Resolve each result to an outcome using composite identity (result
        # ID + agent + slot + round + follow-up lineage). A bare result_id map
        # silently overwrites collisions and can seed follow-up routing from
        # the wrong execution; ambiguous matches are quarantined instead.
        matched_current, _mapping_diagnostics = match_results_to_outcomes(
            all_results, current_outcomes
        )
        current_results: list[InvestigationResultSchema] = []
        for result_index, result in enumerate(all_results):
            matched = matched_current.get(result_index)
            if matched is None:
                continue
            _outcome_index, outcome = matched
            # A failed/timed-out execution (including identity-mismatched
            # output rejected by the adapter) must never seed follow-up
            # routing, even if the payload's own status claims success.
            if outcome.execution_status != "COMPLETED":
                continue
            reason = result_identity_mismatch(
                result,
                expected_agent_id=expected_agent_id_for_outcome(outcome),
                expected_alert_id=state["alert"].alert_id,
            )
            if reason is not None:
                continue
            current_results.append(result)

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
    all_results = list(final_state.get("results", []))
    outcomes = list(final_state.get("outcomes", []))
    # Final-result selection: the graph state accumulates every round's
    # results (full history), but OrchestratorResult.results must expose only
    # the authoritative result per investigation slot so the Correlator does
    # not treat superseded rounds as independent new findings. Every round
    # remains preserved in ``outcomes``/``followup_decisions`` provenance.
    # Detailed selection preserves result-object identity so duplicate
    # result_ids across slots/agents never collapse or overwrite each other.
    selection = select_authoritative_results_detailed(all_results, outcomes)
    results = selection.authoritative
    # Evidence retention: selection discards superseded result objects, so
    # qualifying earlier-round findings/evidence would be lost entirely.
    # Attach snapshots by the winner's original result index (never by
    # ambiguous bare result_id) so duplicate result IDs cannot cross-attach
    # snapshots. Provenance only — superseded results are NOT reintroduced.
    snapshots_by_winner_index = build_superseded_snapshots_for_selection(
        all_results, outcomes, selection
    )
    if snapshots_by_winner_index:
        augmented: list[InvestigationResultSchema] = []
        for winner_index, item in zip(
            selection.authoritative_indices, results
        ):
            snapshots = snapshots_by_winner_index.get(winner_index)
            if not snapshots:
                augmented.append(item)
                continue
            details = dict(item.details)
            details["superseded_result_snapshots"] = snapshots
            augmented.append(item.model_copy(update={"details": details}))
        results = augmented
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

    deps = dependencies or _default_dependencies()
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
    return serialize_orchestrator_result(result)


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


def _resolve_investigation_id(
    alert: AlertSchema,
    explicit_investigation_id: str | None = None,
) -> str | None:
    """Resolve the real investigation identity available to the Orchestrator.

    Precedence (no value is ever fabricated):
    1. the explicit ``investigation_id`` argument, when the caller supplies
       the durable queue/worker identity;
    2. ``alert.details["investigation_id"]`` — a value already embedded in
       the alert envelope handed to the Orchestrator (e.g. a direct/library
       caller that records the originating investigation on the alert).

    Returns ``None`` when neither source carries a value. Note: the current
    queue production path creates the ID during alert ingestion, enqueues it
    as a separate ARQ job argument, and does not embed it in the alert
    envelope, so on that path only source (1) can supply it (see the Worker
    handoff point in ``run_investigation_job``/``_invoke_runner``).
    """
    if explicit_investigation_id is not None and str(
        explicit_investigation_id
    ).strip():
        return str(explicit_investigation_id).strip()
    details = getattr(alert, "details", None)
    if isinstance(details, dict):
        raw = details.get("investigation_id")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _accepts_keyword(callable_obj: Any, keyword: str) -> bool:
    """Return True when ``callable_obj`` can receive ``keyword``.

    Keeps the Orchestrator compatible with strict-signature Correlator doubles
    (e.g. test fakes written against the pre-traceability contract) without
    swallowing genuine TypeErrors raised *inside* the Correlator.
    """
    try:
        signature = inspect.signature(callable_obj)
    except (TypeError, ValueError):
        return True
    for parameter in signature.parameters.values():
        if parameter.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if parameter.name == keyword and parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _correlation_skip_reason(orch_result: OrchestratorResult) -> str | None:
    """Return why correlation must be skipped, or None when it may run.

    Only investigations with at least one completed agent execution and no
    outstanding retry requirement are eligible: ``COMPLETED`` and ``PARTIAL``
    (partial keeps the findings of its completed agents). ``PENDING_RETRY``
    results are incomplete by definition, and ``FAILED`` results contain no
    completed agent evidence to correlate.
    """
    if orch_result.retry_required:
        detail = orch_result.stop_reason or "Orchestrator requires retry."
        return (
            f"Orchestrator result requires retry "
            f"(status={orch_result.status}): {detail}"
        )
    if orch_result.status == "PENDING_RETRY":
        return "Orchestrator result is pending retry; correlation skipped."
    if orch_result.status == "FAILED":
        return (
            "Orchestrator failed with no completed agent investigations; "
            "correlation skipped."
        )
    return None


async def ainvestigate_and_correlate(
    alert: AlertSchema,
    orchestrator_dependencies: OrchestratorDependencies | None = None,
    correlator_dependencies: CorrelatorDependencies | None = None,
    *,
    on_progress: ProgressCallback | None = None,
    ingestion_time: datetime | None = None,
    on_orchestrator_completed: Callable[
        [OrchestratorResult], Awaitable[None]
    ]
    | None = None,
    investigation_id: str | None = None,
) -> tuple[OrchestratorResult, CorrelationResult | None]:
    """Run the full Orchestrator -> Correlator pipeline asynchronously.

    ``on_orchestrator_completed`` (when supplied) is awaited with the
    Orchestrator result *before* correlation starts, letting callers durably
    persist the investigation/report first. Its exceptions propagate and
    the Correlator does not run.

    Correlation is skipped (second tuple element ``None``) when the
    Orchestrator result requires retry or failed outright; see
    :func:`_correlation_skip_reason`. A Correlator-stage exception after
    Orchestrator persistence is converted into a FAILED
    ``CorrelationResult`` so the persisted investigation is never lost and
    no false successful correlation is reported.

    ``investigation_id`` is the caller's durable investigation identity
    (e.g. the Worker's queue investigation ID). When not supplied, the
    alert envelope value (``alert.details["investigation_id"]``) is used if
    present. It is propagated into Correlator metadata/results for
    traceability only; it is never invented when no real value is available
    in scope (see :func:`_resolve_investigation_id`).
    """
    from app.modules.correlation.agent import acorrelate_orchestrator_output

    resolved_investigation_id = _resolve_investigation_id(
        alert, investigation_id
    )

    orch_result = await ainvestigate_alert(
        alert,
        orchestrator_dependencies,
        on_progress=on_progress,
    )
    if on_orchestrator_completed is not None:
        await on_orchestrator_completed(orch_result)

    skip_reason = _correlation_skip_reason(orch_result)
    if skip_reason is not None:
        logger.info(
            "Correlation skipped for alert_id=%s investigation_id=%s "
            "orchestrator_status=%s reason=%s",
            orch_result.alert_id,
            resolved_investigation_id,
            orch_result.status,
            skip_reason,
        )
        await _emit_progress(
            on_progress,
            "correlation_skipped",
            {
                "alert_id": orch_result.alert_id,
                "investigation_id": resolved_investigation_id,
                "orchestrator_status": orch_result.status,
                "reason": skip_reason,
            },
        )
        return orch_result, None

    await _emit_progress(
        on_progress,
        "correlating",
        {
            "alert_id": orch_result.alert_id,
            "investigation_id": resolved_investigation_id,
            "orchestrator_status": orch_result.status,
        },
    )
    try:
        # Only pass investigation_id when a real value was resolved and the
        # target callable accepts it: keeps strict-signature Correlator doubles
        # (test fakes implementing the pre-traceability contract) working
        # without swallowing real errors; the real Correlator defaults it to
        # None when unavailable.
        corr_kwargs: dict[str, Any] = {}
        if (
            resolved_investigation_id is not None
            and _accepts_keyword(
                acorrelate_orchestrator_output, "investigation_id"
            )
        ):
            corr_kwargs["investigation_id"] = resolved_investigation_id
        try:
            corr_result = await acorrelate_orchestrator_output(
                orch_result,
                correlator_dependencies,
                alert=alert,
                ingestion_time=ingestion_time,
                **corr_kwargs,
            )
        except TypeError as exc:
            # A double wrapped in a Mock advertises **kwargs but its
            # side_effect may still enforce the older strict signature. Retry
            # only for that exact incompatibility; genuine Correlator
            # TypeErrors must still fail/recover normally.
            if (
                "investigation_id" in corr_kwargs
                and "unexpected keyword argument 'investigation_id'" in str(exc)
            ):
                corr_kwargs.pop("investigation_id", None)
                corr_result = await acorrelate_orchestrator_output(
                    orch_result,
                    correlator_dependencies,
                    alert=alert,
                    ingestion_time=ingestion_time,
                    **corr_kwargs,
                )
            else:
                raise
    except Exception as exc:  # noqa: BLE001 - degrade, never lose the investigation
        from uuid import uuid4

        from app.modules.correlation.schemas.reports import CorrelationResult

        logger.exception(
            "Correlator stage failed for alert_id=%s investigation_id=%s "
            "after Orchestrator persistence",
            orch_result.alert_id,
            resolved_investigation_id,
        )
        message = f"Correlator failed: {type(exc).__name__}: {exc}"
        corr_result = CorrelationResult(
            correlation_run_id=(
                f"CORR-RUN-{resolved_investigation_id}"
                if resolved_investigation_id
                else f"CORR-RUN-{uuid4().hex[:10].upper()}"
            ),
            alert_id=orch_result.alert_id,
            investigation_id=resolved_investigation_id,
            status="FAILED",
            errors=[message],
            analysis_summary=message,
        )
    await _emit_progress(
        on_progress,
        "correlation_completed",
        {
            "alert_id": orch_result.alert_id,
            "investigation_id": resolved_investigation_id,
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
    on_orchestrator_completed: Callable[
        [OrchestratorResult], Awaitable[None]
    ]
    | None = None,
    investigation_id: str | None = None,
) -> dict[str, Any]:
    """Official async pipeline entry point for Message Queue -> Orchestrator -> Correlator.

    The returned dict keeps the legacy ``report``/``correlation`` keys and
    also exposes the Orchestrator fields at top level (``results``,
    ``outcomes``, ``llm_events``…) so durable report persistence can extract
    its columns, plus explicit ``orchestrator_status`` /
    ``correlation_status`` so the two stages are never conflated.

    When correlation is skipped (retry-required/failed Orchestrator result),
    ``correlation`` is ``None``, ``correlation_status`` is ``"skipped"`` and
    ``correlation_skip_reason`` explains why — a skipped correlation is never
    reported as a successful one. The payload ``status`` stays the external
    Orchestrator status, preserving the Worker contract.
    """
    orch_result, corr_result = await ainvestigate_and_correlate(
        alert,
        orchestrator_dependencies,
        correlator_dependencies,
        on_progress=on_progress,
        ingestion_time=ingestion_time,
        on_orchestrator_completed=on_orchestrator_completed,
        investigation_id=investigation_id,
    )
    orch_payload = orch_result.model_dump(mode="json")
    external_status = _EXTERNAL_STATUS_MAP[orch_result.status]
    skip_reason = _correlation_skip_reason(orch_result)
    payload: dict[str, Any] = {
        **orch_payload,
        "status": external_status,
        "report": orch_payload,
        "orchestrator_status": external_status,
        "correlation_status": (
            corr_result.status.lower() if corr_result is not None else "skipped"
        ),
        "correlation": (
            corr_result.model_dump(mode="json") if corr_result is not None else None
        ),
        "correlation_skipped": corr_result is None,
        "correlation_skip_reason": skip_reason if corr_result is None else None,
    }
    resolved_investigation_id = _resolve_investigation_id(
        alert, investigation_id
    )
    if resolved_investigation_id:
        payload["investigation_id"] = resolved_investigation_id
    if orch_result.stop_reason:
        payload["error"] = orch_result.stop_reason
    elif (
        corr_result is not None
        and corr_result.status == "FAILED"
        and corr_result.errors
    ):
        payload["error"] = corr_result.errors[0]
    return payload


def investigate_and_correlate(
    alert: AlertSchema,
    orchestrator_dependencies: OrchestratorDependencies | None = None,
    correlator_dependencies: CorrelatorDependencies | None = None,
    *,
    ingestion_time: datetime | None = None,
    on_orchestrator_completed: Callable[
        [OrchestratorResult], Awaitable[None]
    ]
    | None = None,
    investigation_id: str | None = None,
) -> tuple[OrchestratorResult, CorrelationResult | None]:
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
                on_orchestrator_completed=on_orchestrator_completed,
                investigation_id=investigation_id,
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
                on_orchestrator_completed=on_orchestrator_completed,
                investigation_id=investigation_id,
            ),
        ).result()
