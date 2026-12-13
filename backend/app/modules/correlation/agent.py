"""Public async/sync entry points for the ThreatWeave Correlator Agent."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any
from uuid import uuid4

from app.modules.correlation.graph import (
    _resolve_repository,
    build_correlator_graph,
)
from app.modules.correlation.schemas.findings import CorrelatorInput
from app.modules.correlation.schemas.reports import CorrelationResult
from app.modules.correlation.services.extraction_service import (
    extract_normalized_findings,
)
from app.modules.correlation.services.search_service import CorrelationSearchConfig
from app.modules.correlation.state import CorrelatorDependencies, CorrelatorState
from app.modules.orchestration.models import OrchestratorResult
from app.schemas.alerts import AlertSchema


async def acorrelate_orchestrator_output(
    orchestrator_output: OrchestratorResult | dict[str, Any] | CorrelatorInput,
    dependencies: CorrelatorDependencies | None = None,
    *,
    alert: AlertSchema | None = None,
    ingestion_time: datetime | None = None,
) -> CorrelationResult:
    """Run the LangGraph Correlator asynchronously on an Orchestrator output."""
    if isinstance(orchestrator_output, CorrelatorInput):
        corr_input = orchestrator_output
    else:
        corr_input = CorrelatorInput.from_orchestrator_output(
            orchestrator_output,
            alert=alert,
            ingestion_time=ingestion_time,
        )

    run_id = corr_input.correlation_run_id or f"CORR-RUN-{uuid4().hex[:10].upper()}"
    raw_deps = dependencies or CorrelatorDependencies()
    repo = _resolve_repository(raw_deps)
    deps = (
        raw_deps
        if raw_deps.repository is repo
        else raw_deps.model_copy(update={"repository": repo})
    )
    search_config = deps.search_config or CorrelationSearchConfig.from_env()
    graph = build_correlator_graph(deps)

    initial_state: CorrelatorState = {
        "correlator_input": corr_input,
        "correlation_run_id": run_id,
        "idempotency_key": "",
        "idempotent_replay_result": None,
        "partial_recovery_mode": False,
        "context_summary": None,
        "new_findings": [],
        "anchor_time": None,
        "anchor_time_missing": False,
        "search_round": 0,
        "tool_rounds_used": 0,
        "requested_lookback_seconds": None,
        "search_justification": "",
        "search_entities": [],
        "candidate_findings": [],
        "candidate_incidents": [],
        "search_history": [],
        "tool_observations": [],
        "decision_draft": None,
        "validated_plan": None,
        "incidents": [],
        "created_incident_ids": [],
        "updated_incident_ids": [],
        "unassigned_findings": [],
        "uncertain_relationships": [],
        "merge_recommendations": [],
        "llm_events": [],
        "warnings": [],
        "errors": [],
        "status": "COMPLETED",
        "llm_failed": False,
        "needs_search_expansion": False,
    }

    recursion_limit = max(25, (search_config.max_search_rounds * 4) + 10)
    try:
        final_state = await graph.ainvoke(
            initial_state,
            config={"recursion_limit": recursion_limit},
        )
    except Exception as exc:  # noqa: BLE001
        try:
            fallback_findings, _, _ = extract_normalized_findings(corr_input)
        except Exception:  # noqa: BLE001
            fallback_findings = []
        return CorrelationResult(
            correlation_run_id=run_id,
            alert_id=corr_input.orchestrator_result.alert_id,
            status="FAILED",
            unassigned_findings=fallback_findings,
            errors=[f"Correlator workflow failed: {type(exc).__name__}: {exc}"],
            analysis_summary=f"Correlator workflow failed: {type(exc).__name__}: {exc}",
        )

    if final_state.get("idempotent_replay_result") is not None:
        return final_state["idempotent_replay_result"]

    final_status = final_state.get("status", "FAILED")
    plan = final_state.get("validated_plan")
    if plan is not None and plan.analysis_summary:
        analysis_summary = plan.analysis_summary
    elif final_state.get("partial_recovery_mode"):
        if final_status == "COMPLETED":
            analysis_summary = (
                "Recovered from partial prior correlation run and regenerated incident reports."
            )
        else:
            analysis_summary = (
                "Recovered from partial prior correlation run, but incident report regeneration did not complete cleanly."
            )
    elif final_state.get("errors"):
        analysis_summary = "; ".join(final_state.get("errors", []))
    else:
        analysis_summary = "Correlation completed."

    result = CorrelationResult(
        correlation_run_id=run_id,
        alert_id=corr_input.orchestrator_result.alert_id,
        status=final_status,
        incidents=list(final_state.get("incidents", [])),
        created_incident_ids=list(final_state.get("created_incident_ids", [])),
        updated_incident_ids=list(final_state.get("updated_incident_ids", [])),
        unassigned_findings=list(final_state.get("unassigned_findings", [])),
        uncertain_relationships=list(final_state.get("uncertain_relationships", [])),
        merge_recommendations=list(final_state.get("merge_recommendations", [])),
        search_history=list(final_state.get("search_history", [])),
        llm_events=list(final_state.get("llm_events", [])),
        warnings=list(final_state.get("warnings", [])),
        errors=list(final_state.get("errors", [])),
        analysis_summary=analysis_summary,
    )

    # Record idempotency only when correlation completed cleanly so failed/partial runs can be retried.
    if result.status == "COMPLETED" and final_state.get("idempotency_key"):
        try:
            repo.save_correlation_run(final_state["idempotency_key"], result)
        except Exception as exc:  # noqa: BLE001
            result.warnings.append(
                f"Failed to record idempotency key: {type(exc).__name__}: {exc}"
            )

    return result


def correlate_orchestrator_output(
    orchestrator_output: OrchestratorResult | dict[str, Any] | CorrelatorInput,
    dependencies: CorrelatorDependencies | None = None,
    *,
    alert: AlertSchema | None = None,
    ingestion_time: datetime | None = None,
) -> CorrelationResult:
    """Synchronous entry point for the ThreatWeave Correlator Agent."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            acorrelate_orchestrator_output(
                orchestrator_output,
                dependencies,
                alert=alert,
                ingestion_time=ingestion_time,
            )
        )

    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(
            asyncio.run,
            acorrelate_orchestrator_output(
                orchestrator_output,
                dependencies,
                alert=alert,
                ingestion_time=ingestion_time,
            ),
        ).result()


async def run_correlator(
    orchestrator_output: OrchestratorResult | dict[str, Any] | CorrelatorInput,
    dependencies: CorrelatorDependencies | None = None,
    *,
    alert: AlertSchema | None = None,
    ingestion_time: datetime | None = None,
) -> dict[str, Any]:
    """Official async public entry point returning serialized CorrelationResult."""
    result = await acorrelate_orchestrator_output(
        orchestrator_output,
        dependencies,
        alert=alert,
        ingestion_time=ingestion_time,
    )
    return {
        "status": result.status.lower(),
        "correlation": result.model_dump(mode="json"),
    }
