"""Public async/sync entry points for the ThreatWeave Correlator Agent."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from datetime import datetime
import logging
from typing import Any
from uuid import uuid4

from app.modules.correlation.graph import (
    _resolve_repository,
    build_correlator_graph,
)
from app.modules.correlation.schemas.findings import CorrelatorInput
from app.modules.correlation.schemas.reports import CorrelationResult
from app.modules.correlation.services.extraction_service import (
    compute_orchestrator_idempotency_key,
    extract_normalized_findings,
)
from app.modules.correlation.services.search_service import CorrelationSearchConfig
from app.modules.correlation.state import CorrelatorDependencies, CorrelatorState
from app.modules.orchestration.models import OrchestratorResult
from app.schemas.alerts import AlertSchema

logger = logging.getLogger(__name__)


async def acorrelate_orchestrator_output(
    orchestrator_output: OrchestratorResult | dict[str, Any] | CorrelatorInput,
    dependencies: CorrelatorDependencies | None = None,
    *,
    alert: AlertSchema | None = None,
    ingestion_time: datetime | None = None,
    investigation_id: str | None = None,
) -> CorrelationResult:
    """Run the LangGraph Correlator asynchronously on an Orchestrator output.

    ``investigation_id`` (when the caller supplies the durable queue/worker
    investigation identity) is propagated into graph state, findings details
    and the returned ``CorrelationResult`` for end-to-end traceability. It is
    never invented: absent stays ``None``.
    """
    if isinstance(orchestrator_output, CorrelatorInput):
        corr_input = orchestrator_output
        resolved_investigation_id = (
            investigation_id or corr_input.investigation_id
        )
        if (
            resolved_investigation_id
            and resolved_investigation_id != corr_input.investigation_id
        ):
            corr_input = corr_input.model_copy(
                update={"investigation_id": resolved_investigation_id}
            )
    else:
        corr_input = CorrelatorInput.from_orchestrator_output(
            orchestrator_output,
            alert=alert,
            ingestion_time=ingestion_time,
            investigation_id=investigation_id,
        )
        resolved_investigation_id = corr_input.investigation_id

    if corr_input.correlation_run_id:
        run_id = corr_input.correlation_run_id
    elif resolved_investigation_id:
        # Deterministic per originating investigation: retries of the same
        # investigation reuse the run identity; distinct investigations
        # (even for the same alert) get distinct run IDs.
        run_id = f"CORR-RUN-{resolved_investigation_id}"
    else:
        run_id = f"CORR-RUN-{uuid4().hex[:10].upper()}"
    logger.info(
        "Correlation starting investigation_id=%s alert_id=%s correlation_run_id=%s",
        resolved_investigation_id,
        corr_input.orchestrator_result.alert_id,
        run_id,
    )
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
        "investigation_id": resolved_investigation_id,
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
    # Serialize concurrent processing of the same finalized investigation
    # when the repository supports it (PostgreSQL advisory lock), so retries
    # cannot create duplicate incidents. The lock is held across graph
    # execution and the idempotency-record save.
    lock_key = compute_orchestrator_idempotency_key(
        corr_input.orchestrator_result, resolved_investigation_id
    )
    lock_fn = getattr(repo, "correlation_lock", None)
    lock_ctx = lock_fn(lock_key) if callable(lock_fn) else nullcontext()

    async with lock_ctx:
        try:
            final_state = await graph.ainvoke(
                initial_state,
                config={"recursion_limit": recursion_limit},
            )
        except Exception as exc:  # noqa: BLE001
            fallback_warnings: list[str] = []
            try:
                fallback_findings, fallback_ctx, _ = extract_normalized_findings(
                    corr_input
                )
                fallback_warnings = list(fallback_ctx.validation_warnings)
            except Exception:  # noqa: BLE001
                fallback_findings = []
            failed_result = CorrelationResult(
                correlation_run_id=run_id,
                alert_id=corr_input.orchestrator_result.alert_id,
                investigation_id=resolved_investigation_id,
                status="FAILED",
                unassigned_findings=fallback_findings,
                warnings=fallback_warnings,
                errors=[f"Correlator workflow failed: {type(exc).__name__}: {exc}"],
                analysis_summary=f"Correlator workflow failed: {type(exc).__name__}: {exc}",
            )
            # Persist the FAILED run with its real status (best-effort):
            # a record-save failure must not hide the original failure.
            if lock_key:
                try:
                    await repo.save_correlation_run(lock_key, failed_result)
                except Exception as save_exc:  # noqa: BLE001
                    failed_result.warnings.append(
                        "Failed to record FAILED correlation run: "
                        f"{type(save_exc).__name__}: {save_exc}"
                    )
            return failed_result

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
            investigation_id=resolved_investigation_id,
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

        # Persist the correlation run with its REAL status (COMPLETED,
        # PARTIAL or FAILED). Only COMPLETED runs act as idempotent replay
        # records (see graph ingest); PARTIAL/FAILED records are stored for
        # audit/recovery and are overwritten by a later successful run for
        # the same key — repositories additionally refuse to overwrite a
        # stored COMPLETED run with a non-COMPLETED one.
        #
        # A clean COMPLETED therefore still requires the record: if it
        # cannot be saved, the result is downgraded to PARTIAL (never clean
        # COMPLETED). For PARTIAL/FAILED results a save failure is surfaced
        # as a warning without masking the original failure or relabeling it.
        if final_state.get("idempotency_key"):
            try:
                await repo.save_correlation_run(final_state["idempotency_key"], result)
            except Exception as exc:  # noqa: BLE001
                if result.status == "COMPLETED":
                    result.status = "PARTIAL"
                    result.errors.append(
                        "Failed to record correlation run idempotency key: "
                        f"{type(exc).__name__}: {exc}"
                    )
                result.warnings.append(
                    "Failed to record correlation run idempotency key "
                    f"(status={result.status}): {type(exc).__name__}: {exc}"
                )

        return result


def correlate_orchestrator_output(
    orchestrator_output: OrchestratorResult | dict[str, Any] | CorrelatorInput,
    dependencies: CorrelatorDependencies | None = None,
    *,
    alert: AlertSchema | None = None,
    ingestion_time: datetime | None = None,
    investigation_id: str | None = None,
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
                investigation_id=investigation_id,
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
                investigation_id=investigation_id,
            ),
        ).result()


async def run_correlator(
    orchestrator_output: OrchestratorResult | dict[str, Any] | CorrelatorInput,
    dependencies: CorrelatorDependencies | None = None,
    *,
    alert: AlertSchema | None = None,
    ingestion_time: datetime | None = None,
    investigation_id: str | None = None,
) -> dict[str, Any]:
    """Official async public entry point returning serialized CorrelationResult."""
    result = await acorrelate_orchestrator_output(
        orchestrator_output,
        dependencies,
        alert=alert,
        ingestion_time=ingestion_time,
        investigation_id=investigation_id,
    )
    return {
        "status": result.status.lower(),
        "correlation": result.model_dump(mode="json"),
    }
