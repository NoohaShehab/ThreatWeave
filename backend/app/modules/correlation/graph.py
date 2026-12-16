"""Explicit LangGraph workflow for the ThreatWeave Correlator Agent."""
from __future__ import annotations

import asyncio
import json
from typing import Any
from uuid import uuid4

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langgraph.graph import END, START, StateGraph

from app.modules.correlation.llm import (
    CorrelatorLLMConfig,
    CorrelatorLLMRouter,
    _categorize_error,
    _sanitize_error,
)
from app.modules.correlation.prompts.correlation_prompt import (
    CORRELATOR_REASONING_SYSTEM_PROMPT,
    CORRELATOR_TOOL_SYSTEM_PROMPT,
    build_correlation_payload,
)
from app.modules.correlation.repositories.base import FindingsRepository
from app.modules.correlation.repositories.factory import create_findings_repository
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.reports import (
    CorrelationDecisionDraft,
    CorrelationResult,
    CorrelatorLLMProviderEvent,
)
from app.modules.correlation.services.extraction_service import (
    extract_normalized_findings,
)
from app.modules.correlation.services.incident_service import (
    IncidentPersistenceService,
)
from app.modules.correlation.services.report_service import IncidentReportService
from app.modules.correlation.services.search_service import (
    CorrelationSearchConfig,
    HistoricalSearchService,
    resolve_anchor_time,
)
from app.modules.correlation.services.validation_service import (
    validate_correlation_draft,
)
from app.modules.correlation.state import CorrelatorDependencies, CorrelatorState
from app.modules.correlation.tools.search_tools import CorrelationSearchToolContext


def _resolve_repository(deps: CorrelatorDependencies) -> FindingsRepository:
    if deps.repository is not None:
        return deps.repository
    return create_findings_repository(
        storage_backend=deps.storage_backend,
        mock_file_path=deps.mock_file_path,
        postgres_pool=deps.postgres_pool,
    )


def _resolve_llm_router(deps: CorrelatorDependencies) -> Any:
    if deps.llm_router is not None:
        return deps.llm_router
    config = deps.llm_config or CorrelatorLLMConfig.from_env()
    return CorrelatorLLMRouter(
        config=config,
        groq_client=deps.groq_client,
        gemini_client=deps.gemini_client,
        litellm_client=deps.litellm_client,
    )


def _resolve_tool_clients(
    deps: CorrelatorDependencies,
    llm_router: Any,
) -> list[tuple[str, Any]]:
    if not isinstance(llm_router, CorrelatorLLMRouter):
        return []
    candidates = llm_router.resolve_tool_clients()
    valid: list[tuple[str, Any]] = []
    for provider, client in candidates:
        if client is None:
            continue
        if deps.enable_tool_calling is True:
            if callable(getattr(client, "bind_tools", None)):
                valid.append((provider, client))
        elif isinstance(client, BaseChatModel):
            valid.append((provider, client))
    return valid


def _should_run_tool_loop(
    deps: CorrelatorDependencies,
    llm_router: Any,
    candidate_findings: list[NormalizedFinding],
    candidate_incidents: list[IncidentRecord],
    tool_rounds_used: int = 0,
) -> bool:
    if deps.max_tool_rounds <= 0 or tool_rounds_used >= deps.max_tool_rounds:
        return False
    if not candidate_findings and not candidate_incidents:
        return False
    if deps.enable_tool_calling is False:
        return False
    return bool(_resolve_tool_clients(deps, llm_router))


def build_correlator_graph(
    dependencies: CorrelatorDependencies | None = None,
):
    """Compile the LangGraph workflow for the ThreatWeave Correlator."""
    deps = dependencies or CorrelatorDependencies()
    repository = _resolve_repository(deps)
    search_config = deps.search_config or CorrelationSearchConfig.from_env()
    llm_router = _resolve_llm_router(deps)
    search_service = HistoricalSearchService(repository, search_config)

    async def ingest_and_extract(state: CorrelatorState) -> dict[str, Any]:
        correlator_input = state["correlator_input"]
        new_findings, context_summary, idempotency_key = extract_normalized_findings(
            correlator_input
        )
        validation_warnings = list(context_summary.validation_warnings)

        # Check idempotency replay before modifying any records
        try:
            prior = await repository.get_correlation_run(idempotency_key)
        except Exception as exc:  # noqa: BLE001
            prior = None
            return {
                "idempotency_key": idempotency_key,
                "context_summary": context_summary,
                "new_findings": new_findings,
                "unassigned_findings": new_findings,
                "warnings": [*state.get("warnings", []), *validation_warnings],
                "errors": [
                    f"Repository lookup failed during idempotency check: {type(exc).__name__}: {exc}"
                ],
                "status": "FAILED",
            }

        # Only a previously COMPLETED run is replayable. PARTIAL/FAILED runs
        # are persisted for audit but must be retried/recovered below (the
        # partial-recovery branch regenerates reports without duplicating
        # incidents), never replayed as if successful.
        if prior is not None and prior.status in {"COMPLETED", "IDEMPOTENT_REPLAY"}:
            requested_investigation_id = state.get("investigation_id")
            replay_warnings = [
                *prior.warnings,
                *validation_warnings,
                "Idempotent replay: identical Orchestrator output was already correlated.",
            ]

            # Correlation runs are keyed by content *and* investigation
            # identity (when supplied), so a different investigation produces
            # a distinct run instead of overwriting this one. If a legacy or
            # externally-derived key still collides despite a different
            # requested identity, never overwrite the persisted association:
            # return it and surface the limitation explicitly.
            if (
                requested_investigation_id is not None
                and requested_investigation_id != prior.investigation_id
            ):
                replay_warnings.append(
                    "Idempotent replay content is already associated with "
                    f"investigation {prior.investigation_id!r}; preserving the "
                    "persisted association instead of overwriting it with "
                    f"{requested_investigation_id!r}."
                )

            replay_data = prior.model_dump()
            replay_data.update(
                {
                    # Return the persisted run identity/association exactly so
                    # callers cannot observe a returned result that claims an
                    # association the repository does not store.
                    "correlation_run_id": prior.correlation_run_id,
                    "investigation_id": prior.investigation_id,
                    "status": "IDEMPOTENT_REPLAY",
                    "warnings": replay_warnings,
                }
            )
            replay = CorrelationResult.model_validate(replay_data)
            return {
                "idempotency_key": idempotency_key,
                "context_summary": context_summary,
                "new_findings": new_findings,
                "idempotent_replay_result": replay,
                "status": "IDEMPOTENT_REPLAY",
            }

        # Check partial-completion recovery: if findings were already linked to incidents in a partial run
        # (e.g. report generation failed previously), recover by regenerating reports without re-calling LLM.
        try:
            persisted_matches = []
            for f in new_findings:
                p = await repository.get_finding(f.finding_id)
                if p is not None and p.idempotency_key == idempotency_key:
                    persisted_matches.append(p)
        except Exception:  # noqa: BLE001
            persisted_matches = []

        if (
            new_findings
            and len(persisted_matches) == len(new_findings)
            and any(p.incident_id is not None for p in persisted_matches)
        ):
            recovered_incidents: list[IncidentRecord] = []
            seen_inc_ids: set[str] = set()
            for p in persisted_matches:
                if p.incident_id and p.incident_id not in seen_inc_ids:
                    inc = await repository.get_incident(p.incident_id)
                    if inc is not None:
                        seen_inc_ids.add(inc.incident_id)
                        recovered_incidents.append(inc)
            if recovered_incidents:
                unassigned_recovered = [
                    p for p in persisted_matches if p.incident_id is None
                ]
                return {
                    "idempotency_key": idempotency_key,
                    "context_summary": context_summary,
                    "new_findings": persisted_matches,
                    "partial_recovery_mode": True,
                    "incidents": recovered_incidents,
                    "updated_incident_ids": [i.incident_id for i in recovered_incidents],
                    "unassigned_findings": unassigned_recovered,
                    "warnings": [
                        *state.get("warnings", []),
                        *validation_warnings,
                        "Recovered from partial prior correlation run; attempting incident report regeneration without duplicating records.",
                    ],
                }

        anchor_time, anchor_missing = resolve_anchor_time(new_findings)
        warnings = [*state.get("warnings", []), *validation_warnings]
        if anchor_missing:
            warnings.append(
                "Event timestamp missing across all findings; using ingestion_time strictly as search anchor."
            )
        if context_summary.status in {"PARTIAL", "FAILED", "PENDING_RETRY"}:
            warnings.append(
                f"Orchestrator completed with status={context_summary.status}; partial or missing agent telemetry preserved."
            )

        return {
            "idempotency_key": idempotency_key,
            "context_summary": context_summary,
            "new_findings": new_findings,
            "anchor_time": anchor_time,
            "anchor_time_missing": anchor_missing,
            "warnings": warnings,
        }

    def route_after_ingest(state: CorrelatorState) -> str:
        if state.get("idempotent_replay_result") is not None:
            return END
        if state.get("errors"):
            return END
        if state.get("partial_recovery_mode"):
            return "generate_reports"
        return "search_candidates"

    async def search_candidates(state: CorrelatorState) -> dict[str, Any]:
        search_round = state.get("search_round", 0)
        new_findings = state["new_findings"]
        anchor_time = state["anchor_time"]
        assert anchor_time is not None

        new_ids = {f.finding_id for f in new_findings}
        try:
            findings, incidents, record = await search_service.execute_search(
                round_number=search_round,
                anchor_time=anchor_time,
                justification=state.get("search_justification")
                or "Initial default lookback search",
                requested_lookback_seconds=state.get("requested_lookback_seconds"),
                entities=state.get("search_entities") or None,
                exclude_finding_ids=new_ids,
            )
        except Exception as exc:  # noqa: BLE001
            # Preserve new findings safely even if historical search read fails.
            for f in new_findings:
                try:
                    await repository.save_finding(f)
                except Exception:  # noqa: BLE001
                    pass
            return {
                "errors": [
                    *state.get("errors", []),
                    f"Historical repository search failed: {type(exc).__name__}: {exc}",
                ],
                "unassigned_findings": new_findings,
                "status": "FAILED",
            }

        existing_findings = {
            f.finding_id: f for f in state.get("candidate_findings", [])
        }
        for f in findings:
            existing_findings[f.finding_id] = f

        existing_incidents = {
            i.incident_id: i for i in state.get("candidate_incidents", [])
        }
        for inc in incidents:
            existing_incidents[inc.incident_id] = inc

        warnings = list(state.get("warnings", []))
        if record is not None and record.clamped_to_max:
            warnings.append(
                f"Requested lookback exceeded configured CORRELATION_MAX_LOOKBACK ({search_config.max_lookback_seconds}s) and was clamped."
            )

        return {
            "candidate_findings": list(existing_findings.values()),
            "candidate_incidents": list(existing_incidents.values()),
            "search_history": list(search_service.search_history),
            "needs_search_expansion": False,
            "warnings": warnings,
        }

    def route_after_search(state: CorrelatorState) -> str:
        if state.get("status") == "FAILED" and state.get("errors"):
            return END
        if _should_run_tool_loop(
            deps,
            llm_router,
            state.get("candidate_findings", []),
            state.get("candidate_incidents", []),
            tool_rounds_used=state.get("tool_rounds_used", 0),
        ):
            return "tool_investigate"
        return "reason_correlation"

    async def tool_investigate(state: CorrelatorState) -> dict[str, Any]:
        """Bounded optional tool-calling phase for inspecting historical evidence."""
        new_findings = state["new_findings"]
        candidate_findings = state.get("candidate_findings", [])
        candidate_incidents = state.get("candidate_incidents", [])
        anchor_time = state["anchor_time"]
        assert anchor_time is not None

        tool_rounds_used = state.get("tool_rounds_used", 0)
        remaining_tool_rounds = max(0, deps.max_tool_rounds - tool_rounds_used)
        if remaining_tool_rounds <= 0:
            return {}

        ctx = CorrelationSearchToolContext(
            repository=repository,
            search_service=search_service,
            anchor_time=anchor_time,
            new_finding_ids={f.finding_id for f in new_findings},
            new_findings=new_findings,
            max_tool_calls=deps.max_tool_calls,
        )
        ctx.register_candidates(candidate_findings, candidate_incidents)
        tools = ctx.build_tools()
        tools_by_name = {t.name: t for t in tools}

        client_candidates = _resolve_tool_clients(deps, llm_router)
        if not client_candidates:
            return {}

        payload = build_correlation_payload(
            new_findings=new_findings,
            candidate_findings=candidate_findings,
            candidate_incidents=candidate_incidents,
            search_history=state.get("search_history", []),
            max_lookback_seconds=search_config.max_lookback_seconds,
            max_search_rounds=search_config.max_search_rounds,
            search_round=state.get("search_round", 0),
        )
        messages: list[AnyMessage] = [
            SystemMessage(content=CORRELATOR_TOOL_SYSTEM_PROMPT),
            HumanMessage(
                content=(
                    "<untrusted_telemetry_json>\n"
                    f"{json.dumps(payload, default=str)}\n"
                    "</untrusted_telemetry_json>"
                )
            ),
        ]

        observations: list[dict[str, Any]] = list(state.get("tool_observations", []))
        warnings = list(state.get("warnings", []))
        llm_events = list(state.get("llm_events", []))
        seen_calls: set[tuple[str, str]] = {
            (
                str(obs.get("tool", "")),
                json.dumps(obs.get("args") or {}, sort_keys=True, default=str),
            )
            for obs in observations
        }
        active_client_idx = 0
        rounds_executed = 0

        for _round in range(remaining_tool_rounds):
            response = None
            while active_client_idx < len(client_candidates):
                provider_name, client = client_candidates[active_client_idx]
                try:
                    response = await llm_router.ainvoke_tool_step(
                        client=client, tools=tools, messages=messages
                    )
                    llm_events.append(
                        CorrelatorLLMProviderEvent(
                            stage="investigate",
                            round_number=tool_rounds_used + rounds_executed,
                            provider=provider_name,  # type: ignore[arg-type]
                            outcome="succeeded",
                        )
                    )
                    break
                except Exception as exc:  # noqa: BLE001
                    secrets = tuple(
                        secret
                        for secret in (
                            llm_router.config.groq_api_key,
                            llm_router.config.gemini_api_key,
                            llm_router.config.packet_api_key,
                            llm_router.config.primary.api_key
                            if llm_router.config.primary
                            else None,
                            llm_router.config.fallback.api_key
                            if llm_router.config.fallback
                            else None,
                        )
                        if secret
                    )
                    llm_events.append(
                        CorrelatorLLMProviderEvent(
                            stage="investigate",
                            round_number=tool_rounds_used + rounds_executed,
                            provider=provider_name,  # type: ignore[arg-type]
                            outcome="failed",
                            error_category=_categorize_error(exc),
                            error_message=_sanitize_error(exc, secrets),
                        )
                    )
                    warnings.append(
                        f"Tool investigation step failed on {provider_name}: {type(exc).__name__}"
                    )
                    active_client_idx += 1

            if response is None:
                break

            rounds_executed += 1
            messages.append(response)
            tool_calls = getattr(response, "tool_calls", None) or []
            if not tool_calls:
                break

            for tc in tool_calls:
                name = tc.get("name", "")
                args = tc.get("args") or {}
                call_id = tc.get("id") or f"call-{uuid4().hex[:6]}"
                sig = (name, json.dumps(args, sort_keys=True, default=str))
                if sig in seen_calls:
                    output_str = json.dumps(
                        {"note": "Duplicate identical tool call skipped."}
                    )
                elif name not in tools_by_name:
                    output_str = json.dumps({"error": f"Unknown tool {name!r}."})
                else:
                    seen_calls.add(sig)
                    try:
                        raw_out = await asyncio.wait_for(
                            tools_by_name[name].ainvoke(args),
                            timeout=deps.tool_timeout_seconds,
                        )
                        output_str = str(raw_out)
                    except (TimeoutError, asyncio.TimeoutError):
                        warnings.append(
                            f"Tool {name!r} timed out after {deps.tool_timeout_seconds}s."
                        )
                        output_str = json.dumps(
                            {
                                "error": f"Tool {name!r} timed out after {deps.tool_timeout_seconds}s."
                            }
                        )
                    except Exception as exc:  # noqa: BLE001
                        output_str = json.dumps(
                            {"error": f"Tool execution failed: {type(exc).__name__}: {exc}"}
                        )
                observations.append({"tool": name, "args": args, "output": output_str[:1500]})
                messages.append(ToolMessage(content=output_str, tool_call_id=call_id))

        synced_round = max(
            state.get("search_round", 0),
            max(0, len(search_service.search_history) - 1),
        )
        return {
            "candidate_findings": list(ctx.retrieved_findings.values()),
            "candidate_incidents": list(ctx.retrieved_incidents.values()),
            "search_history": list(search_service.search_history),
            "search_round": synced_round,
            "tool_rounds_used": tool_rounds_used + rounds_executed,
            "tool_observations": observations,
            "llm_events": llm_events,
            "warnings": warnings,
        }

    async def reason_correlation(state: CorrelatorState) -> dict[str, Any]:
        search_round = state.get("search_round", 0)
        payload = build_correlation_payload(
            new_findings=state["new_findings"],
            candidate_findings=state.get("candidate_findings", []),
            candidate_incidents=state.get("candidate_incidents", []),
            search_history=state.get("search_history", []),
            max_lookback_seconds=search_config.max_lookback_seconds,
            max_search_rounds=search_config.max_search_rounds,
            search_round=search_round,
            tool_observations=state.get("tool_observations", []),
        )

        draft, source, events = await llm_router.ainvoke_structured(
            stage="correlate",
            round_number=search_round,
            system_prompt=CORRELATOR_REASONING_SYSTEM_PROMPT,
            user_payload=payload,
            schema_cls=CorrelationDecisionDraft,
        )
        all_events = [*state.get("llm_events", []), *events]

        if draft is None or source is None:
            # Preserve findings on LLM outage; never fabricate correlation decisions.
            for f in state["new_findings"]:
                try:
                    await repository.save_finding(f)
                except Exception:  # noqa: BLE001
                    pass
            return {
                "llm_events": all_events,
                "llm_failed": True,
                "unassigned_findings": state["new_findings"],
                "status": "FAILED",
                "errors": [
                    *state.get("errors", []),
                    "All Correlator LLM providers failed or returned invalid structured output.",
                ],
            }

        expansion = draft.search_expansion
        used_rounds = len(search_service.search_history)
        if (
            expansion is not None
            and expansion.needs_wider_search
            and used_rounds < search_config.max_search_rounds
        ):
            justification = expansion.justification.strip()
            if not justification:
                warnings = [
                    *state.get("warnings", []),
                    "Ignored historical search expansion request without justification.",
                ]
                return {
                    "decision_draft": draft,
                    "llm_events": all_events,
                    "needs_search_expansion": False,
                    "warnings": warnings,
                }
            return {
                "decision_draft": draft,
                "llm_events": all_events,
                "search_round": used_rounds,
                "requested_lookback_seconds": expansion.requested_lookback_seconds
                or search_config.max_lookback_seconds,
                "search_justification": justification,
                "search_entities": expansion.focus_entities,
                "needs_search_expansion": True,
            }

        warnings = list(state.get("warnings", []))
        if expansion is not None and expansion.needs_wider_search:
            warnings.append(
                "Maximum historical search rounds reached; finalized correlation with available evidence."
            )

        return {
            "decision_draft": draft,
            "llm_events": all_events,
            "needs_search_expansion": False,
            "warnings": warnings,
        }

    def route_after_reason(state: CorrelatorState) -> str:
        if state.get("llm_failed"):
            return END
        if state.get("needs_search_expansion"):
            return "search_candidates"
        return "validate_and_persist"

    async def validate_and_persist(state: CorrelatorState) -> dict[str, Any]:
        draft = state.get("decision_draft")
        assert draft is not None
        new_findings = state["new_findings"]
        candidate_findings = state.get("candidate_findings", [])
        candidate_incidents = state.get("candidate_incidents", [])

        plan = validate_correlation_draft(
            draft,
            new_findings=new_findings,
            candidate_findings=candidate_findings,
            candidate_incidents=candidate_incidents,
        )
        persistence = IncidentPersistenceService(repository)
        (
            touched_incidents,
            created_ids,
            updated_ids,
            unassigned,
            persist_errors,
        ) = await persistence.persist_plan(
            plan,
            new_findings=new_findings,
            candidate_findings=candidate_findings,
        )

        warnings = [*state.get("warnings", []), *plan.warnings]
        errors = [*state.get("errors", []), *persist_errors]

        return {
            "validated_plan": plan,
            "incidents": touched_incidents,
            "created_incident_ids": created_ids,
            "updated_incident_ids": updated_ids,
            "unassigned_findings": unassigned,
            "uncertain_relationships": plan.uncertain_relationships,
            "merge_recommendations": plan.merge_recommendations,
            "warnings": warnings,
            "errors": errors,
        }

    async def generate_reports(state: CorrelatorState) -> dict[str, Any]:
        incidents = state.get("incidents", [])
        report_service = IncidentReportService(
            repository, reports_dir=deps.reports_dir
        )
        updated_incidents: list[IncidentRecord] = []
        warnings = list(state.get("warnings", []))
        seen_inc_ids: set[str] = set()

        fallback_by_id = {
            f.finding_id: f
            for f in (
                *state.get("candidate_findings", []),
                *state["new_findings"],
            )
        }

        for raw_inc in incidents:
            if raw_inc.incident_id in seen_inc_ids:
                continue
            seen_inc_ids.add(raw_inc.incident_id)
            inc = await repository.get_incident(raw_inc.incident_id) or raw_inc
            all_findings = []
            for fid in inc.finding_ids:
                found = await repository.get_finding(fid)
                if found is None:
                    found = fallback_by_id.get(fid)
                if found is not None:
                    all_findings.append(found)
            updated_inc, rep_warnings = await report_service.generate_and_save_report(
                inc, all_findings
            )
            updated_incidents.append(updated_inc)
            warnings.extend(rep_warnings)

        errors = list(state.get("errors", []))
        any_report_failed = any(
            inc.report.status == "FAILED" for inc in updated_incidents
        )
        if errors or any_report_failed:
            status = "PARTIAL" if (updated_incidents or state.get("unassigned_findings")) else "FAILED"
        else:
            status = "COMPLETED"

        return {
            "incidents": updated_incidents,
            "warnings": warnings,
            "status": status,
        }

    builder = StateGraph(CorrelatorState)
    builder.add_node("ingest_and_extract", ingest_and_extract)
    builder.add_node("search_candidates", search_candidates)
    builder.add_node("tool_investigate", tool_investigate)
    builder.add_node("reason_correlation", reason_correlation)
    builder.add_node("validate_and_persist", validate_and_persist)
    builder.add_node("generate_reports", generate_reports)

    builder.add_edge(START, "ingest_and_extract")
    builder.add_conditional_edges(
        "ingest_and_extract",
        route_after_ingest,
        {
            "search_candidates": "search_candidates",
            "generate_reports": "generate_reports",
            END: END,
        },
    )
    builder.add_conditional_edges(
        "search_candidates",
        route_after_search,
        {
            "tool_investigate": "tool_investigate",
            "reason_correlation": "reason_correlation",
            END: END,
        },
    )
    builder.add_edge("tool_investigate", "reason_correlation")
    builder.add_conditional_edges(
        "reason_correlation",
        route_after_reason,
        {
            "search_candidates": "search_candidates",
            "validate_and_persist": "validate_and_persist",
            END: END,
        },
    )
    builder.add_edge("validate_and_persist", "generate_reports")
    builder.add_edge("generate_reports", END)

    return builder.compile()
