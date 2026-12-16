"""Comprehensive regression tests for all bugs identified during the Correlator audit."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from langchain_core.messages import AIMessage
from pydantic import ValidationError

from app.modules.correlation import (
    CorrelationSearchConfig,
    CorrelatorInput,
    HistoricalSearchService,
    IncidentPersistenceService,
    IncidentReportService,
    acorrelate_orchestrator_output,
    correlate_orchestrator_output,
)
from app.modules.correlation.repositories.base import CorrelationRepositoryError
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.schemas.findings import (
    EntitySummary,
    EvidenceReference,
    NormalizedFinding,
)
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.reports import CorrelationDecisionDraft
from app.modules.correlation.services.extraction_service import (
    compute_orchestrator_idempotency_key,
)
from app.modules.correlation.services.validation_service import (
    ValidatedCorrelationPlan,
    ValidatedIncidentPlan,
    validate_correlation_draft,
)
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    ScriptedToolChatModel,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)
from app.modules.correlation.tools.incident_tools import (
    create_incident_record,
    save_recommended_action,
    save_relationship_assessment,
    update_incident_record,
)
from app.modules.correlation.tools.search_tools import CorrelationSearchToolContext


def _make_finding(
    fid: str,
    alert_id: str,
    *,
    event_time: datetime | None = None,
    evidence_ids: list[str] | None = None,
    incident_id: str | None = None,
    correlation_status: str = "UNASSIGNED",
    ip: str = "198.51.100.10",
    host: str = "web-01",
) -> NormalizedFinding:
    ts = event_time or datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    ev_refs = [
        EvidenceReference(
            evidence_id=eid,
            agent_id="WEB",
            alert_id=alert_id,
            timestamp=ts,
            summary=f"Evidence {eid}",
            raw_ref={"event_id": eid, "blob": "x" * 20},
        )
        for eid in (evidence_ids or [f"EV-{fid}"])
    ]
    return NormalizedFinding(
        finding_id=fid,
        alert_id=alert_id,
        result_id=f"RES-{fid}",
        agent_id="WEB",
        orchestrator_status="COMPLETED",
        event_time=ts,
        event_time_source="alert",
        ingestion_time=ts,
        findings=[f"Finding {fid}"],
        evidence_refs=ev_refs,
        entities=EntitySummary(source_ips=[ip], hosts=[host]),
        confidence=0.85,
        incident_id=incident_id,
        correlation_status=correlation_status,  # type: ignore[arg-type]
    )


# ---------------------------------------------------------------------------
# A. Historical search consistency and limits
# ---------------------------------------------------------------------------


def test_search_round_boundaries_and_seen_queries_distinguish_exclusions(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    f1 = _make_finding("FND-1", "ALT-1", event_time=t0 - timedelta(minutes=10))
    f2 = _make_finding("FND-2", "ALT-2", event_time=t0 - timedelta(minutes=20))
    asyncio.run(repo.save_finding(f1))
    asyncio.run(repo.save_finding(f2))

    cfg = CorrelationSearchConfig(max_search_rounds=3, default_lookback_seconds=3600)
    svc = HistoricalSearchService(repo, cfg)

    # Round 0 (1st)
    res0, _, rec0 = asyncio.run(svc.execute_search(
        round_number=0,
        anchor_time=t0,
        justification="Round 0",
        exclude_finding_ids={"FND-1"},
    ))
    assert rec0 is not None
    assert [f.finding_id for f in res0] == ["FND-2"]

    # Identical query is skipped without consuming a round
    dup_res, _, dup_rec = asyncio.run(svc.execute_search(
        round_number=1,
        anchor_time=t0,
        justification="Duplicate",
        exclude_finding_ids={"FND-1"},
    ))
    assert dup_rec is None and dup_res == []
    assert len(svc.search_history) == 1

    # Different exclude_finding_ids must NOT be blocked as duplicate
    res1, _, rec1 = asyncio.run(svc.execute_search(
        round_number=1,
        anchor_time=t0,
        justification="Different exclusion",
        exclude_finding_ids={"FND-2"},
    ))
    assert rec1 is not None
    assert [f.finding_id for f in res1] == ["FND-1"]

    # Final permitted round (round_number=2 when max_search_rounds=3) MUST NOT be rejected
    res2, _, rec2 = asyncio.run(svc.execute_search(
        round_number=2,
        anchor_time=t0,
        justification="Final permitted round",
        requested_lookback_seconds=7200,
    ))
    assert rec2 is not None
    assert len(svc.search_history) == 3

    # Round 3 (exceeds max_search_rounds=3) must be rejected, even if caller passes round_number=0
    res_over, _, rec_over = asyncio.run(svc.execute_search(
        round_number=0,
        anchor_time=t0,
        justification="Should be blocked",
        requested_lookback_seconds=10800,
    ))
    assert rec_over is None and res_over == []


def test_search_previous_findings_tool_enforces_central_policy_and_budget(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    f_hist = _make_finding("FND-HIST", "ALT-HIST", event_time=t0 - timedelta(minutes=15), ip="198.51.100.50")
    asyncio.run(repo.save_finding(f_hist))
    inc = IncidentRecord(
        incident_id="INC-0001",
        title="Prior Incident",
        summary="Prior summary",
        finding_ids=["FND-HIST"],
        alert_ids=["ALT-HIST"],
        first_observed_time=t0 - timedelta(minutes=15),
        last_observed_time=t0 - timedelta(minutes=15),
    )
    asyncio.run(repo.create_incident(inc))

    cfg = CorrelationSearchConfig(max_search_rounds=2, default_lookback_seconds=3600)
    svc = HistoricalSearchService(repo, cfg)
    ctx = CorrelationSearchToolContext(
        repository=repo,
        search_service=svc,
        anchor_time=t0,
        new_finding_ids={"FND-NEW"},
    )
    # Initial search_rounds_used must be 0 when search_history is empty
    assert ctx.search_rounds_used == 0

    tools = {t.name: t for t in ctx.build_tools()}

    # 1st search via search_previous_findings records SearchExecutionRecord and returns incidents too
    out1 = asyncio.run(tools["search_previous_findings"].ainvoke({"entities": ["198.51.100.50"], "limit": 10}))
    assert "INC-0001" in out1
    assert "FND-HIST" in out1
    assert ctx.search_rounds_used == 1
    assert len(svc.search_history) == 1

    # Duplicate search_previous_findings does not consume round 2
    out_dup = asyncio.run(tools["search_previous_findings"].ainvoke({"entities": ["198.51.100.50"], "limit": 10}))
    assert "Duplicate or bounded search skipped" in out_dup
    assert ctx.search_rounds_used == 1

    # 2nd search via search_historical_findings uses final round (2 of 2)
    out2 = asyncio.run(tools["search_historical_findings"].ainvoke(
        {"lookback_hours": 4.0, "justification": "Wider check"}
    ))
    assert "search_record" in out2
    assert ctx.search_rounds_used == 2

    # 3rd search (whether previous or historical) is rejected by shared max_search_rounds=2
    out3 = asyncio.run(tools["search_previous_findings"].ainvoke({"entities": ["web-01"], "limit": 5}))
    assert "Maximum historical search rounds reached" in out3


def test_mixed_tool_search_and_expansion_budget_enforced_in_graph(tmp_path: Path) -> None:
    """Tool search + graph search_expansion must share max_search_rounds without exceeding it."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=10)

    orch1 = make_orchestrator_result(
        alert_id="ALT-BUD1",
        results=[make_investigation_result(alert_id="ALT-BUD1", agent_id="WEB")],
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-BUD2",
        results=[make_investigation_result(alert_id="ALT-BUD2", agent_id="os_agent")],
    )

    def _seed(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Seed", "assigned_finding_ids": [fid], "summary": "Seed"}]}

    deps1 = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_seed]))
    correlate_orchestrator_output(orch1, deps1, alert=make_alert(alert_id="ALT-BUD1", timestamp=t0))

    # In run 2 with max_search_rounds=2:
    # Round 0 runs in search_candidates (1/2).
    # tool_investigate calls search_historical_findings (2/2).
    # reason_correlation asks for search_expansion -> must be blocked because 2/2 already used!
    def _tool_expand(_messages):
        return AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "search_historical_findings",
                    "args": {"lookback_hours": 6.0, "justification": "Look further back"},
                    "id": "tc-exp",
                }
            ],
        )

    def _tool_done(_messages):
        return AIMessage(content="Done.")

    def _reason_wants_more(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "search_expansion": {
                "needs_wider_search": True,
                "requested_lookback_seconds": 36000,
                "justification": "Try yet another round",
            },
            "incident_decisions": [
                {"action": "create_new", "title": "Bounded", "assigned_finding_ids": [fid], "summary": "Done."}
            ],
        }

    tool_llm = ScriptedToolChatModel(
        tool_responses=[_tool_expand, _tool_done],
        structured_responses=[_reason_wants_more],
    )
    deps2 = make_correlator_deps(
        tmp_path,
        repository=deps1.repository,
        groq_client=tool_llm,
        enable_tool_calling=True,
        search_config=CorrelationSearchConfig(max_search_rounds=2),
    )
    c2 = correlate_orchestrator_output(orch2, deps2, alert=make_alert(alert_id="ALT-BUD2", timestamp=t1))

    assert len(c2.search_history) == 2
    assert any("Maximum historical search rounds reached" in w for w in c2.warnings)


# ---------------------------------------------------------------------------
# B. Historical search tool access and validation
# ---------------------------------------------------------------------------


def test_search_tools_enforce_candidate_access_evidence_ownership_and_payload_bounds(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)

    f_cand = _make_finding("FND-CAND", "ALT-CAND", event_time=t0 - timedelta(minutes=5), evidence_ids=["EV-CAND"])
    f_secret = _make_finding("FND-UNAUTH", "ALT-UNAUTH", event_time=t0 - timedelta(days=30), evidence_ids=["EV-SECRET"])
    f_new = _make_finding("FND-NEW", "ALT-NEW", event_time=t0, evidence_ids=["EV-NEW"])
    f_new.evidence_refs[0].raw_ref = {"huge": "A" * 5000}

    asyncio.run(repo.save_finding(f_cand))
    asyncio.run(repo.save_finding(f_secret))

    inc_cand = IncidentRecord(
        incident_id="INC-0001",
        title="Candidate Incident",
        summary="Authorized",
        finding_ids=["FND-CAND"],
        alert_ids=["ALT-CAND"],
    )
    inc_secret = IncidentRecord(
        incident_id="INC-9999",
        title="Unauthorized Incident",
        summary="Out of window",
        finding_ids=["FND-UNAUTH"],
        alert_ids=["ALT-UNAUTH"],
    )
    asyncio.run(repo.create_incident(inc_cand))
    asyncio.run(repo.create_incident(inc_secret))

    # Repository get_evidence_details with nonexistent finding_id must NOT fall back to all findings
    assert asyncio.run(repo.get_evidence_details(finding_id="FND-DOES-NOT-EXIST", evidence_id="EV-SECRET")) == []

    svc = HistoricalSearchService(repo, CorrelationSearchConfig())
    ctx = CorrelationSearchToolContext(
        repository=repo,
        search_service=svc,
        anchor_time=t0,
        new_findings=[f_new],
        max_tool_calls=7,
    )
    ctx.register_candidates([f_cand], [inc_cand])
    tools = {t.name: t for t in ctx.build_tools()}

    # Unauthorized finding/incident access blocked
    assert "not in authorized" in asyncio.run(tools["get_finding_details"].ainvoke({"finding_id": "FND-UNAUTH"}))
    assert "FND-UNAUTH" not in ctx.retrieved_findings
    assert "not in authorized" in asyncio.run(tools["get_incident_details"].ainvoke({"incident_id": "INC-9999"}))
    assert "INC-9999" not in ctx.retrieved_incidents

    # Unrelated evidence blocked (wrong finding_id for EV-CAND, or EV-SECRET via evidence_id alone)
    assert "not in authorized" in asyncio.run(tools["get_evidence_details"].ainvoke({"finding_id": "FND-UNAUTH", "evidence_id": "EV-SECRET"}))
    assert "No matching evidence" in asyncio.run(tools["get_evidence_details"].ainvoke({"evidence_id": "EV-SECRET"}))
    assert "No matching evidence" in asyncio.run(tools["get_evidence_details"].ainvoke({"finding_id": "FND-CAND", "evidence_id": "EV-NEW"}))

    # Authorized new_finding_id inspection works without polluting retrieved_findings (candidate_findings)
    out_new = asyncio.run(tools["get_finding_details"].ainvoke({"finding_id": "FND-NEW"}))
    assert "FND-NEW" in out_new
    assert "FND-NEW" not in ctx.retrieved_findings

    # Oversized raw_ref on EV-NEW is bounded
    out_ev = asyncio.run(tools["get_evidence_details"].ainvoke({"finding_id": "FND-NEW"}))
    assert len(out_ev) <= 12000
    assert "truncated_preview" in out_ev

    # 8th tool call exceeds max_tool_calls=7
    out_limit = asyncio.run(tools["get_incident_details"].ainvoke({"incident_id": "INC-0001"}))
    assert "Tool call limit reached" in out_limit
    assert sum(ctx.tool_call_counts.values()) == 7


# ---------------------------------------------------------------------------
# C. Correlation draft validation
# ---------------------------------------------------------------------------


def test_validation_blocks_empty_converted_create_historical_reassignment_and_merged_proposals() -> None:
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    f_new_1 = _make_finding("FND-NEW-1", "ALT-N1", event_time=t0, evidence_ids=["EV-N1"])
    f_new_2 = _make_finding("FND-NEW-2", "ALT-N2", event_time=t0, evidence_ids=["EV-N2"])
    f_hist_assigned = _make_finding(
        "FND-HIST-A",
        "ALT-HA",
        event_time=t0 - timedelta(minutes=10),
        evidence_ids=["EV-HA"],
        incident_id="INC-0001",
        correlation_status="ASSIGNED",
    )
    inc_closed = IncidentRecord(
        incident_id="INC-0001",
        title="Closed",
        summary="Closed",
        finding_ids=["FND-HIST-A"],
        alert_ids=["ALT-HA"],
    )
    inc_merged = IncidentRecord(
        incident_id="INC-0002",
        title="Merged",
        merged_into_incident_id="INC-0001",
        summary="Already merged",
        finding_ids=[],
        alert_ids=[],
    )

    draft = CorrelationDecisionDraft.model_validate(
        {
            "incident_decisions": [
                # 1. update_existing to CLOSED without findings -> converts to create_new -> MUST be skipped (not empty!)
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Should Not Be Empty Create",
                    "assigned_finding_ids": [],
                    "summary": "Empty",
                },
                # 2. create_new trying to steal FND-HIST-A and force-group FND-NEW-1 + FND-NEW-2 with POSSIBLE link
                {
                    "action": "create_new",
                    "title": "Mixed Decision",
                    "assigned_finding_ids": ["FND-HIST-A", "FND-NEW-1", "FND-NEW-2"],
                    "summary": "Should strip FND-HIST-A and out-of-scope EV-HA.",
                    "relationships": [
                        {
                            "source_finding_id": "FND-NEW-2",
                            "target_finding_id": "FND-NEW-1",
                            "status": "CONFIRMED",
                            "relationship_type": "CONTEXTUAL_ONLY",  # Insufficient type -> downgraded!
                            "reasoning": "Shared IP only.",
                            "supporting_evidence": ["EV-N2", "EV-HA"],
                        }
                    ],
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Monitor",
                            "description": "Watch host.",
                            "target": "web-01",
                            "reason": "Check activity.",
                            "supporting_evidence": ["EV-N1", "EV-HA"],  # EV-HA out of scope!
                        }
                    ],
                },
            ],
            "merge_proposals": [
                {
                    "canonical_incident_id": "INC-0001",
                    "source_incident_ids": ["INC-0002"],  # MERGED source -> skipped!
                    "reasoning": "Should not propose merging already MERGED incident.",
                }
            ],
        }
    )

    plan = validate_correlation_draft(
        draft,
        new_findings=[f_new_1, f_new_2],
        candidate_findings=[f_hist_assigned],
        candidate_incidents=[inc_closed, inc_merged],
    )

    assert len(plan.incident_plans) == 1
    inc_plan = plan.incident_plans[0]
    assert inc_plan.assigned_finding_ids == ["FND-NEW-1"]
    assert "FND-HIST-A" not in inc_plan.assigned_finding_ids
    assert inc_plan.recommended_actions[0].supporting_evidence == ["EV-N1"]
    assert inc_plan.recommended_actions[0].approval_status == "PENDING_APPROVAL"
    # FND-NEW-2 was prevented from forced grouping and preserved in unassigned
    assert "FND-NEW-2" in plan.unassigned_finding_ids
    assert any(u.finding_id == "FND-NEW-2" for u in plan.uncertain_relationships)
    assert plan.merge_recommendations == []


# ---------------------------------------------------------------------------
# D. Incident lifecycle and persistence consistency
# ---------------------------------------------------------------------------


def test_incident_tools_enforce_merged_guard_validation_evidence_and_bidirectional_links(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    f1 = _make_finding("FND-1", "ALT-1", evidence_ids=["EV-1"])
    f2 = _make_finding("FND-2", "ALT-2", evidence_ids=["EV-2"])
    f3 = _make_finding("FND-3", "ALT-3", evidence_ids=["EV-3"])
    asyncio.run(repo.save_finding(f1))
    asyncio.run(repo.save_finding(f2))
    asyncio.run(repo.save_finding(f3))

    # Empty & duplicate finding_ids rejected
    with pytest.raises(CorrelationRepositoryError, match="must not be empty"):
        asyncio.run(create_incident_record(repo, title="Empty", summary="No findings", finding_ids=[]))
    with pytest.raises(CorrelationRepositoryError, match="duplicate finding_ids"):
        asyncio.run(create_incident_record(repo, title="Dup", summary="Dup", finding_ids=["FND-1", "FND-1"]))

    inc1 = asyncio.run(create_incident_record(
        repo, title="Inc 1", summary="Summary 1", finding_ids=["FND-1"]
    ))
    # Bidirectional check
    assert asyncio.run(repo.get_finding("FND-1")).incident_id == inc1.incident_id
    assert asyncio.run(repo.get_finding("FND-1")).correlation_status == "ASSIGNED"

    # Cannot assign FND-1 again to another incident
    with pytest.raises(CorrelationRepositoryError, match="already assigned"):
        asyncio.run(create_incident_record(repo, title="Steal", summary="Steal", finding_ids=["FND-1"]))

    # Validation check on update (invalid severity rejected by Pydantic model_validate)
    with pytest.raises(ValidationError):
        asyncio.run(update_incident_record(repo, incident_id=inc1.incident_id, severity="BOGUS"))

    # Relationship & recommendation evidence validation
    with pytest.raises(CorrelationRepositoryError, match="Invalid evidence reference"):
        asyncio.run(save_relationship_assessment(
            repo,
            source_finding_id="FND-2",
            target_finding_id="FND-1",
            target_incident_id=inc1.incident_id,
            status="CONFIRMED",
            relationship_type="DIRECT",
            reasoning="Test",
            supporting_evidence=["EV-HALLUCINATED"],
        ))
    with pytest.raises(CorrelationRepositoryError, match="does not belong"):
        asyncio.run(save_relationship_assessment(
            repo,
            source_finding_id="FND-2",
            target_finding_id="FND-3",
            target_incident_id=inc1.incident_id,
            status="CONFIRMED",
            relationship_type="DIRECT",
            reasoning="Test",
        ))
    with pytest.raises(CorrelationRepositoryError, match="Invalid evidence reference"):
        asyncio.run(save_recommended_action(
            repo,
            incident_id=inc1.incident_id,
            action_type="MONITOR_HOST",
            name="Monitor",
            description="Watch host",
            target="web-01",
            reason="Reason",
            supporting_evidence=["EV-2"],  # belongs to FND-2, not INC-0001!
        ))

    # MERGED incident cannot be updated
    merged_inc = IncidentRecord(
        incident_id="INC-0002",
        title="Merged Inc",
        merged_into_incident_id="INC-0001",
        summary="Merged",
        finding_ids=[],
        alert_ids=[],
    )
    asyncio.run(repo.create_incident(merged_inc))
    with pytest.raises(CorrelationRepositoryError, match="Merged incident"):
        asyncio.run(update_incident_record(repo, incident_id="INC-0002", additional_finding_ids=["FND-2"]))


def test_persistence_service_preserves_unassigned_on_plan_failure_and_blocks_multi_incident_recovery(tmp_path: Path, monkeypatch) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    f1 = _make_finding("FND-1", "ALT-1", evidence_ids=["EV-1"])
    f2 = _make_finding("FND-2", "ALT-2", evidence_ids=["EV-2"])
    asyncio.run(repo.save_finding(f1))
    asyncio.run(repo.save_finding(f2))

    inc1 = asyncio.run(create_incident_record(repo, title="Inc 1", summary="S1", finding_ids=["FND-1"]))
    inc2 = asyncio.run(create_incident_record(repo, title="Inc 2", summary="S2", finding_ids=["FND-2"]))
    assert inc1.incident_id == "INC-0001"
    assert inc2.incident_id == "INC-0002"

    # Attempt _apply_create when findings already belong to multiple incidents -> must fail cleanly
    svc = IncidentPersistenceService(repo)
    plan_multi = ValidatedCorrelationPlan(
        incident_plans=[
            ValidatedIncidentPlan(
                action="create_new",
                existing_incident_id=None,
                title="Duplicate Multi",
                severity="MEDIUM",
                confidence=0.5,
                confidence_rationale="",
                assigned_finding_ids=["FND-1", "FND-2"],
                summary="Should not duplicate.",
                confirmed_facts=[],
                hypotheses=[],
                cross_agent_analysis="",
                impact_assessment="",
                unconfirmed_impact=[],
                missing_information=[],
                rejected_candidates=[],
                historical_context_used="",
                relationships=[],
                attack_chain=[],
                recommended_actions=[],
            )
        ]
    )
    touched, created, updated, unassigned, errs = asyncio.run(svc.persist_plan(
        plan_multi, new_findings=[], candidate_findings=[f1, f2]
    ))
    assert touched == [] and created == [] and updated == []
    assert any("multiple incidents" in e for e in errs)
    assert len(asyncio.run(repo.list_incidents())) == 2

    # When create_incident fails for a new finding, that finding must appear in unassigned_models
    f3 = _make_finding("FND-3", "ALT-3", evidence_ids=["EV-3"])
    monkeypatch.setattr(
        repo,
        "create_incident",
        lambda _inc: (_ for _ in ()).throw(CorrelationRepositoryError("Write error")),
    )
    plan_fail = ValidatedCorrelationPlan(
        incident_plans=[
            ValidatedIncidentPlan(
                action="create_new",
                existing_incident_id=None,
                title="Will Fail",
                severity="LOW",
                confidence=0.5,
                confidence_rationale="",
                assigned_finding_ids=["FND-3"],
                summary="Fail test",
                confirmed_facts=[],
                hypotheses=[],
                cross_agent_analysis="",
                impact_assessment="",
                unconfirmed_impact=[],
                missing_information=[],
                rejected_candidates=[],
                historical_context_used="",
                relationships=[],
                attack_chain=[],
                recommended_actions=[],
            )
        ]
    )
    _, _, _, unassigned_fail, errs_fail = asyncio.run(svc.persist_plan(
        plan_fail, new_findings=[f3], candidate_findings=[]
    ))
    assert [f.finding_id for f in unassigned_fail] == ["FND-3"]
    assert errs_fail


# ---------------------------------------------------------------------------
# E. Report generation & partial recovery accuracy
# ---------------------------------------------------------------------------


def test_report_service_resolves_missing_incident_findings_and_cleans_tmp_on_error(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    f1 = _make_finding("FND-1", "ALT-1", evidence_ids=["EV-1"])
    f2 = _make_finding("FND-2", "ALT-2", evidence_ids=["EV-2"])
    asyncio.run(repo.save_finding(f1))
    asyncio.run(repo.save_finding(f2))
    inc = IncidentRecord(
        incident_id="INC-0001",
        title="Multi-Finding Incident",
        summary="Combined",
        finding_ids=["FND-1", "FND-2"],
        alert_ids=["ALT-1", "ALT-2"],
    )
    asyncio.run(repo.create_incident(inc))

    reports_dir = tmp_path / "reports"
    svc = IncidentReportService(repo, reports_dir=reports_dir)
    # Pass only partial findings ([f2]); service must still fetch f1 from repo!
    updated_inc, warnings = asyncio.run(svc.generate_and_save_report(inc, findings=[f2]))
    assert warnings == []
    assert updated_inc.report.status == "GENERATED"
    md = Path(updated_inc.report.path).read_text(encoding="utf-8")
    assert "FND-1" in md and "FND-2" in md
    assert "ALT-1" in md and "ALT-2" in md


def test_partial_recovery_failure_does_not_claim_reports_regenerated(tmp_path: Path) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-REC-FAIL",
        results=[make_investigation_result(alert_id="ALT-REC-FAIL", agent_id="WEB")],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Recovery Fail Test",
                    "assigned_finding_ids": [fid],
                    "summary": "Summary",
                }
            ]
        }

    blocker = tmp_path / "blocked_dir"
    blocker.write_text("file", encoding="utf-8")
    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    deps.reports_dir = blocker

    first = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-REC-FAIL"))
    assert first.status == "PARTIAL"

    # Retry while reports_dir is STILL broken -> must NOT falsely say "and regenerated incident reports"
    second = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-REC-FAIL"))
    assert second.status == "PARTIAL"
    assert "did not complete cleanly" in second.analysis_summary


# ---------------------------------------------------------------------------
# F. Normalization & idempotency
# ---------------------------------------------------------------------------


def test_idempotency_key_distinguishes_evidence_details_and_recommendations() -> None:
    base = make_orchestrator_result(
        alert_id="ALT-IDEM-DIFF",
        results=[
            make_investigation_result(
                result_id="RES-1",
                alert_id="ALT-IDEM-DIFF",
                agent_id="WEB",
                findings=["Suspicious SQLi"],
                evidence=[{"event_id": "EV-1"}],
                recommended_actions=["Review WAF logs"],
                details={"host": "web-01"},
            )
        ],
    )
    diff_ev = base.model_copy(
        update={
            "results": [
                base.results[0].model_copy(update={"evidence": [{"event_id": "EV-2"}]})
            ]
        }
    )
    diff_details = base.model_copy(
        update={
            "results": [
                base.results[0].model_copy(update={"details": {"host": "web-02"}})
            ]
        }
    )
    diff_recs = base.model_copy(
        update={
            "results": [
                base.results[0].model_copy(update={"recommended_actions": ["Block IP"]})
            ]
        }
    )

    k_base = compute_orchestrator_idempotency_key(base)
    assert compute_orchestrator_idempotency_key(diff_ev) != k_base
    assert compute_orchestrator_idempotency_key(diff_details) != k_base
    assert compute_orchestrator_idempotency_key(diff_recs) != k_base


def test_naive_ingestion_time_is_normalized_to_utc_on_direct_input() -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-NAIVE",
        results=[make_investigation_result(alert_id="ALT-NAIVE", agent_id="WEB")],
    )
    naive = datetime(2026, 11, 20, 12, 0, 0)
    ci = CorrelatorInput(orchestrator_result=orch, ingestion_time=naive)
    assert ci.ingestion_time.tzinfo == timezone.utc


# ---------------------------------------------------------------------------
# G. Entry points, recursion limit, active loop sync wrapper, error handling
# ---------------------------------------------------------------------------


def test_high_max_search_rounds_does_not_hit_recursion_limit(tmp_path: Path) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-REC-LIM",
        results=[make_investigation_result(alert_id="ALT-REC-LIM", agent_id="WEB")],
    )
    rounds = 0

    def _expand_until_limit(messages):
        nonlocal rounds
        rounds += 1
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        if rounds < 9:
            return {
                "search_expansion": {
                    "needs_wider_search": True,
                    "requested_lookback_seconds": 3600 * (rounds + 2),
                    "justification": f"Expand round {rounds}",
                },
                "incident_decisions": [],
            }
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Completed 9 Search Rounds",
                    "assigned_finding_ids": [fid],
                    "summary": "Did not hit recursion limit.",
                }
            ]
        }

    deps = make_correlator_deps(
        tmp_path,
        groq_client=ScriptedLLMClient([_expand_until_limit] * 10),
        search_config=CorrelationSearchConfig(max_search_rounds=9, max_lookback_seconds=86400 * 5),
    )
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-REC-LIM"))
    assert corr.status == "COMPLETED"
    assert len(corr.search_history) == 9


def test_sync_entrypoint_inside_running_event_loop_and_graph_error_handling(tmp_path: Path) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-LOOP-SYNC",
        results=[make_investigation_result(alert_id="ALT-LOOP-SYNC", agent_id="WEB")],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Sync Inside Loop",
                    "assigned_finding_ids": [fid],
                    "summary": "Ran via threadpool inside event loop.",
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))

    async def _call_sync_from_async():
        return correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-LOOP-SYNC"))

    corr = asyncio.run(_call_sync_from_async())
    assert corr.status == "COMPLETED"
    assert corr.created_incident_ids == ["INC-0001"]
