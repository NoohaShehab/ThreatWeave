"""Regression tests for Orchestrator->Correlator pipeline fixes.

Covers: authoritative-result selection at extraction (Fix 1), investigation
traceability (Fix 3), correlation-run persistence for PARTIAL/FAILED runs
(Fix 4), idempotency under regenerated result IDs / additional evidence
(Fix 5), and incident/report persistence guardrails (Fix 6).
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.modules.correlation import correlate_orchestrator_output
from app.modules.correlation.repositories.postgres_repository import (
    PostgresFindingsRepository,
)
from app.modules.correlation.schemas.findings import (
    CorrelatorInput,
    EntitySummary,
    EvidenceReference,
    NormalizedFinding,
)
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.relationships import MergeRecommendation
from app.modules.correlation.schemas.reports import CorrelationResult
from app.modules.correlation.services.extraction_service import (
    compute_orchestrator_idempotency_key,
    extract_normalized_findings,
)
from app.modules.correlation.services.incident_service import (
    IncidentPersistenceService,
)
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)
from app.modules.correlation.tests.test_postgres_repository import (
    FakeConnection,
    FakePool,
)
from app.modules.orchestration.models import AgentExecutionRecord


def _outcome(
    *,
    task_key: str,
    agent_key: str,
    agent_id: str,
    round_number: int,
    result_id: str | None,
    execution_status: str = "COMPLETED",
) -> AgentExecutionRecord:
    return AgentExecutionRecord(
        task_key=task_key,
        agent_id=agent_id,
        agent_key=agent_key,  # type: ignore[arg-type]
        round_number=round_number,
        execution_status=execution_status,  # type: ignore[arg-type]
        result_id=result_id,
    )


def _create_incident_llm(title: str = "Pipeline Fix Incident"):
    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"][
            "new_findings"
        ][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": title,
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": [fid],
                    "summary": "Created by pipeline-fix regression test.",
                }
            ]
        }

    return _llm


# ---------------------------------------------------------------------------
# Fix 1: superseded intermediate results are not normalized as findings
# ---------------------------------------------------------------------------


def test_extraction_retains_valid_earlier_round_finding_with_provenance() -> None:
    """Superseded ≠ discarded: a valid earlier-round finding whose evidence
    the winner does not carry is retained as a clearly-marked carried-forward
    finding traced to its original result/round, while the newer result
    remains the only authoritative result for the slot."""
    alert = make_alert(alert_id="ALT-FIX1-1")
    r_old = make_investigation_result(
        result_id="RES-OLD",
        alert_id="ALT-FIX1-1",
        agent_id="WEB",
        findings=["Early inconclusive SQLi hint"],
        evidence=[{"event_id": "EV-OLD", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    r_new = make_investigation_result(
        result_id="RES-NEW",
        alert_id="ALT-FIX1-1",
        agent_id="WEB",
        findings=["Refined confirmed SQLi on /login"],
        evidence=[{"event_id": "EV-NEW", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    slot = "web|sqli_attempt|198.51.100.10|10.0.0.20|web-01|2026-11-20T10:00:00+00:00|"
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-1",
        results=[r_old, r_new],
        outcomes=[
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=0, result_id="RES-OLD",
            ),
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=1, result_id="RES-NEW",
            ),
        ],
    )
    orch = orch.model_copy(update={"rounds_executed": 2, "current_round": 1})

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    # Authoritative winner first; retained earlier-round finding second.
    assert len(findings) == 2
    winner, retained = findings[0], findings[1]
    assert winner.findings == ["Refined confirmed SQLi on /login"]
    assert winner.result_id == "RES-NEW"
    assert winner.details["superseded_result_ids"] == ["RES-OLD"]
    assert winner.details["orchestrator_round"] == 1
    assert not winner.details.get("retained_from_superseded_result")

    # Earlier valid finding is not lost, and keeps full provenance.
    assert retained.findings == ["Early inconclusive SQLi hint"]
    assert retained.result_id == "RES-OLD"
    assert retained.details["retained_from_superseded_result"] is True
    assert retained.details["authoritative_result_id"] == "RES-NEW"
    assert retained.details["original_result_id"] == "RES-OLD"
    assert retained.details["orchestrator_round"] == 0
    assert [ref.evidence_id for ref in retained.evidence_refs] == ["EV-OLD"]
    assert winner.finding_id != retained.finding_id


def test_extraction_preserves_failed_followup_without_erasing_completed() -> None:
    alert = make_alert(alert_id="ALT-FIX1-2")
    r_ok = make_investigation_result(
        result_id="RES-OK",
        alert_id="ALT-FIX1-2",
        agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[{"event_id": "EV-OK", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    r_fail = make_investigation_result(
        result_id="RES-FAIL",
        alert_id="ALT-FIX1-2",
        agent_id="WEB",
        status="FAILED",
        findings=[],
        evidence=[{"event_id": "EV-OK", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    slot = "web|sqli_attempt|198.51.100.10|10.0.0.20|web-01|ts|"
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-2",
        results=[r_ok, r_fail],
        outcomes=[
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=0, result_id="RES-OK",
            ),
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=1, result_id="RES-FAIL",
                execution_status="FAILED",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    assert findings[0].result_id == "RES-OK"
    assert findings[0].findings == ["Confirmed SQLi"]


def test_extraction_keeps_independent_targets_and_agents() -> None:
    alert = make_alert(alert_id="ALT-FIX1-3")
    r_web_a = make_investigation_result(
        result_id="RES-WA", alert_id="ALT-FIX1-3", agent_id="WEB",
        findings=["SQLi on web-01"],
        evidence=[{"event_id": "EV-A", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    # Same agent, different target slot (follow-up pivot): independent evidence.
    r_web_b = make_investigation_result(
        result_id="RES-WB", alert_id="ALT-FIX1-3", agent_id="WEB",
        findings=["SQLi on web-02"],
        evidence=[{"event_id": "EV-B", "timestamp": "2026-11-20T10:05:00Z"}],
    )
    # Different agent on the same alert: always independent.
    r_net = make_investigation_result(
        result_id="RES-NET", alert_id="ALT-FIX1-3", agent_id="network_agent",
        findings=["Scan from same source"],
        evidence=[{"event_id": "EV-A", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-3",
        results=[r_web_a, r_web_b, r_net],
        outcomes=[
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="web", agent_id="WEB", round_number=0, result_id="RES-WA",
            ),
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.99|web-02|t1|",
                agent_key="web", agent_id="WEB", round_number=1, result_id="RES-WB",
            ),
            _outcome(
                task_key="network|scan|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="network", agent_id="network_agent",
                round_number=0, result_id="RES-NET",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert {f.result_id for f in findings} == {"RES-WA", "RES-WB", "RES-NET"}
    assert len(findings) == 3


def test_extraction_merges_identical_finding_content_across_slots() -> None:
    alert = make_alert(alert_id="ALT-FIX1-4")
    ev = [{"event_id": "EV-SAME", "timestamp": "2026-11-20T10:00:00Z"}]
    r1 = make_investigation_result(
        result_id="RES-DUP-1", alert_id="ALT-FIX1-4", agent_id="WEB",
        findings=["Same SQLi finding"], evidence=ev,
    )
    r2 = make_investigation_result(
        result_id="RES-DUP-2", alert_id="ALT-FIX1-4", agent_id="WEB",
        findings=["Same SQLi finding"], evidence=ev,
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-4",
        results=[r1, r2],
        outcomes=[
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="web", agent_id="WEB", round_number=0, result_id="RES-DUP-1",
            ),
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="web", agent_id="WEB", round_number=1, result_id="RES-DUP-2",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    # Same slot, same evidence re-investigated: superseded round filtered,
    # exactly one finding remains (no duplicate from repeated execution).
    assert len(findings) == 1
    assert findings[0].result_id == "RES-DUP-2"


def test_repeated_evidence_across_rounds_is_not_duplicated() -> None:
    alert = make_alert(alert_id="ALT-FIX1-5")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    r1 = make_investigation_result(
        result_id="RES-EV-A", alert_id="ALT-FIX1-5", agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[{"event_id": "EV-1", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    r2 = make_investigation_result(
        result_id="RES-EV-B", alert_id="ALT-FIX1-5", agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[
            {"event_id": "EV-1", "timestamp": "2026-11-20T10:00:00Z"},
            {"event_id": "EV-2", "timestamp": "2026-11-20T10:01:00Z"},
        ],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-5",
        results=[r1, r2],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="RES-EV-A"),
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="RES-EV-B"),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    ref_ids = [ref.evidence_id for ref in findings[0].evidence_refs]
    assert sorted(ref_ids) == ["EV-1", "EV-2"]
    assert len(ref_ids) == len(set(ref_ids))


def test_distinct_findings_same_agent_same_slot_are_not_merged() -> None:
    alert = make_alert(alert_id="ALT-FIX1-6")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    r_old = make_investigation_result(
        result_id="RES-DIST-OLD", alert_id="ALT-FIX1-6", agent_id="WEB",
        findings=["SQLi via /login"],
        evidence=[{"event_id": "EV-LOGIN", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    r_new = make_investigation_result(
        result_id="RES-DIST-NEW", alert_id="ALT-FIX1-6", agent_id="WEB",
        findings=["XSS via /search"],
        evidence=[{"event_id": "EV-SEARCH", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-6",
        results=[r_old, r_new],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="RES-DIST-OLD"),
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="RES-DIST-NEW"),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 2
    assert findings[0].findings == ["XSS via /search"]
    assert findings[1].findings == ["SQLi via /login"]
    assert findings[0].finding_id != findings[1].finding_id
    assert findings[1].details["retained_from_superseded_result"] is True


def test_distinct_findings_sharing_same_evidence_are_both_retained() -> None:
    alert = make_alert(alert_id="ALT-FIX1-7")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    ev = [{"event_id": "EV-SAME", "timestamp": "2026-11-20T10:00:00Z"}]
    r_old = make_investigation_result(
        result_id="RES-REINT-OLD", alert_id="ALT-FIX1-7", agent_id="WEB",
        status="INCONCLUSIVE",
        findings=["Possibly benign request"],
        evidence=ev,
    )
    r_new = make_investigation_result(
        result_id="RES-REINT-NEW", alert_id="ALT-FIX1-7", agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=ev,
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-7",
        results=[r_old, r_new],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="RES-REINT-OLD"),
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="RES-REINT-NEW"),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    # Semantically distinct findings sharing identical evidence IDs both
    # survive: identity/content comparison, never evidence overlap alone.
    assert len(findings) == 2
    assert findings[0].findings == ["Confirmed SQLi"]
    assert findings[1].findings == ["Possibly benign request"]
    assert findings[0].finding_id != findings[1].finding_id
    assert [ref.evidence_id for ref in findings[0].evidence_refs] == ["EV-SAME"]
    assert [ref.evidence_id for ref in findings[1].evidence_refs] == ["EV-SAME"]


def test_evidence_only_superseded_result_preserves_its_evidence() -> None:
    alert = make_alert(alert_id="ALT-FIX1-8")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    r_old = make_investigation_result(
        result_id="RES-EVID-OLD", alert_id="ALT-FIX1-8", agent_id="WEB",
        findings=[],
        evidence=[{"event_id": "EV-ONLY", "timestamp": "2026-11-20T09:59:00Z"}],
    )
    r_new = make_investigation_result(
        result_id="RES-EVID-NEW", alert_id="ALT-FIX1-8", agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[{"event_id": "EV-NEW", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-8",
        results=[r_old, r_new],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="RES-EVID-OLD"),
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="RES-EVID-NEW"),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    assert {ref.evidence_id for ref in findings[0].evidence_refs} == {"EV-ONLY", "EV-NEW"}
    assert findings[0].details["preserved_evidence_from_result_ids"] == ["RES-EVID-OLD"]


def test_snapshot_bearing_winner_expands_retained_finding() -> None:
    """New-envelope path: loser result object is absent from results; its
    snapshot inside the winner's details drives retention."""
    alert = make_alert(alert_id="ALT-FIX1-9")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    winner = make_investigation_result(
        result_id="RES-SNAP-NEW", alert_id="ALT-FIX1-9", agent_id="WEB",
        findings=["Refined SQLi on /login"],
        evidence=[{"event_id": "EV-SNAP-NEW", "timestamp": "2026-11-20T10:00:00Z"}],
        details={
            "superseded_result_snapshots": [
                {
                    "result_id": "RES-SNAP-OLD",
                    "alert_id": "ALT-FIX1-9",
                    "round_number": 0,
                    "agent_id": "WEB",
                    "agent_key": "web",
                    "status": "COMPLETED",
                    "findings": ["Early SQLi hint"],
                    "evidence": [
                        {"event_id": "EV-SNAP-OLD", "timestamp": "2026-11-20T10:00:00Z"}
                    ],
                    "confidence": 0.6,
                    "recommended_actions": [],
                    "details": {},
                }
            ]
        },
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FIX1-9",
        results=[winner],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="RES-SNAP-OLD"),
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="RES-SNAP-NEW"),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 2
    retained = findings[1]
    assert retained.findings == ["Early SQLi hint"]
    assert retained.result_id == "RES-SNAP-OLD"
    assert retained.details["orchestrator_round"] == 0
    assert retained.details["retained_from_superseded_result"] is True
    # Snapshot payload is consumed, not persisted verbatim on the winner.
    assert "superseded_result_snapshots" not in findings[0].details
    assert findings[0].details["superseded_result_ids"] == ["RES-SNAP-OLD"]


# ---------------------------------------------------------------------------
# Fix 3: investigation traceability
# ---------------------------------------------------------------------------


def test_correlation_result_carries_investigation_id(tmp_path: Path) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FIX3-1",
        results=[
            make_investigation_result(
                alert_id="ALT-FIX3-1", agent_id="WEB",
                evidence=[{"event_id": "EV-F3", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )
    deps = make_correlator_deps(
        tmp_path, groq_client=ScriptedLLMClient([_create_incident_llm()])
    )

    result = correlate_orchestrator_output(
        orch,
        deps,
        alert=make_alert(alert_id="ALT-FIX3-1"),
        investigation_id="INV-2026-42",
    )

    assert result.status == "COMPLETED"
    assert result.investigation_id == "INV-2026-42"
    assert result.correlation_run_id == "CORR-RUN-INV-2026-42"

    stored_findings = asyncio.run(deps.repository.list_findings())
    assert len(stored_findings) == 1
    assert stored_findings[0].details["investigation_id"] == "INV-2026-42"

    key = compute_orchestrator_idempotency_key(orch, "INV-2026-42")
    stored_run = asyncio.run(deps.repository.get_correlation_run(key))
    assert stored_run is not None
    assert stored_run.investigation_id == "INV-2026-42"

    # Replay preserves the same investigation identity.
    replay = correlate_orchestrator_output(
        orch,
        deps,
        alert=make_alert(alert_id="ALT-FIX3-1"),
        investigation_id="INV-2026-42",
    )
    assert replay.status == "IDEMPOTENT_REPLAY"
    assert replay.investigation_id == "INV-2026-42"


def test_correlator_input_preserves_investigation_id_from_envelope() -> None:
    orch = make_orchestrator_result(alert_id="ALT-FIX3-2", results=[])
    envelope = {
        "investigation_id": "INV-ENV-9",
        "report": orch.model_dump(mode="json"),
    }
    ci = CorrelatorInput.from_orchestrator_output(envelope)
    assert ci.investigation_id == "INV-ENV-9"
    # Explicit parameter wins over the envelope value.
    ci2 = CorrelatorInput.from_orchestrator_output(
        envelope, investigation_id="INV-EXPLICIT"
    )
    assert ci2.investigation_id == "INV-EXPLICIT"


# ---------------------------------------------------------------------------
# Fix 4: PARTIAL/FAILED correlation runs persisted with their real status
# ---------------------------------------------------------------------------


def test_partial_run_is_persisted_and_retry_recovers_it(tmp_path: Path) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FIX4-PART",
        results=[make_investigation_result(alert_id="ALT-FIX4-PART", agent_id="WEB")],
    )
    llm = ScriptedLLMClient([_create_incident_llm("Recoverable Partial")])
    deps = make_correlator_deps(tmp_path, groq_client=llm)

    blocker = tmp_path / "blocked_reports"
    blocker.write_text("not a directory", encoding="utf-8")
    deps.reports_dir = blocker

    first = correlate_orchestrator_output(
        orch, deps, alert=make_alert(alert_id="ALT-FIX4-PART")
    )
    assert first.status == "PARTIAL"
    # The report itself is honestly FAILED, never GENERATED.
    assert first.incidents[0].report.status == "FAILED"

    key = compute_orchestrator_idempotency_key(orch)
    stored = asyncio.run(deps.repository.get_correlation_run(key))
    assert stored is not None
    assert stored.status == "PARTIAL"

    deps.reports_dir = tmp_path / "reports"
    second = correlate_orchestrator_output(
        orch, deps, alert=make_alert(alert_id="ALT-FIX4-PART")
    )
    assert second.status == "COMPLETED"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    assert len(llm.calls) == 1  # recovery without re-calling the LLM

    stored2 = asyncio.run(deps.repository.get_correlation_run(key))
    assert stored2 is not None
    assert stored2.status == "COMPLETED"


def test_failed_run_is_persisted_and_not_replayed(tmp_path: Path, monkeypatch) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FIX4-FAIL",
        results=[make_investigation_result(alert_id="ALT-FIX4-FAIL", agent_id="WEB")],
    )
    llm = ScriptedLLMClient([_create_incident_llm("After Failure")])
    deps = make_correlator_deps(tmp_path, groq_client=llm)

    async def _fail_read(_key):
        raise RuntimeError("run store read failed")

    monkeypatch.setattr(deps.repository, "get_correlation_run", _fail_read)
    first = correlate_orchestrator_output(
        orch, deps, alert=make_alert(alert_id="ALT-FIX4-FAIL")
    )
    assert first.status == "FAILED"
    monkeypatch.undo()

    key = compute_orchestrator_idempotency_key(orch)
    stored = asyncio.run(deps.repository.get_correlation_run(key))
    assert stored is not None
    assert stored.status == "FAILED"

    # A stored FAILED run must not be replayed as success: retry correlates.
    second = correlate_orchestrator_output(
        orch, deps, alert=make_alert(alert_id="ALT-FIX4-FAIL")
    )
    assert second.status == "COMPLETED"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1


def test_run_record_save_failure_keeps_failed_status_failed(
    tmp_path: Path, monkeypatch
) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FIX4-SAVEFAIL",
        results=[
            make_investigation_result(alert_id="ALT-FIX4-SAVEFAIL", agent_id="WEB")
        ],
    )
    deps = make_correlator_deps(tmp_path)

    async def _fail_read(_key):
        raise RuntimeError("read failed")

    async def _fail_save(_key, _result):
        raise RuntimeError("run record write failed")

    monkeypatch.setattr(deps.repository, "get_correlation_run", _fail_read)
    monkeypatch.setattr(deps.repository, "save_correlation_run", _fail_save)

    result = correlate_orchestrator_output(
        orch, deps, alert=make_alert(alert_id="ALT-FIX4-SAVEFAIL")
    )

    # Original failure stays FAILED (never relabeled COMPLETED/PARTIAL), and
    # the record-save failure is surfaced without masking it.
    assert result.status == "FAILED"
    assert any("run store read failed" in e or "idempotency check" in e for e in result.errors)
    assert any("record" in w.lower() for w in result.warnings)


def test_repository_refuses_to_overwrite_completed_run(tmp_path: Path) -> None:
    repo = make_correlator_deps(tmp_path).repository
    key = "CORR-ALT-GUARD-1"
    completed = CorrelationResult(
        correlation_run_id="CORR-RUN-1", alert_id="ALT-GUARD", status="COMPLETED"
    )
    failed = CorrelationResult(
        correlation_run_id="CORR-RUN-2", alert_id="ALT-GUARD", status="FAILED"
    )
    asyncio.run(repo.save_correlation_run(key, completed))
    asyncio.run(repo.save_correlation_run(key, failed))

    stored = asyncio.run(repo.get_correlation_run(key))
    assert stored is not None
    assert stored.status == "COMPLETED"
    assert stored.correlation_run_id == "CORR-RUN-1"


def test_postgres_save_correlation_run_sql_guards_completed() -> None:
    conn = FakeConnection()
    repo = PostgresFindingsRepository(FakePool(conn))
    result = CorrelationResult(
        correlation_run_id="CORR-1", alert_id="ALT-1", status="FAILED"
    )
    asyncio.run(repo.save_correlation_run("idem-1", result))

    flat = " ".join(stmt for stmt, _args in conn.statements)
    assert "INSERT INTO correlation_runs" in flat
    assert "correlation_runs.status <> 'COMPLETED'" in flat
    assert "EXCLUDED.status = 'COMPLETED'" in flat


# ---------------------------------------------------------------------------
# Fix 5: idempotency under regenerated result IDs / additional evidence
# ---------------------------------------------------------------------------


def _orch_variant(
    *,
    alert_id: str,
    result_id: str,
    findings: list[str],
    evidence_ids: list[str],
) -> object:
    result = make_investigation_result(
        result_id=result_id,
        alert_id=alert_id,
        agent_id="WEB",
        findings=findings,
        evidence=[
            {"event_id": eid, "timestamp": "2026-11-20T10:00:00Z"}
            for eid in evidence_ids
        ],
    )
    slot = "web|sqli_attempt|198.51.100.10|10.0.0.20|web-01|2026-11-20T10:00:00+00:00|"
    return make_orchestrator_result(
        alert_id=alert_id,
        results=[result],
        outcomes=[
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=0, result_id=result_id,
            )
        ],
    )


def test_regenerated_result_ids_still_replay(tmp_path: Path) -> None:
    orch1 = _orch_variant(
        alert_id="ALT-FIX5-1", result_id="RES-ORIGINAL-1",
        findings=["Confirmed SQLi"], evidence_ids=["EV-R1"],
    )
    orch2 = _orch_variant(
        alert_id="ALT-FIX5-1", result_id="RES-REGENERATED-9",
        findings=["Confirmed SQLi"], evidence_ids=["EV-R1"],
    )
    assert compute_orchestrator_idempotency_key(orch1) == compute_orchestrator_idempotency_key(orch2)  # type: ignore[arg-type]

    llm = ScriptedLLMClient([_create_incident_llm("Stable Identity")])
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-FIX5-1")

    first = correlate_orchestrator_output(orch1, deps, alert=alert)  # type: ignore[arg-type]
    second = correlate_orchestrator_output(orch2, deps, alert=alert)  # type: ignore[arg-type]

    assert first.status == "COMPLETED"
    assert second.status == "IDEMPOTENT_REPLAY"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    assert len(asyncio.run(deps.repository.list_findings())) == 1
    assert len(llm.calls) == 1


def test_different_investigation_same_alert_is_not_collapsed(tmp_path: Path) -> None:
    orch1 = _orch_variant(
        alert_id="ALT-FIX5-2", result_id="RES-A1",
        findings=["First SQLi finding"], evidence_ids=["EV-A1"],
    )
    orch2 = _orch_variant(
        alert_id="ALT-FIX5-2", result_id="RES-A2",
        findings=["Second distinct XSS finding"], evidence_ids=["EV-A2"],
    )
    assert compute_orchestrator_idempotency_key(orch1) != compute_orchestrator_idempotency_key(orch2)  # type: ignore[arg-type]

    llm = ScriptedLLMClient(
        [_create_incident_llm("First"), _create_incident_llm("Second")]
    )
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-FIX5-2")

    first = correlate_orchestrator_output(orch1, deps, alert=alert)  # type: ignore[arg-type]
    second = correlate_orchestrator_output(orch2, deps, alert=alert)  # type: ignore[arg-type]

    assert first.status == "COMPLETED"
    assert second.status == "COMPLETED"
    assert len(llm.calls) == 2
    assert len(asyncio.run(deps.repository.list_findings())) == 2


def test_same_finding_with_additional_evidence_merges(tmp_path: Path) -> None:
    orch1 = _orch_variant(
        alert_id="ALT-FIX5-3", result_id="RES-EV-1",
        findings=["Confirmed SQLi"], evidence_ids=["EV-1"],
    )
    orch2 = _orch_variant(
        alert_id="ALT-FIX5-3", result_id="RES-EV-2",
        findings=["Confirmed SQLi"], evidence_ids=["EV-1", "EV-2"],
    )
    llm = ScriptedLLMClient(
        [_create_incident_llm("Evidence Grows"), _create_incident_llm("Evidence Grows")]
    )
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-FIX5-3")

    first = correlate_orchestrator_output(orch1, deps, alert=alert)  # type: ignore[arg-type]
    assert first.status == "COMPLETED"
    second = correlate_orchestrator_output(orch2, deps, alert=alert)  # type: ignore[arg-type]
    assert second.status == "COMPLETED"

    findings = asyncio.run(deps.repository.list_findings())
    assert len(findings) == 1
    assert {ref.evidence_id for ref in findings[0].evidence_refs} == {"EV-1", "EV-2"}
    assert len(asyncio.run(deps.repository.list_incidents())) == 1


def test_different_findings_sharing_entity_keep_distinct_ids() -> None:
    alert = make_alert(alert_id="ALT-FIX5-4")
    orch = make_orchestrator_result(
        alert_id="ALT-FIX5-4",
        results=[
            make_investigation_result(
                result_id="RES-D1", alert_id="ALT-FIX5-4", agent_id="WEB",
                findings=["SQLi via /login"],
                evidence=[{"event_id": "EV-D1", "timestamp": "2026-11-20T10:00:00Z"}],
            ),
            make_investigation_result(
                result_id="RES-D2", alert_id="ALT-FIX5-4", agent_id="WEB",
                findings=["XSS via /search"],
                evidence=[{"event_id": "EV-D2", "timestamp": "2026-11-20T10:00:00Z"}],
            ),
        ],
        outcomes=[
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="web", agent_id="WEB", round_number=0, result_id="RES-D1",
            ),
            _outcome(
                task_key="web|xss|198.51.100.10|10.0.0.20|web-01|t1|",
                agent_key="web", agent_id="WEB", round_number=0, result_id="RES-D2",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 2
    assert findings[0].finding_id != findings[1].finding_id
    # Both share the alert's source entity but remain distinct findings.
    assert findings[0].entities.source_ips == findings[1].entities.source_ips


# ---------------------------------------------------------------------------
# Fix 6: finding resave merge + merge approval never auto-executes
# ---------------------------------------------------------------------------


def test_save_finding_resave_merges_evidence_and_preserves_assignment(
    tmp_path: Path,
) -> None:
    repo = make_correlator_deps(tmp_path).repository
    base = NormalizedFinding(
        finding_id="FND-TEST-1",
        alert_id="ALT-FIX6-1",
        agent_id="WEB",
        orchestrator_status="COMPLETED",
        findings=["Confirmed SQLi"],
        entities=EntitySummary(source_ips=["198.51.100.10"]),
        evidence_refs=[
            EvidenceReference(
                evidence_id="EV-1", agent_id="WEB", alert_id="ALT-FIX6-1",
                summary="first",
            )
        ],
    )
    asyncio.run(repo.save_finding(base))

    assigned = base.model_copy(
        update={
            "incident_id": "INC-0001",
            "correlation_status": "ASSIGNED",
            "evidence_refs": [
                *base.evidence_refs,
                EvidenceReference(
                    evidence_id="EV-2", agent_id="WEB", alert_id="ALT-FIX6-1",
                    summary="second",
                ),
            ],
        }
    )
    asyncio.run(repo.save_finding(assigned))

    # A later UNASSIGNED save (status change) must not duplicate the finding
    # or orphan it from its incident, and evidence stays unioned.
    unassigned = assigned.model_copy(
        update={"incident_id": None, "correlation_status": "UNASSIGNED"}
    )
    asyncio.run(repo.save_finding(unassigned))

    stored = asyncio.run(repo.list_findings())
    assert len(stored) == 1
    assert stored[0].incident_id == "INC-0001"
    assert stored[0].correlation_status == "ASSIGNED"
    assert {r.evidence_id for r in stored[0].evidence_refs} == {"EV-1", "EV-2"}


def test_merge_approval_does_not_auto_execute(tmp_path: Path) -> None:
    repo = make_correlator_deps(tmp_path).repository
    for inc_id in ("INC-0001", "INC-0002"):
        asyncio.run(
            repo.create_incident(
                IncidentRecord(
                    incident_id=inc_id, title=f"Incident {inc_id}", summary="s"
                )
            )
        )
    asyncio.run(
        repo.save_merge_recommendation(
            MergeRecommendation(
                merge_id="MRG-FIX6-1",
                canonical_incident_id="INC-0001",
                source_incident_ids=["INC-0002"],
                reasoning="Same campaign.",
            )
        )
    )

    service = IncidentPersistenceService(repo)
    approved = asyncio.run(
        service.approve_merge_recommendation(
            merge_id="MRG-FIX6-1", approved_by="analyst-1", reason="Looks right"
        )
    )

    assert approved.status == "APPROVED"
    source = asyncio.run(repo.get_incident("INC-0002"))
    assert source is not None
    # Approval records the human decision only; execution is a separate,
    # explicit step that was never requested here.
    assert source.merged_into_incident_id is None


def test_report_metadata_persistence_failure_is_not_claimed_generated(
    tmp_path: Path, monkeypatch
) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FIX6-2",
        results=[make_investigation_result(alert_id="ALT-FIX6-2", agent_id="WEB")],
    )
    deps = make_correlator_deps(
        tmp_path, groq_client=ScriptedLLMClient([_create_incident_llm("Report Fail")])
    )

    async def _fail_metadata(_incident_id, _report):
        raise RuntimeError("report metadata store unavailable")

    monkeypatch.setattr(
        deps.repository, "update_incident_report_metadata", _fail_metadata
    )

    result = correlate_orchestrator_output(
        orch, deps, alert=make_alert(alert_id="ALT-FIX6-2")
    )

    assert result.status == "PARTIAL"
    assert result.incidents
    assert result.incidents[0].report.status == "FAILED"
    stored = asyncio.run(deps.repository.get_incident(result.incidents[0].incident_id))
    assert stored is not None
    # The durable incident must not claim a GENERATED report either.
    assert stored.report.status != "GENERATED"


# ---------------------------------------------------------------------------
# Audit integration fixes: identity validation, duplicate finding merge,
# provenance/traceability through storage
# ---------------------------------------------------------------------------


def test_identity_mismatched_results_are_rejected_and_diagnosed(
    tmp_path: Path,
) -> None:
    alert = make_alert(alert_id="ALT-IDM-1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    good = make_investigation_result(
        result_id="R-GOOD", alert_id="ALT-IDM-1", agent_id="WEB",
        findings=["Valid web finding"],
        evidence=[{"event_id": "EV-GOOD", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    bad_agent = make_investigation_result(
        result_id="R-BAD-AGENT", alert_id="ALT-IDM-1", agent_id="network_agent",
        findings=["Forged network finding"],
        evidence=[{"event_id": "EV-BAD-AGENT", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    bad_alert = make_investigation_result(
        result_id="R-BAD-ALERT", alert_id="ALT-OTHER", agent_id="WEB",
        findings=["Forged other-alert finding"],
        evidence=[{"event_id": "EV-BAD-ALERT", "timestamp": "2026-11-20T10:00:00Z"}],
    )
    # bad_agent claims to be a later COMPLETED execution in the same slot; it
    # must be rejected before authoritative selection, not supersede good.
    orch = make_orchestrator_result(
        alert_id="ALT-IDM-1",
        results=[good, bad_agent, bad_alert],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="R-GOOD"),
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="R-BAD-AGENT"),
            _outcome(task_key="web|x|198.51.100.10|10.0.0.20|web-01|t1|", agent_key="web", agent_id="WEB", round_number=0, result_id="R-BAD-ALERT"),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(
            orchestrator_result=orch,
            alert=alert,
            investigation_id="INV-IDM-1",
        )
    )

    assert [f.result_id for f in findings] == ["R-GOOD"]
    assert findings[0].findings == ["Valid web finding"]
    assert {ref.evidence_id for ref in findings[0].evidence_refs} == {"EV-GOOD"}
    assert findings[0].details["investigation_id"] == "INV-IDM-1"
    assert any("R-BAD-AGENT" in w and "agent_id mismatch" in w for w in ctx.validation_warnings)
    assert any("R-BAD-ALERT" in w and "alert_id mismatch" in w for w in ctx.validation_warnings)

    deps = make_correlator_deps(
        tmp_path, groq_client=ScriptedLLMClient([_create_incident_llm("Identity Filtered")])
    )
    result = correlate_orchestrator_output(
        orch, deps, alert=alert, investigation_id="INV-IDM-1"
    )
    assert result.status == "COMPLETED"
    assert any("R-BAD-AGENT" in w for w in result.warnings)
    assert any("R-BAD-ALERT" in w for w in result.warnings)
    stored = asyncio.run(deps.repository.list_findings())
    assert [f.result_id for f in stored] == ["R-GOOD"]
    stored_run = asyncio.run(
        deps.repository.get_correlation_run(
            compute_orchestrator_idempotency_key(orch, "INV-IDM-1")
        )
    )
    assert stored_run is not None
    assert any("R-BAD-AGENT" in w for w in stored_run.warnings)


def test_identity_mismatched_snapshot_is_rejected_with_diagnostic() -> None:
    alert = make_alert(alert_id="ALT-IDM-2")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    winner = make_investigation_result(
        result_id="R-SNAP-WIN", alert_id="ALT-IDM-2", agent_id="WEB",
        findings=["Authoritative finding"],
        evidence=[{"event_id": "EV-WIN", "timestamp": "2026-11-20T10:00:00Z"}],
        details={
            "superseded_result_snapshots": [
                {
                    "result_id": "R-SNAP-BAD",
                    "alert_id": "ALT-IDM-2",
                    "round_number": 0,
                    "agent_id": "network_agent",
                    "agent_key": "web",
                    "status": "COMPLETED",
                    "findings": ["Forged snapshot finding"],
                    "evidence": [{"event_id": "EV-SNAP-BAD"}],
                    "confidence": 0.9,
                    "recommended_actions": [],
                    "details": {},
                }
            ]
        },
    )
    orch = make_orchestrator_result(
        alert_id="ALT-IDM-2",
        results=[winner],
        outcomes=[
            _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="R-SNAP-WIN"),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert [f.result_id for f in findings] == ["R-SNAP-WIN"]
    assert all(
        "Forged snapshot finding" not in f.findings for f in findings
    )
    assert any(
        "Rejected superseded snapshot" in w and "R-SNAP-BAD" in w
        for w in ctx.validation_warnings
    )


def test_duplicate_finding_merge_preserves_all_fields_and_provenance() -> None:
    alert = make_alert(alert_id="ALT-MRG-1")
    r1 = make_investigation_result(
        result_id="R-MRG-1", alert_id="ALT-MRG-1", agent_id="WEB",
        findings=["Shared duplicate finding"],
        confidence=0.4,
        status="COMPLETED",
        recommended_actions=["Action A"],
        evidence=[{
            "event_id": "EV-MRG-1",
            "timestamp": "2026-11-20T10:00:00Z",
            "process_name": "procA",
        }],
        details={
            "missing_evidence": ["missing-1"],
            "ai_investigation": {"limitations": ["limitation-1"]},
            "custom": "first",
            "only_first": 1,
        },
    )
    r2 = make_investigation_result(
        result_id="R-MRG-2", alert_id="ALT-MRG-1", agent_id="WEB",
        findings=["Shared duplicate finding"],
        confidence=0.8,
        status="PARTIAL",
        recommended_actions=["Action B"],
        evidence=[{
            "event_id": "EV-MRG-2",
            "timestamp": "2026-11-20T10:00:00Z",
            "process_name": "procB",
        }],
        details={
            "missing_evidence": ["missing-2"],
            "ai_investigation": {"limitations": ["limitation-2"]},
            "custom": "second",
            "only_second": 2,
        },
    )
    # No outcomes: legacy contract keeps both independent results, which then
    # normalize to the same stable finding_id and must merge completely.
    orch = make_orchestrator_result(alert_id="ALT-MRG-1", results=[r1, r2])

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    merged = findings[0]
    assert merged.finding_id.startswith("FND-")
    assert merged.findings == ["Shared duplicate finding"]
    assert {ref.evidence_id for ref in merged.evidence_refs} == {"EV-MRG-1", "EV-MRG-2"}
    assert merged.confidence == 0.8
    assert merged.details["confidence_conflict"] is True
    assert {item["confidence"] for item in merged.details["merged_confidence_values"]} == {0.4, 0.8}
    assert merged.details["merged_result_ids"] == ["R-MRG-1", "R-MRG-2"]
    assert [p["result_id"] for p in merged.details["merged_result_provenance"]] == [
        "R-MRG-1", "R-MRG-2"
    ]
    assert merged.details["evidence_provenance"]["EV-MRG-1"][0]["result_id"] == "R-MRG-1"
    assert merged.details["evidence_provenance"]["EV-MRG-2"][0]["result_id"] == "R-MRG-2"
    assert set(merged.missing_evidence) == {"missing-1", "missing-2"}
    assert set(merged.limitations) >= {"limitation-1", "limitation-2"}
    assert set(merged.agent_recommended_actions) == {"Action A", "Action B"}
    assert set(merged.entities.processes) == {"procA", "procB"}
    assert merged.details["only_first"] == 1
    assert merged.details["only_second"] == 2
    conflicts = [
        c for c in merged.details["merged_detail_conflicts"] if c["field"] == "custom"
    ]
    assert conflicts == [{
        "field": "custom",
        "existing_result_id": "R-MRG-1",
        "existing_value": "first",
        "incoming_result_id": "R-MRG-2",
        "incoming_value": "second",
    }]


def test_repository_resave_preserves_merge_provenance_and_conflicts(
    tmp_path: Path,
) -> None:
    repo = make_correlator_deps(tmp_path).repository
    existing = NormalizedFinding(
        finding_id="FND-RESAVE-1",
        alert_id="ALT-MRG-2",
        result_id="R-OLD",
        agent_id="WEB",
        orchestrator_status="COMPLETED",
        findings=["Shared finding"],
        entities=EntitySummary(source_ips=["198.51.100.10"]),
        confidence=0.4,
        evidence_refs=[EvidenceReference(
            evidence_id="EV-1", agent_id="WEB", alert_id="ALT-MRG-2",
            result_id="R-OLD", summary="old",
        )],
        details={
            "custom": "old",
            "merged_confidence_values": [{"result_id": "R-OLD", "confidence": 0.4}],
            "confidence_conflict": True,
        },
    )
    incoming = existing.model_copy(
        update={
            "result_id": "R-NEW",
            "confidence": 0.9,
            "evidence_refs": [EvidenceReference(
                evidence_id="EV-2", agent_id="WEB", alert_id="ALT-MRG-2",
                result_id="R-NEW", summary="new",
            )],
            "details": {
                "custom": "new",
                "merged_confidence_values": [{"result_id": "R-NEW", "confidence": 0.9}],
            },
        }
    )
    asyncio.run(repo.save_finding(existing))
    asyncio.run(repo.save_finding(incoming))

    stored = asyncio.run(repo.get_finding("FND-RESAVE-1"))
    assert stored is not None
    assert {ref.evidence_id for ref in stored.evidence_refs} == {"EV-1", "EV-2"}
    assert stored.details["merged_result_ids"] == ["R-OLD", "R-NEW"]
    assert {p["result_id"] for p in stored.details["merged_result_provenance"]} == {
        "R-OLD", "R-NEW"
    }
    assert stored.details["confidence_conflict"] is True
    assert any(
        c["field"] == "custom" and c["existing_value"] == "old"
        and c["incoming_value"] == "new"
        for c in stored.details["merged_detail_conflicts"]
    )


def test_followup_provenance_and_investigation_id_survive_extraction_and_storage(
    tmp_path: Path,
) -> None:
    alert = make_alert(alert_id="ALT-PROV-1")
    followup_result = make_investigation_result(
        result_id="R-FOLLOWUP",
        alert_id="ALT-PROV-1",
        agent_id="WEB",
        findings=["Follow-up confirmed SQLi"],
        evidence=[{
            "event_id": "EV-FOLLOWUP",
            "timestamp": "2026-11-20T10:00:00Z",
        }],
        details={
            "parent_alert_id": "ALT-PROV-1",
            "followup_round": 1,
            "followup_from_result_id": "R-ORIGIN",
            "source_result_id": "R-ORIGIN",
        },
    )
    orphan_outcome = AgentExecutionRecord(
        task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
        agent_id="WEB",
        agent_key="web",
        round_number=1,
        execution_status="COMPLETED",
        result_id="R-FOLLOWUP",
        source_result_id="R-ORIGIN",
    )
    orch = make_orchestrator_result(
        alert_id="ALT-PROV-1",
        results=[followup_result],
        outcomes=[orphan_outcome],
    ).model_copy(update={"current_round": 1, "rounds_executed": 2})

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(
            orchestrator_result=orch,
            alert=alert,
            investigation_id="INV-PROV-9",
        )
    )

    assert len(findings) == 1
    finding = findings[0]
    assert ctx.investigation_id == "INV-PROV-9"
    assert finding.details["investigation_id"] == "INV-PROV-9"
    assert finding.details["orchestrator_round"] == 1
    assert finding.details["source_result_id"] == "R-ORIGIN"
    assert finding.details["followup_from_result_id"] == "R-ORIGIN"
    assert finding.details["followup_round"] == 1
    assert finding.details["parent_alert_id"] == "ALT-PROV-1"
    ref = finding.evidence_refs[0]
    assert ref.result_id == "R-FOLLOWUP"
    assert ref.source_result_id == "R-ORIGIN"
    assert ref.orchestrator_round == 1

    deps = make_correlator_deps(
        tmp_path, groq_client=ScriptedLLMClient([_create_incident_llm("Provenance")])
    )
    result = correlate_orchestrator_output(
        orch, deps, alert=alert, investigation_id="INV-PROV-9"
    )
    assert result.status == "COMPLETED"
    assert result.investigation_id == "INV-PROV-9"
    stored = asyncio.run(deps.repository.list_findings())
    assert len(stored) == 1
    assert stored[0].details["investigation_id"] == "INV-PROV-9"
    stored_ref = stored[0].evidence_refs[0]
    assert stored_ref.source_result_id == "R-ORIGIN"
    assert stored_ref.orchestrator_round == 1
    assert stored_ref.result_id == "R-FOLLOWUP"

    # PostgreSQL repository persists provenance inside its own JSON columns
    # (no out-of-scope persistence/schema mutation required) using the shared
    # pool contract.
    conn = FakeConnection()
    pg_repo = PostgresFindingsRepository(FakePool(conn))
    asyncio.run(pg_repo.save_finding(finding))
    sql, args = conn.statements[-1]
    assert "INSERT INTO correlation_findings" in sql
    evidence_json = json.loads(args[16])
    assert evidence_json[0]["source_result_id"] == "R-ORIGIN"
    assert evidence_json[0]["orchestrator_round"] == 1
    details_json = json.loads(args[22])
    assert details_json["investigation_id"] == "INV-PROV-9"
    # Evidence detail read API also exposes the provenance fields.
    finding_row = finding.model_dump(mode="json")
    for key in (
        "findings",
        "evidence_refs",
        "entities",
        "agent_recommended_actions",
        "missing_evidence",
        "limitations",
        "details",
    ):
        finding_row[key] = json.dumps(finding_row[key])
    pg_conn = FakeConnection(rows=[finding_row])
    pg_repo2 = PostgresFindingsRepository(FakePool(pg_conn))
    evidence_details = asyncio.run(
        pg_repo2.get_evidence_details(finding_id=finding.finding_id)
    )
    assert evidence_details[0]["source_result_id"] == "R-ORIGIN"
    assert evidence_details[0]["orchestrator_round"] == 1
