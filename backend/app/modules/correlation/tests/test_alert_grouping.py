"""Tests for Scenarios C, D, E, J, and K (grouping, multi-group, closed, merges)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.modules.correlation import correlate_orchestrator_output
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)


def test_related_alert_updates_existing_incident_without_duplicate(tmp_path: Path) -> None:
    """Scenario C: Related follow-up alert updates INC-0001 instead of creating a duplicate."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=15)

    orch1 = make_orchestrator_result(
        alert_id="ALT-C1",
        results=[
            make_investigation_result(
                alert_id="ALT-C1",
                agent_id="WEB",
                evidence=[{"event_id": "EV-C1", "timestamp": t0.isoformat()}],
            )
        ],
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-C2",
        results=[
            make_investigation_result(
                alert_id="ALT-C2",
                agent_id="os_agent",
                evidence=[{"event_id": "EV-C2", "timestamp": t1.isoformat()}],
            )
        ],
    )

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Initial Web Intrusion",
                    "status": "OPEN",
                    "severity": "MEDIUM",
                    "confidence": 0.7,
                    "assigned_finding_ids": [fid],
                    "summary": "Initial web exploitation attempt.",
                }
            ],
            "analysis_summary": "Created INC-0001.",
        }

    def _llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        new_fid = tel["new_findings"][0]["finding_id"]
        hist_fid = tel["candidate_historical_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Confirmed Web-to-Host Intrusion",
                    "status": "INVESTIGATING",
                    "severity": "CRITICAL",
                    "confidence": 0.92,
                    "assigned_finding_ids": [new_fid],
                    "summary": "Web exploit followed by suspicious OS process execution.",
                    "relationships": [
                        {
                            "source_finding_id": new_fid,
                            "target_finding_id": hist_fid,
                            "target_incident_id": "INC-0001",
                            "status": "CONFIRMED",
                            "relationship_type": "INDIRECT",
                            "reasoning": "Same target host and shell spawn immediately after web payload.",
                            "supporting_evidence": ["EV-C1", "EV-C2"],
                            "confidence": 0.92,
                        }
                    ],
                }
            ],
            "analysis_summary": "Updated INC-0001 with correlated OS finding.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-C1", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-C2", timestamp=t1))

    assert c2.updated_incident_ids == ["INC-0001"]
    assert c2.created_incident_ids == []
    assert len(deps.repository.list_incidents()) == 1
    inc = deps.repository.get_incident("INC-0001")
    assert inc is not None
    assert inc.severity == "CRITICAL"
    assert inc.confidence == 0.92
    assert inc.alert_ids == ["ALT-C1", "ALT-C2"]
    assert len(inc.timeline) == 2
    assert len(inc.relationship_assessments) == 1
    report_text = Path(inc.report.path).read_text(encoding="utf-8")
    assert "ALT-C1" in report_text and "ALT-C2" in report_text


def test_one_to_many_relationships_and_multiple_independent_groups(tmp_path: Path) -> None:
    """Scenarios D & E: Multiple findings in one run split into existing + new separate incidents."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=10)

    orch1 = make_orchestrator_result(
        alert_id="ALT-BASE",
        results=[make_investigation_result(alert_id="ALT-BASE", agent_id="WEB")],
    )
    res_os = make_investigation_result(
        alert_id="ALT-MULTI",
        agent_id="os_agent",
        findings=["Post-exploit shell spawned by www-data"],
    )
    res_net = make_investigation_result(
        alert_id="ALT-MULTI",
        agent_id="network_agent",
        findings=["Unrelated external port scan from separate scanner"],
    )
    orch2 = make_orchestrator_result(alert_id="ALT-MULTI", results=[res_os, res_net])

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Web Exploit",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "confidence": 0.8,
                    "assigned_finding_ids": [fid],
                    "summary": "Web exploit on web-01.",
                }
            ],
            "analysis_summary": "Created INC-0001.",
        }

    def _llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        by_agent = {f["agent_id"]: f["finding_id"] for f in tel["new_findings"]}
        hist_fid = tel["candidate_historical_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Web Exploit + Host Shell",
                    "status": "INVESTIGATING",
                    "severity": "CRITICAL",
                    "confidence": 0.9,
                    "assigned_finding_ids": [by_agent["os_agent"]],
                    "summary": "OS finding correlates with INC-0001.",
                    "relationships": [
                        {
                            "source_finding_id": by_agent["os_agent"],
                            "target_finding_id": hist_fid,
                            "target_incident_id": "INC-0001",
                            "status": "CONFIRMED",
                            "relationship_type": "DIRECT",
                            "reasoning": "Same host and service account.",
                            "confidence": 0.9,
                        }
                    ],
                },
                {
                    "action": "create_new",
                    "title": "Independent External Port Scan",
                    "status": "OPEN",
                    "severity": "LOW",
                    "confidence": 0.85,
                    "assigned_finding_ids": [by_agent["network_agent"]],
                    "summary": "Unrelated external scan kept separate.",
                },
            ],
            "analysis_summary": "Updated INC-0001 and created INC-0002 independently.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-BASE", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-MULTI", timestamp=t1))

    assert c2.updated_incident_ids == ["INC-0001"]
    assert c2.created_incident_ids == ["INC-0002"]
    assert len(c2.incidents) == 2


def test_closed_incident_not_auto_reopened_and_explicit_reopen_works(tmp_path: Path) -> None:
    """Scenario J: Closed incidents are never silently reopened; explicit reopen preserves history."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=20)
    t2 = t0 + timedelta(minutes=40)

    orch1 = make_orchestrator_result(
        alert_id="ALT-J1",
        results=[make_investigation_result(alert_id="ALT-J1", agent_id="WEB")],
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-J2",
        results=[make_investigation_result(alert_id="ALT-J2", agent_id="WEB")],
    )
    orch3 = make_orchestrator_result(
        alert_id="ALT-J3",
        results=[make_investigation_result(alert_id="ALT-J3", agent_id="os_agent")],
    )

    def _create_closed(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Closed Initial Incident",
                    "status": "CLOSED",
                    "severity": "LOW",
                    "confidence": 0.7,
                    "assigned_finding_ids": [fid],
                    "summary": "Initial alert closed after triage.",
                }
            ],
            "analysis_summary": "Created closed incident.",
        }

    def _try_silent_update_on_closed(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "reopen_closed_incident": False,
                    "title": "New Occurrence",
                    "status": "OPEN",
                    "severity": "MEDIUM",
                    "confidence": 0.75,
                    "assigned_finding_ids": [fid],
                    "summary": "Attempted update without reopen authorization.",
                }
            ],
            "analysis_summary": "Guarded closed incident.",
        }

    def _explicit_reopen(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "reopen_closed_incident": True,
                    "reopen_reason": "Post-exploitation persistence confirms same compromise continued.",
                    "title": "Reopened Intrusion",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": [fid],
                    "summary": "Explicitly reopened INC-0001.",
                }
            ],
            "analysis_summary": "Reopened INC-0001 with audit trail.",
        }

    deps = make_correlator_deps(
        tmp_path,
        groq_client=ScriptedLLMClient([_create_closed, _try_silent_update_on_closed, _explicit_reopen]),
    )
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-J1", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-J2", timestamp=t1))
    # Should have created INC-0002 referencing INC-0001 instead of silently reopening INC-0001
    assert c2.created_incident_ids == ["INC-0002"]
    assert deps.repository.get_incident("INC-0001").status == "CLOSED"
    assert "INC-0001" in c2.incidents[0].related_closed_incident_ids

    c3 = correlate_orchestrator_output(orch3, deps, alert=make_alert(alert_id="ALT-J3", timestamp=t2))
    assert c3.updated_incident_ids == ["INC-0001"]
    inc1 = deps.repository.get_incident("INC-0001")
    assert inc1.status == "OPEN"
    assert any(a.action == "REOPENED" for a in inc1.audit_history)


def test_possible_incident_merge_proposal_non_destructive(tmp_path: Path) -> None:
    """Scenario K: Merge recommendation validates IDs, keeps both incidents, and records audit."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=5)
    t2 = t0 + timedelta(minutes=10)

    orch1 = make_orchestrator_result(alert_id="ALT-M1", results=[make_investigation_result(alert_id="ALT-M1", agent_id="WEB")])
    orch2 = make_orchestrator_result(alert_id="ALT-M2", results=[make_investigation_result(alert_id="ALT-M2", agent_id="network_agent")])
    orch3 = make_orchestrator_result(
        alert_id="ALT-M3",
        results=[
            make_investigation_result(
                alert_id="ALT-M3",
                agent_id="os_agent",
                evidence=[{"event_id": "EV-M3", "timestamp": t2.isoformat()}],
            )
        ],
    )

    def _c1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Inc 1", "assigned_finding_ids": [fid], "summary": "S1"}]}

    def _c2(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Inc 2", "assigned_finding_ids": [fid], "summary": "S2"}]}

    def _c3(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Inc 1 Updated",
                    "assigned_finding_ids": [fid],
                    "summary": "Bridge finding connects INC-0001 and INC-0002.",
                }
            ],
            "merge_proposals": [
                {
                    "canonical_incident_id": "INC-0001",
                    "source_incident_ids": ["INC-0002"],
                    "reasoning": "Host process bridge links web exploit and outbound network C2.",
                    "supporting_evidence": ["EV-M3"],
                    "contradicting_evidence": [],
                }
            ],
            "analysis_summary": "Proposed merge of INC-0002 into INC-0001.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_c1, _c2, _c3]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-M1", timestamp=t0))
    correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-M2", timestamp=t1))
    c3 = correlate_orchestrator_output(orch3, deps, alert=make_alert(alert_id="ALT-M3", timestamp=t2))

    assert len(c3.merge_recommendations) == 1
    mrg = c3.merge_recommendations[0]
    assert mrg.canonical_incident_id == "INC-0001"
    assert mrg.source_incident_ids == ["INC-0002"]
    assert mrg.status == "PENDING_REVIEW"
    # Both incidents preserved non-destructively
    assert deps.repository.get_incident("INC-0001") is not None
    assert deps.repository.get_incident("INC-0002") is not None
    assert any(a.action == "MERGE_RECOMMENDED" for a in deps.repository.get_incident("INC-0001").audit_history)
