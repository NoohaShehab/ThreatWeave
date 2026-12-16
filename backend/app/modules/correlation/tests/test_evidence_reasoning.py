"""Tests for evidence reasoning: uncertainty (Scenario F), contradicting/missing evidence, benign, re-evaluation (Scenario I)."""
from __future__ import annotations
import asyncio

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


def test_uncertain_relationship_explicit_and_not_merged(tmp_path: Path) -> None:
    """Scenario F: Insufficient evidence records UncertainRelationship without merging."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=25)

    orch1 = make_orchestrator_result(
        alert_id="ALT-F1",
        results=[make_investigation_result(alert_id="ALT-F1", agent_id="WEB", evidence=[{"event_id": "EV-F1", "timestamp": t0.isoformat()}])],
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-F2",
        results=[make_investigation_result(alert_id="ALT-F2", agent_id="os_agent", evidence=[{"event_id": "EV-F2", "timestamp": t1.isoformat()}])],
    )

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Web Probe", "assigned_finding_ids": [fid], "summary": "Web probe."}]}

    def _llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        new_fid = tel["new_findings"][0]["finding_id"]
        hist_fid = tel["candidate_historical_findings"][0]["finding_id"]
        return {
            "incident_decisions": [],
            "unassigned_finding_ids": [new_fid],
            "uncertain_relationships": [
                {
                    "finding_id": new_fid,
                    "candidate_incident_id": "INC-0001",
                    "candidate_finding_id": hist_fid,
                    "reason_for_uncertainty": "Host sudo event occurred 25m later on same server, but process lineage is missing.",
                    "supporting_evidence": ["EV-F2"],
                    "contradicting_evidence": ["EV-F1"],
                    "needed_evidence": ["Process parent PID tree", "Session correlation ID"],
                }
            ],
            "analysis_summary": "Kept new finding unassigned with explicit uncertainty.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-F1", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-F2", timestamp=t1))

    assert c2.updated_incident_ids == []
    assert c2.created_incident_ids == []
    assert len(c2.unassigned_findings) == 1
    assert c2.unassigned_findings[0].correlation_status == "UNCERTAIN"
    assert len(c2.uncertain_relationships) == 1
    unc = c2.uncertain_relationships[0]
    assert unc.candidate_incident_id == "INC-0001"
    assert unc.needed_evidence == ["Process parent PID tree", "Session correlation ID"]
    # Candidate incident also stores the uncertain relationship for future re-evaluation
    inc1 = asyncio.run(deps.repository.get_incident("INC-0001"))
    assert len(inc1.uncertain_relationships) == 1


def test_benign_activity_and_unconfirmed_impact_separation(tmp_path: Path) -> None:
    """Benign/unconfirmed activity separates confirmed facts from hypotheses and avoids overclaiming."""
    orch = make_orchestrator_result(
        alert_id="ALT-BENIGN",
        results=[
            make_investigation_result(
                alert_id="ALT-BENIGN",
                agent_id="network_agent",
                findings=["Routine internal healthcheck traffic matched baseline."],
                confidence=0.25,
                evidence=[{"event_id": "EV-BEN-1", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Benign Healthcheck Traffic",
                    "status": "OPEN",
                    "severity": "INFO",
                    "confidence": 0.9,
                    "confidence_rationale": "Consistent with baseline internal monitoring.",
                    "assigned_finding_ids": [fid],
                    "summary": "Traffic matches authorized healthcheck pattern; no malicious indicators.",
                    "confirmed_facts": ["Traffic matched baseline monitoring profile."],
                    "hypotheses": ["Alert rule threshold may be overly sensitive."],
                    "impact_assessment": "No observed compromise or operational impact.",
                    "unconfirmed_impact": ["None suspected."],
                    "recommended_actions": [
                        {
                            "action_type": "DOCUMENT_AND_CLOSE",
                            "name": "Document benign traffic",
                            "description": "Record false-positive rule trigger for tuning.",
                            "target": "RULE-001",
                            "reason": "Evidence indicates authorized baseline behavior.",
                            "supporting_evidence": ["EV-BEN-1"],
                            "confidence": 0.9,
                        }
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-BENIGN", severity="low"))

    inc = corr.incidents[0]
    assert inc.severity == "INFO"
    assert inc.confirmed_facts == ["Traffic matched baseline monitoring profile."]
    assert inc.hypotheses == ["Alert rule threshold may be overly sensitive."]
    assert inc.recommended_actions[0].action_type == "DOCUMENT_AND_CLOSE"


def test_scenario_i_existing_incident_reevaluated_preserving_prior_history(tmp_path: Path) -> None:
    """Scenario I: Later corroborating evidence updates severity/confidence while preserving audit history."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=30)

    orch1 = make_orchestrator_result(alert_id="ALT-I1", results=[make_investigation_result(alert_id="ALT-I1", agent_id="WEB", confidence=0.45)])
    orch2 = make_orchestrator_result(alert_id="ALT-I2", results=[make_investigation_result(alert_id="ALT-I2", agent_id="os_agent", confidence=0.95)])

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Low-Confidence Web Anomaly",
                    "status": "UNCERTAIN",
                    "severity": "LOW",
                    "confidence": 0.45,
                    "assigned_finding_ids": [fid],
                    "summary": "Ambiguous parameter anomaly.",
                    "confirmed_facts": ["Single anomalous HTTP query logged."],
                }
            ]
        }

    def _llm2(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Confirmed Web-to-Root Privilege Escalation",
                    "status": "OPEN",
                    "severity": "CRITICAL",
                    "confidence": 0.94,
                    "assigned_finding_ids": [fid],
                    "summary": "New OS evidence confirms active compromise.",
                    "confirmed_facts": ["Unauthorized sudo shell spawned from web service."],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-I1", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-I2", timestamp=t1))

    inc = c2.incidents[0]
    assert not hasattr(inc, "status")
    assert inc.severity == "CRITICAL"
    assert inc.confidence == 0.94
    assert len(inc.confirmed_facts) == 2
    assert [a.action for a in inc.audit_history[:2]] == ["CREATED", "REPORT_GENERATED"]
    assert any(a.action == "UPDATED" and a.details.get("previous_severity") == "LOW" for a in inc.audit_history)
