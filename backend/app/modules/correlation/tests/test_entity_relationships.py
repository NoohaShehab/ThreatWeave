"""Tests for Scenarios G & H: indirect links, shared entities, NAT/proxy/DHCP, guardrails."""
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


def test_indirect_relationship_across_web_host_network(tmp_path: Path) -> None:
    """Scenario G: Web -> Host -> Network indirect chain correlated via host/process bridge."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=8)

    orch_web = make_orchestrator_result(
        alert_id="ALT-G1",
        results=[
            make_investigation_result(
                alert_id="ALT-G1",
                agent_id="WEB",
                evidence=[
                    {
                        "event_id": "EV-WEB-RCE",
                        "timestamp": t0.isoformat(),
                        "source_ip": "198.51.100.55",
                        "host": "app-srv-01",
                    }
                ],
            )
        ],
    )
    # Network alert uses internal host -> external C2 IP (no direct shared external source IP)
    orch_net = make_orchestrator_result(
        alert_id="ALT-G2",
        results=[
            make_investigation_result(
                alert_id="ALT-G2",
                agent_id="network_agent",
                evidence=[
                    {
                        "event_id": "EV-NET-C2",
                        "timestamp": t1.isoformat(),
                        "source_ip": "10.0.10.5",
                        "destination_ip": "203.0.113.200",
                        "host": "app-srv-01",
                    }
                ],
            )
        ],
    )

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Web RCE on app-srv-01",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "confidence": 0.82,
                    "assigned_finding_ids": [fid],
                    "summary": "Web RCE attempt against app-srv-01.",
                }
            ]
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
                    "title": "Web RCE Leading to Outbound C2 from app-srv-01",
                    "status": "INVESTIGATING",
                    "severity": "CRITICAL",
                    "confidence": 0.9,
                    "assigned_finding_ids": [new_fid],
                    "summary": "Indirect link via app-srv-01 connecting web RCE to outbound connection.",
                    "cross_agent_analysis": "Web agent saw RCE on app-srv-01; Network agent saw outbound connection from app-srv-01 8 minutes later.",
                    "relationships": [
                        {
                            "source_finding_id": new_fid,
                            "target_finding_id": hist_fid,
                            "target_incident_id": "INC-0001",
                            "status": "LIKELY",
                            "relationship_type": "INDIRECT",
                            "reasoning": "Connected via compromised host app-srv-01 shortly after web RCE.",
                            "supporting_evidence": ["EV-WEB-RCE", "EV-NET-C2"],
                            "confidence": 0.87,
                        }
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch_web, deps, alert=make_alert(alert_id="ALT-G1", timestamp=t0))
    c2 = correlate_orchestrator_output(
        orch_net,
        deps,
        alert=make_alert(
            alert_id="ALT-G2",
            timestamp=t1,
            source_ip="10.0.10.5",
            target_ip="203.0.113.200",
            target_asset="app-srv-01",
        ),
    )

    inc = c2.incidents[0]
    assert inc.incident_id == "INC-0001"
    assert inc.relationship_assessments[0].relationship_type == "INDIRECT"
    assert "app-srv-01" in inc.cross_agent_analysis


def test_shared_nat_ip_or_username_does_not_auto_merge(tmp_path: Path) -> None:
    """Scenario H: Shared NAT IP or shared username alone stays separate / contextual."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=15)

    orch1 = make_orchestrator_result(
        alert_id="ALT-NAT1",
        results=[make_investigation_result(alert_id="ALT-NAT1", agent_id="WEB")],
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-NAT2",
        results=[make_investigation_result(alert_id="ALT-NAT2", agent_id="os_agent")],
    )

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "NAT IP Web Alert",
                    "assigned_finding_ids": [fid],
                    "summary": "Web activity behind corporate NAT 198.51.100.10.",
                }
            ]
        }

    def _llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        new_fid = tel["new_findings"][0]["finding_id"]
        hist_fid = tel["candidate_historical_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Separate SSH Activity Behind Same NAT",
                    "status": "OPEN",
                    "severity": "LOW",
                    "confidence": 0.72,
                    "assigned_finding_ids": [new_fid],
                    "summary": "Shared NAT IP alone is insufficient to link to INC-0001.",
                    "rejected_candidates": ["INC-0001: shared corporate NAT/proxy IP only."],
                    "relationships": [
                        {
                            "source_finding_id": new_fid,
                            "target_finding_id": hist_fid,
                            "target_incident_id": "INC-0001",
                            "status": "UNRELATED",
                            "relationship_type": "CONTEXTUAL_ONLY",
                            "reasoning": "Shared NAT gateway IP without corroborating session/host evidence.",
                            "shared_entities_contextual": ["198.51.100.10"],
                            "confidence": 0.78,
                        }
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-NAT1", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-NAT2", timestamp=t1))

    assert c2.created_incident_ids == ["INC-0002"]
    assert c2.incidents[0].relationship_assessments[0].relationship_type == "CONTEXTUAL_ONLY"
    assert len(asyncio.run(deps.repository.list_incidents())) == 2


def test_python_guardrail_blocks_forced_merge_when_relationship_is_possible(tmp_path: Path) -> None:
    """Validation blocks an update_existing decision if the LLM itself rated the link POSSIBLE."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=5)

    orch1 = make_orchestrator_result(alert_id="ALT-G-BASE", results=[make_investigation_result(alert_id="ALT-G-BASE", agent_id="WEB")])
    orch2 = make_orchestrator_result(alert_id="ALT-G-UNC", results=[make_investigation_result(alert_id="ALT-G-UNC", agent_id="os_agent")])

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Base", "assigned_finding_ids": [fid], "summary": "Base"}]}

    def _contradictory_llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        new_fid = tel["new_findings"][0]["finding_id"]
        hist_fid = tel["candidate_historical_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Should Not Merge",
                    "assigned_finding_ids": [new_fid],
                    "summary": "Contradictory draft.",
                    "relationships": [
                        {
                            "source_finding_id": new_fid,
                            "target_finding_id": hist_fid,
                            "target_incident_id": "INC-0001",
                            "status": "POSSIBLE",
                            "relationship_type": "CONTEXTUAL_ONLY",
                            "reasoning": "Only shares a username; could be DHCP or normal admin.",
                            "missing_information": ["Need session ID."],
                            "confidence": 0.4,
                        }
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _contradictory_llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-G-BASE", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-G-UNC", timestamp=t1))

    # Guardrail must refuse the forced merge and preserve finding as UNCERTAIN
    assert c2.updated_incident_ids == []
    assert len(c2.unassigned_findings) == 1
    assert c2.unassigned_findings[0].correlation_status == "UNCERTAIN"
    assert len(c2.uncertain_relationships) == 1
    assert any("Prevented forced merge" in w for w in c2.warnings)
    assert len(asyncio.run(deps.repository.get_incident("INC-0001")).finding_ids) == 1
