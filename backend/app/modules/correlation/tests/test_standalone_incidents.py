"""Tests for Scenario A, B, and partial/empty Orchestrator standalone incidents."""
from __future__ import annotations
import asyncio

from datetime import datetime, timezone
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
from app.modules.orchestration.models import AgentExecutionRecord


def test_first_alert_empty_repo_creates_standalone_incident(tmp_path: Path) -> None:
    """Scenario A: No historical data is not an error; creates INC-0001 and saves report."""
    alert = make_alert(alert_id="ALT-FIRST-001")
    res = make_investigation_result(
        alert_id="ALT-FIRST-001",
        agent_id="WEB",
        findings=["SQL injection attempt on /login"],
        evidence=[
            {
                "event_id": "EV-WEB-001",
                "timestamp": "2026-11-20T10:00:00Z",
                "source_ip": "198.51.100.10",
                "request": {"method": "POST", "url": "/login?id=1' OR '1'='1"},
            }
        ],
    )
    orch = make_orchestrator_result(alert_id="ALT-FIRST-001", results=[res])

    def _respond(messages):
        payload = extract_payload_from_messages(messages)
        telemetry = payload["untrusted_telemetry_json"]
        assert telemetry["candidate_historical_findings"] == []
        assert telemetry["candidate_existing_incidents"] == []
        fid = telemetry["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "SQL Injection Attempt on /login",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "confidence": 0.88,
                    "assigned_finding_ids": [fid],
                    "summary": "Standalone SQL injection probe detected on web-01.",
                    "confirmed_facts": ["HTTP POST payload contained SQLi syntax."],
                    "attack_chain": [
                        {
                            "step_id": "STEP-01",
                            "order": 1,
                            "timestamp": "2026-11-20T10:00:00Z",
                            "finding_ids": [fid],
                            "agent_source": "WEB",
                            "description": "SQLi payload sent to /login.",
                            "evidence_refs": ["EV-WEB-001"],
                            "confidence": 0.88,
                        }
                    ],
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Monitor web-01 database queries",
                            "description": "Watch for follow-up SQLi probes or DB errors.",
                            "target": "web-01",
                            "reason": "Single SQLi attempt observed without confirmed compromise.",
                            "supporting_evidence": ["EV-WEB-001"],
                            "confidence": 0.8,
                        }
                    ],
                }
            ],
            "analysis_summary": "Created standalone incident for initial SQLi alert.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_respond]))
    corr = correlate_orchestrator_output(orch, deps, alert=alert)

    assert corr.status == "COMPLETED"
    assert corr.created_incident_ids == ["INC-0001"]
    assert len(corr.incidents) == 1
    inc = corr.incidents[0]
    assert inc.incident_id == "INC-0001"
    assert inc.alert_ids == ["ALT-FIRST-001"]
    assert inc.report.status == "GENERATED"
    assert Path(inc.report.path).exists()
    assert asyncio.run(deps.repository.get_incident("INC-0001")) is not None
    assert len(asyncio.run(deps.repository.list_findings())) == 1


def test_unrelated_second_alert_creates_separate_incident(tmp_path: Path) -> None:
    """Scenario B: Unrelated new alert creates INC-0002 while keeping INC-0001 intact."""
    t1 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 20, 10, 20, 0, tzinfo=timezone.utc)

    alert1 = make_alert(alert_id="ALT-A", timestamp=t1, source_ip="198.51.100.10")
    orch1 = make_orchestrator_result(
        alert_id="ALT-A",
        results=[make_investigation_result(alert_id="ALT-A", agent_id="WEB")],
    )
    alert2 = make_alert(
        alert_id="ALT-B",
        timestamp=t2,
        source_ip="203.0.113.77",
        target_ip="10.0.5.99",
        target_asset="db-02",
        alert_type="port_scan",
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-B",
        results=[make_investigation_result(alert_id="ALT-B", agent_id="network_agent")],
    )

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Web SQLi Probe",
                    "status": "OPEN",
                    "severity": "MEDIUM",
                    "confidence": 0.75,
                    "assigned_finding_ids": [fid],
                    "summary": "Web probe from 198.51.100.10.",
                }
            ],
            "analysis_summary": "Created INC-0001.",
        }

    def _llm2(messages):
        telemetry = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        assert len(telemetry["candidate_existing_incidents"]) == 1
        fid = telemetry["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Unrelated Port Scan on db-02",
                    "status": "OPEN",
                    "severity": "LOW",
                    "confidence": 0.8,
                    "assigned_finding_ids": [fid],
                    "summary": "Port scan from 203.0.113.77 is unrelated to INC-0001.",
                    "rejected_candidates": ["INC-0001: different source IP, target asset, and attack vector."],
                }
            ],
            "analysis_summary": "Created separate INC-0002.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    c1 = correlate_orchestrator_output(orch1, deps, alert=alert1)
    c2 = correlate_orchestrator_output(orch2, deps, alert=alert2)

    assert c1.created_incident_ids == ["INC-0001"]
    assert c2.created_incident_ids == ["INC-0002"]
    assert len(asyncio.run(deps.repository.list_incidents())) == 2
    assert Path(c1.incidents[0].report.path).name == "INC-0001.md"
    assert Path(c2.incidents[0].report.path).name == "INC-0002.md"


def test_orchestrator_with_no_results_is_preserved_not_discarded(tmp_path: Path) -> None:
    """Orchestrator FAILED/empty results still preserve alert context and limitations."""
    alert = make_alert(alert_id="ALT-EMPTY-001")
    orch = make_orchestrator_result(
        alert_id="ALT-EMPTY-001",
        status="FAILED",
        results=[],
        outcomes=[
            AgentExecutionRecord(
                task_key="web|ALT-EMPTY-001",
                agent_id="WEB",
                agent_key="web",
                round_number=0,
                execution_status="FAILED",
                error_category="timeout",
                error_message="Web agent timed out.",
            )
        ],
        stop_reason="All agents failed.",
    )

    def _llm(messages):
        telemetry = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        assert len(telemetry["new_findings"]) == 1
        f = telemetry["new_findings"][0]
        assert f["agent_id"] == "orchestrator"
        assert f["missing_evidence"]
        return {
            "incident_decisions": [],
            "unassigned_finding_ids": [f["finding_id"]],
            "analysis_summary": "Preserved failed Orchestrator investigation as unassigned due to missing agent results.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    corr = correlate_orchestrator_output(orch, deps, alert=alert)

    assert corr.status == "COMPLETED"
    assert corr.incidents == []
    assert len(corr.unassigned_findings) == 1
    assert corr.unassigned_findings[0].alert_id == "ALT-EMPTY-001"
    assert any("PARTIAL" in w or "FAILED" in w for w in corr.warnings)
    assert len(asyncio.run(deps.repository.list_findings())) == 1


def test_partial_orchestrator_single_and_multi_agent_findings(tmp_path: Path) -> None:
    """Orchestrator PARTIAL output with one completed and one timed-out agent preserves limitations."""
    alert = make_alert(alert_id="ALT-PARTIAL-001")
    net_res = make_investigation_result(
        alert_id="ALT-PARTIAL-001",
        agent_id="network_agent",
        findings=["Port scan across 12 ports"],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-PARTIAL-001",
        status="PARTIAL",
        results=[net_res],
        outcomes=[
            AgentExecutionRecord(
                task_key="network|ALT-PARTIAL-001",
                agent_id="network_agent",
                agent_key="network",
                round_number=0,
                execution_status="COMPLETED",
                result_id=net_res.result_id,
            ),
            AgentExecutionRecord(
                task_key="os_agent|ALT-PARTIAL-001",
                agent_id="os_agent",
                agent_key="os_agent",
                round_number=0,
                execution_status="TIMED_OUT",
                error_category="timeout",
                error_message="Host agent timed out.",
            ),
        ],
    )

    def _llm(messages):
        f = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]
        assert any("TIMED_OUT" in lim for lim in f["limitations"])
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Partial Network Scan Investigation",
                    "status": "INVESTIGATING",
                    "severity": "MEDIUM",
                    "confidence": 0.65,
                    "assigned_finding_ids": [f["finding_id"]],
                    "summary": "Network agent observed scan; OS agent timed out.",
                    "missing_information": ["Host-level OS telemetry unavailable due to timeout."],
                }
            ],
            "analysis_summary": "Created incident with explicit partial investigation caveats.",
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    corr = correlate_orchestrator_output(orch, deps, alert=alert)

    assert corr.status == "COMPLETED"
    assert len(corr.incidents) == 1
    assert corr.incidents[0].missing_information == ["Host-level OS telemetry unavailable due to timeout."]
    assert any("partial or missing agent telemetry" in w for w in corr.warnings)
