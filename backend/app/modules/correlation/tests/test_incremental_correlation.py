"""Tests for incremental multi-alert correlation over time."""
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


def test_incremental_multi_stage_attack_chain_with_interleaved_noise(tmp_path: Path) -> None:
    """Web (T0) -> Unrelated Noise (T+10m) -> OS PrivEsc (T+20m) -> Network Exfil (T+35m)."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=10)
    t2 = t0 + timedelta(minutes=20)
    t3 = t0 + timedelta(minutes=35)

    o_web = make_orchestrator_result(
        alert_id="ALT-INC-1",
        results=[
            make_investigation_result(
                alert_id="ALT-INC-1",
                agent_id="WEB",
                evidence=[{"event_id": "EV-1", "timestamp": t0.isoformat(), "host": "web-01"}],
            )
        ],
    )
    o_noise = make_orchestrator_result(
        alert_id="ALT-NOISE",
        results=[
            make_investigation_result(
                alert_id="ALT-NOISE",
                agent_id="network_agent",
                evidence=[{"event_id": "EV-NOISE", "timestamp": t1.isoformat(), "source_ip": "203.0.113.88"}],
            )
        ],
    )
    o_os = make_orchestrator_result(
        alert_id="ALT-INC-2",
        results=[
            make_investigation_result(
                alert_id="ALT-INC-2",
                agent_id="os_agent",
                evidence=[{"event_id": "EV-2", "timestamp": t2.isoformat(), "host": "web-01", "username": "www-data"}],
            )
        ],
    )
    o_exfil = make_orchestrator_result(
        alert_id="ALT-INC-3",
        results=[
            make_investigation_result(
                alert_id="ALT-INC-3",
                agent_id="network_agent",
                evidence=[{"event_id": "EV-3", "timestamp": t3.isoformat(), "source_ip": "10.0.0.20", "destination_ip": "198.51.100.99"}],
            )
        ],
    )

    def _s1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Stage 1: Web RCE", "severity": "HIGH", "confidence": 0.8, "assigned_finding_ids": [fid], "summary": "Web RCE on web-01."}]}

    def _s2(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Unrelated Noise Scan", "severity": "LOW", "confidence": 0.7, "assigned_finding_ids": [fid], "summary": "Unrelated external noise."}]}

    def _s3(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        assert len(tel["candidate_existing_incidents"]) == 2
        fid = tel["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Stage 2: Web RCE + Host PrivEsc",
                    "severity": "CRITICAL",
                    "confidence": 0.9,
                    "assigned_finding_ids": [fid],
                    "summary": "www-data escalated privileges on web-01.",
                    "rejected_candidates": ["INC-0002: external scan on different host."],
                }
            ]
        }

    def _s4(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        fid = tel["new_findings"][0]["finding_id"]
        inc1 = next(i for i in tel["candidate_existing_incidents"] if i["incident_id"] == "INC-0001")
        assert len(inc1["finding_ids"]) == 2
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Full Attack Chain: Web RCE -> PrivEsc -> Exfiltration",
                    "severity": "CRITICAL",
                    "confidence": 0.95,
                    "assigned_finding_ids": [fid],
                    "summary": "Outbound exfiltration from web-01 completes multi-stage intrusion.",
                    "attack_chain": [
                        {"step_id": "STEP-01", "order": 1, "timestamp": t0.isoformat(), "finding_ids": [inc1["finding_ids"][0]], "agent_source": "WEB", "description": "Web RCE", "evidence_refs": ["EV-1"], "confidence": 0.85},
                        {"step_id": "STEP-02", "order": 2, "timestamp": t2.isoformat(), "finding_ids": [inc1["finding_ids"][1]], "agent_source": "os_agent", "description": "Privilege escalation", "evidence_refs": ["EV-2"], "confidence": 0.9},
                        {"step_id": "STEP-03", "order": 3, "timestamp": t3.isoformat(), "finding_ids": [fid], "agent_source": "network_agent", "description": "Outbound data transfer", "evidence_refs": ["EV-3"], "confidence": 0.95},
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_s1, _s2, _s3, _s4]))
    correlate_orchestrator_output(o_web, deps, alert=make_alert(alert_id="ALT-INC-1", timestamp=t0))
    correlate_orchestrator_output(o_noise, deps, alert=make_alert(alert_id="ALT-NOISE", timestamp=t1, source_ip="203.0.113.88", target_ip="10.9.9.9", target_asset="fw-01"))
    correlate_orchestrator_output(o_os, deps, alert=make_alert(alert_id="ALT-INC-2", timestamp=t2))
    c4 = correlate_orchestrator_output(o_exfil, deps, alert=make_alert(alert_id="ALT-INC-3", timestamp=t3, source_ip="10.0.0.20", target_ip="198.51.100.99"))

    inc1 = c4.incidents[0]
    assert inc1.incident_id == "INC-0001"
    assert inc1.alert_ids == ["ALT-INC-1", "ALT-INC-2", "ALT-INC-3"]
    assert inc1.agent_sources == ["WEB", "os_agent", "network_agent"]
    assert len(inc1.attack_chain) == 3
    assert len(inc1.timeline) == 3
    assert asyncio.run(deps.repository.get_incident("INC-0002")).alert_ids == ["ALT-NOISE"]
    report_text = Path(inc1.report.path).read_text(encoding="utf-8")
    assert "ALT-INC-1" in report_text and "ALT-INC-2" in report_text and "ALT-INC-3" in report_text
    assert "ALT-NOISE" not in report_text
