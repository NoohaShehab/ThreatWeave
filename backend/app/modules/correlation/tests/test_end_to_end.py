"""End-to-end tests from simulated alerts -> real Orchestrator -> Correlator -> Report -> SOC Approval."""
from __future__ import annotations
import asyncio

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage

from app.modules.correlation import IncidentPersistenceService
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
)
from app.modules.orchestration import (
    OrchestratorDependencies,
    OrchestratorLLMConfig,
    investigate_and_correlate,
)


def test_full_e2e_multi_alert_incident_lifecycle_with_soc_approval(tmp_path: Path) -> None:
    """Simulates MQ -> Orchestrator -> Correlator across 2 related alerts + 1 unrelated alert + SOC approval."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=12)
    t2 = t0 + timedelta(minutes=18)

    def _make_orch_deps(agent_key: str, *, web_runner=None, network_runner=None, os_runner=None):
        triage = MagicMock()
        triage.invoke.return_value = AIMessage(
            content=json.dumps({"selected_agents": [agent_key], "is_ambiguous": False, "reasoning": "Route."})
        )
        return OrchestratorDependencies(
            max_followup_rounds=0,
            llm_config=OrchestratorLLMConfig(groq_api_key="k", groq_model="m", timeout_seconds=5.0, max_retries=0),
            groq_client=triage,
            web_events_provider=lambda _a: [],
            network_repository_factory=lambda _a: object(),
            os_repository_factory=lambda _a: object(),
            web_runner=web_runner,
            network_runner=network_runner,
            os_runner=os_runner,
        )

    # Alert 1: Web RCE
    a1 = make_alert(alert_id="ALT-E2E-1", timestamp=t0, alert_type="web_rce", target_asset="app-01")
    od1 = _make_orch_deps(
        "web",
        web_runner=lambda a, _ev: make_investigation_result(
            alert_id=a.alert_id,
            agent_id="WEB",
            findings=["Command injection payload in /api/exec"],
            evidence=[{"event_id": "EV-E2E-1", "timestamp": t0.isoformat(), "host": "app-01"}],
            confidence=0.88,
        ),
    )

    # Alert 2: Host persistence on app-01
    a2 = make_alert(alert_id="ALT-E2E-2", timestamp=t1, alert_type="persistence", target_asset="app-01")
    od2 = _make_orch_deps(
        "os_agent",
        os_runner=lambda a, _repo: make_investigation_result(
            alert_id=a.alert_id,
            agent_id="os_agent",
            findings=["www-data created cron persistence job"],
            evidence=[{"event_id": "EV-E2E-2", "timestamp": t1.isoformat(), "host": "app-01", "username": "www-data"}],
            confidence=0.95,
        ),
    )

    # Alert 3: Unrelated port scan on db-09
    a3 = make_alert(
        alert_id="ALT-E2E-3",
        timestamp=t2,
        source_ip="203.0.113.44",
        target_ip="10.0.9.9",
        target_asset="db-09",
        alert_type="port_scan",
    )
    od3 = _make_orch_deps(
        "network",
        network_runner=lambda a, _repo: make_investigation_result(
            alert_id=a.alert_id,
            agent_id="network_agent",
            findings=["External port scan against db-09"],
            evidence=[{"event_id": "EV-E2E-3", "timestamp": t2.isoformat(), "source_ip": "203.0.113.44"}],
            confidence=0.79,
        ),
    )

    def _corr1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Web Command Injection on app-01",
                    "severity": "HIGH",
                    "confidence": 0.88,
                    "assigned_finding_ids": [fid],
                    "summary": "Initial web command injection on app-01.",
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Monitor app-01 processes",
                            "description": "Watch child processes of web server.",
                            "target": "app-01",
                            "reason": "Potential RCE vector.",
                            "supporting_evidence": ["EV-E2E-1"],
                            "confidence": 0.85,
                        }
                    ],
                }
            ]
        }

    def _corr2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        new_fid = tel["new_findings"][0]["finding_id"]
        hist_fid = tel["candidate_historical_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Web RCE Leading to Cron Persistence on app-01",
                    "severity": "CRITICAL",
                    "confidence": 0.95,
                    "assigned_finding_ids": [new_fid],
                    "summary": "Confirmed intrusion chain: Web RCE followed by www-data cron persistence on app-01.",
                    "confirmed_facts": ["www-data wrote cron persistence after web RCE."],
                    "relationships": [
                        {
                            "source_finding_id": new_fid,
                            "target_finding_id": hist_fid,
                            "target_incident_id": "INC-0001",
                            "status": "CONFIRMED",
                            "relationship_type": "INDIRECT",
                            "reasoning": "Same compromised host app-01 and service account context.",
                            "supporting_evidence": ["EV-E2E-1", "EV-E2E-2"],
                            "confidence": 0.95,
                        }
                    ],
                    "attack_chain": [
                        {"step_id": "STEP-01", "order": 1, "timestamp": t0.isoformat(), "finding_ids": [hist_fid], "agent_source": "WEB", "description": "Web RCE", "evidence_refs": ["EV-E2E-1"], "confidence": 0.88},
                        {"step_id": "STEP-02", "order": 2, "timestamp": t1.isoformat(), "finding_ids": [new_fid], "agent_source": "os_agent", "description": "Cron persistence", "evidence_refs": ["EV-E2E-2"], "confidence": 0.95},
                    ],
                    "recommended_actions": [
                        {
                            "action_type": "CONTAINMENT_REVIEW",
                            "name": "Isolate app-01 pending IR",
                            "description": "Review host isolation for app-01.",
                            "target": "app-01",
                            "reason": "Confirmed persistence following RCE.",
                            "supporting_evidence": ["EV-E2E-1", "EV-E2E-2"],
                            "risks": ["Service downtime on app-01."],
                            "confidence": 0.92,
                        }
                    ],
                }
            ]
        }

    def _corr3(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "External Port Scan on db-09",
                    "severity": "LOW",
                    "confidence": 0.79,
                    "assigned_finding_ids": [fid],
                    "summary": "Unrelated external scan against db-09.",
                    "rejected_candidates": ["INC-0001: different source IP and target asset."],
                }
            ]
        }

    corr_deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_corr1, _corr2, _corr3]))

    _, c1 = investigate_and_correlate(a1, od1, corr_deps)
    _, c2 = investigate_and_correlate(a2, od2, corr_deps)
    _, c3 = investigate_and_correlate(a3, od3, corr_deps)

    assert c1.created_incident_ids == ["INC-0001"]
    assert c2.updated_incident_ids == ["INC-0001"]
    assert c3.created_incident_ids == ["INC-0002"]

    inc1 = asyncio.run(corr_deps.repository.get_incident("INC-0001"))
    assert inc1 is not None
    assert inc1.severity == "CRITICAL"
    assert len(inc1.recommended_actions) == 2
    assert all(act.approval_status == "PENDING_APPROVAL" for act in inc1.recommended_actions)

    # SOC Analyst explicitly approves containment review
    svc = IncidentPersistenceService(corr_deps.repository)
    approved = asyncio.run(svc.set_recommendation_approval(
        incident_id="INC-0001",
        action_id=inc1.recommended_actions[1].action_id,
        approval_status="APPROVED",
        decided_by="soc.analyst",
        decision_reason="Approved containment in lab.",
    ))
    assert approved.approval_status == "APPROVED"

    # Both Markdown reports exist and reflect distinct incidents
    md1 = Path(inc1.report.path).read_text(encoding="utf-8")
    md2 = Path(c3.incidents[0].report.path).read_text(encoding="utf-8")
    assert "ALT-E2E-1" in md1 and "ALT-E2E-2" in md1
    assert "ALT-E2E-3" in md2 and "ALT-E2E-3" not in md1
