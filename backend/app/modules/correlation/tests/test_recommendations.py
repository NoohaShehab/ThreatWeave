"""Tests for SOC recommended actions, approval workflow, and safety boundaries."""
from __future__ import annotations
import asyncio

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from app.modules.correlation import (
    IncidentPersistenceService,
    correlate_orchestrator_output,
)
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)


def test_recommendations_always_pending_and_support_soc_approval_lifecycle(tmp_path: Path) -> None:
    """Recommendations require explicit SOC approval and support valid status transitions."""
    orch = make_orchestrator_result(
        alert_id="ALT-REC-1",
        results=[
            make_investigation_result(
                alert_id="ALT-REC-1",
                agent_id="network_agent",
                evidence=[{"event_id": "EV-REC-1", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Confirmed Malicious C2 Beaconing",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "confidence": 0.91,
                    "assigned_finding_ids": [fid],
                    "summary": "Confirmed malicious outbound C2 traffic.",
                    "recommended_actions": [
                        {
                            "action_type": "TEMPORARY_IP_BLOCK",
                            "name": "Temporarily block malicious external IP",
                            "description": "Block 198.51.100.10 at perimeter firewall for 24h.",
                            "target": "198.51.100.10",
                            "reason": "Confirmed C2 traffic observed across multiple events.",
                            "supporting_evidence": ["EV-REC-1"],
                            "expected_benefit": "Halts active C2 beaconing.",
                            "risks": ["May disrupt legitimate traffic if IP is shared/NAT."],
                            "prerequisites": ["SOC analyst approval and Action Agent policy check."],
                            "confidence": 0.88,
                        },
                        {
                            "action_type": "REVIEW_AUTH_HISTORY",
                            "name": "Review host authentication history",
                            "description": "Inspect auth logs on web-01.",
                            "target": "web-01",
                            "reason": "Check for credential misuse.",
                            "supporting_evidence": ["EV-REC-1"],
                            "confidence": 0.8,
                        },
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-REC-1"))

    inc = corr.incidents[0]
    assert len(inc.recommended_actions) == 2
    assert all(a.approval_status == "PENDING_APPROVAL" for a in inc.recommended_actions)

    # Report must explicitly state pending SOC approval
    report_md = Path(inc.report.path).read_text(encoding="utf-8")
    assert "PENDING_APPROVAL" in report_md
    assert "await explicit SOC Analyst approval" in report_md

    # SOC approval lifecycle via IncidentPersistenceService
    svc = IncidentPersistenceService(deps.repository)
    block_act = inc.recommended_actions[0]
    review_act = inc.recommended_actions[1]

    approved = asyncio.run(svc.set_recommendation_approval(
        incident_id="INC-0001",
        action_id=block_act.action_id,
        approval_status="APPROVED",
        decided_by="analyst.sara",
        decision_reason="Verified malicious IP in lab perimeter.",
    ))
    assert approved.approval_status == "APPROVED"
    assert approved.approved_by == "analyst.sara"

    rejected = asyncio.run(svc.set_recommendation_approval(
        incident_id="INC-0001",
        action_id=review_act.action_id,
        approval_status="REJECTED",
        decided_by="analyst.sara",
        decision_reason="Already reviewed manually.",
    ))
    assert rejected.approval_status == "REJECTED"

    # Invalid transition from REJECTED -> APPROVED must raise ValueError
    with pytest.raises(ValueError, match="Invalid approval status transition"):
        asyncio.run(svc.set_recommendation_approval(
            incident_id="INC-0001",
            action_id=review_act.action_id,
            approval_status="APPROVED",
            decided_by="analyst.sara",
        ))

    # Missing decided_by must raise ValueError
    with pytest.raises(ValueError, match="decided_by"):
        asyncio.run(svc.set_recommendation_approval(
            incident_id="INC-0001",
            action_id=block_act.action_id,
            approval_status="EXECUTED",
            decided_by="  ",
        ))


def test_existing_soc_approval_preserved_when_incident_updated_later(tmp_path: Path) -> None:
    """Later incremental updates must preserve prior APPROVED action status and deduplicate."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=10)

    orch1 = make_orchestrator_result(alert_id="ALT-P1", results=[make_investigation_result(alert_id="ALT-P1", agent_id="WEB")])
    orch2 = make_orchestrator_result(alert_id="ALT-P2", results=[make_investigation_result(alert_id="ALT-P2", agent_id="os_agent")])

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Suspicious Activity",
                    "assigned_finding_ids": [fid],
                    "summary": "Initial suspicious alert.",
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Monitor host",
                            "description": "Monitor web-01 processes.",
                            "target": "web-01",
                            "reason": "Insufficient evidence for containment.",
                        }
                    ],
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
                    "title": "Updated Suspicious Activity",
                    "assigned_finding_ids": [fid],
                    "summary": "Follow-up activity on web-01.",
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Monitor host",
                            "description": "Monitor web-01 processes.",
                            "target": "web-01",
                            "reason": "Duplicate suggestion should deduplicate.",
                        },
                        {
                            "action_type": "COLLECT_ADDITIONAL_TELEMETRY",
                            "name": "Collect auditd logs",
                            "description": "Gather full syscall trail.",
                            "target": "web-01",
                            "reason": "New OS evidence warrants deeper audit.",
                        },
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    c1 = correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-P1", timestamp=t0))
    act_id = c1.incidents[0].recommended_actions[0].action_id

    asyncio.run(IncidentPersistenceService(deps.repository).set_recommendation_approval(
        incident_id="INC-0001",
        action_id=act_id,
        approval_status="APPROVED",
        decided_by="soc_lead",
    ))

    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-P2", timestamp=t1))
    acts = c2.incidents[0].recommended_actions
    assert len(acts) == 2
    assert acts[0].action_id == act_id
    assert acts[0].approval_status == "APPROVED"
    assert acts[1].approval_status == "PENDING_APPROVAL"
