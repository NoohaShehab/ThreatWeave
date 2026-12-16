"""Tests for LLM output reliability, failover, schema validation, and anti-hallucination."""
from __future__ import annotations
import asyncio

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


def test_groq_invalid_outputs_failover_to_gemini(tmp_path: Path) -> None:
    """Invalid JSON / empty / invalid confidence / bad enum on Groq fails over to Gemini."""
    orch = make_orchestrator_result(
        alert_id="ALT-LLM-1",
        results=[make_investigation_result(alert_id="ALT-LLM-1", agent_id="WEB")],
    )

    def _valid_gemini(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Recovered via Gemini",
                    "severity": "MEDIUM",
                    "confidence": 0.8,
                    "assigned_finding_ids": [fid],
                    "summary": "Gemini fallback succeeded after Groq returned invalid JSON.",
                }
            ]
        }

    # Groq configured with max_retries=1 -> tries twice: invalid JSON, then invalid confidence (>1.0)
    groq = ScriptedLLMClient(
        [
            "not json at all",
            '{"incident_decisions": [{"action": "create_new", "title": "Bad", "confidence": 1.7, "assigned_finding_ids": [], "summary": "x"}]}',
        ]
    )
    gemini = ScriptedLLMClient([_valid_gemini])
    deps = make_correlator_deps(tmp_path, groq_client=groq, gemini_client=gemini)

    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-LLM-1"))
    assert corr.status == "COMPLETED"
    assert corr.created_incident_ids == ["INC-0001"]
    assert any(e.provider == "groq" and e.outcome == "failed" and e.error_category == "invalid_output" for e in corr.llm_events)
    assert any(e.provider == "gemini" and e.outcome == "succeeded" for e in corr.llm_events)


def test_both_llm_providers_fail_preserves_findings_without_fabricating(tmp_path: Path) -> None:
    """Total LLM outage (timeout/rate-limit/empty) preserves findings in repo and returns FAILED."""
    orch = make_orchestrator_result(
        alert_id="ALT-OUTAGE",
        results=[make_investigation_result(alert_id="ALT-OUTAGE", agent_id="os_agent")],
    )

    groq = ScriptedLLMClient([TimeoutError("Groq timeout"), TimeoutError("Groq timeout")])
    gemini = ScriptedLLMClient([RuntimeError("429 rate limit exceeded"), ""])
    deps = make_correlator_deps(tmp_path, groq_client=groq, gemini_client=gemini)

    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-OUTAGE"))

    assert corr.status == "FAILED"
    assert corr.incidents == []
    assert len(corr.unassigned_findings) == 1
    assert len(asyncio.run(deps.repository.list_findings())) == 1
    assert len(corr.errors) >= 1


def test_hallucinated_ids_evidence_and_unsupported_actions_are_stripped(tmp_path: Path) -> None:
    """Hallucinated finding/incident/evidence IDs and unsupported actions are safely rejected."""
    orch = make_orchestrator_result(
        alert_id="ALT-HAL-1",
        results=[
            make_investigation_result(
                alert_id="ALT-HAL-1",
                agent_id="WEB",
                evidence=[{"event_id": "EV-REAL-1", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )

    def _hallucinating_llm(messages):
        real_fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-9999",  # Does not exist!
                    "title": "Cleaned Incident",
                    "severity": "HIGH",
                    "confidence": 0.85,
                    "assigned_finding_ids": [real_fid, "FND-FAKE-999"],
                    "summary": "Valid summary with fake refs mixed in.",
                    "relationships": [
                        {
                            "source_finding_id": real_fid,
                            "target_finding_id": "FND-FAKE-999",
                            "target_incident_id": "INC-9999",
                            "status": "CONFIRMED",
                            "relationship_type": "DIRECT",
                            "reasoning": "Test relationship validation.",
                            "supporting_evidence": ["EV-REAL-1", "EV-HALLUCINATED"],
                            "confidence": 0.9,
                        }
                    ],
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Valid monitor action",
                            "description": "Monitor web-01.",
                            "target": "web-01",
                            "reason": "Evidence-grounded monitoring.",
                            "supporting_evidence": ["EV-REAL-1", "EV-FAKE"],
                            "confidence": 0.8,
                        }
                    ],
                }
            ],
            "uncertain_relationships": [
                {
                    "finding_id": "FND-NONEXISTENT",
                    "reason_for_uncertainty": "Should be dropped.",
                }
            ],
            "merge_proposals": [
                {
                    "canonical_incident_id": "INC-NONEXISTENT",
                    "source_incident_ids": ["INC-ALSO-FAKE"],
                    "reasoning": "Should be dropped.",
                }
            ],
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_hallucinating_llm]))
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-HAL-1"))

    assert corr.status == "COMPLETED"
    inc = corr.incidents[0]
    assert inc.incident_id == "INC-0001"  # Converted unknown update_existing -> create_new
    assert inc.finding_ids == [corr.incidents[0].finding_ids[0]]
    assert "FND-FAKE-999" not in inc.finding_ids
    assert inc.relationship_assessments[0].target_finding_id is None
    assert inc.relationship_assessments[0].target_incident_id is None
    assert inc.relationship_assessments[0].supporting_evidence == ["EV-REAL-1"]
    assert inc.recommended_actions[0].supporting_evidence == ["EV-REAL-1"]
    assert corr.uncertain_relationships == []
    assert corr.merge_recommendations == []
    assert len(corr.warnings) >= 5
