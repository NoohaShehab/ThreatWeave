"""Tests for 11-section Markdown incident report generation and failure isolation."""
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


def test_markdown_report_contains_all_required_sections_and_evidence(tmp_path: Path) -> None:
    """Generated INC-0001.md includes all 11 sections, evidence IDs, and pending approval notice."""
    orch = make_orchestrator_result(
        alert_id="ALT-RPT-1",
        results=[
            make_investigation_result(
                alert_id="ALT-RPT-1",
                agent_id="WEB",
                findings=["Path traversal attempt against /download"],
                evidence=[{"event_id": "EV-RPT-1", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Path Traversal on web-01",
                    "status": "OPEN",
                    "severity": "HIGH",
                    "confidence": 0.86,
                    "assigned_finding_ids": [fid],
                    "summary": "Attacker attempted directory traversal via /download.",
                    "confirmed_facts": ["Traversal sequence ../ observed in query string."],
                    "hypotheses": ["No confirmed file disclosure observed yet."],
                    "impact_assessment": "Attempted unauthorized file read.",
                    "unconfirmed_impact": ["Actual /etc/passwd contents exfiltration unconfirmed."],
                    "missing_information": ["HTTP response body size."],
                    "attack_chain": [
                        {
                            "step_id": "STEP-01",
                            "order": 1,
                            "timestamp": "2026-11-20T10:00:00Z",
                            "finding_ids": [fid],
                            "agent_source": "WEB",
                            "description": "GET /download?file=../../etc/passwd",
                            "evidence_refs": ["EV-RPT-1"],
                            "confidence": 0.86,
                        }
                    ],
                    "recommended_actions": [
                        {
                            "action_type": "COLLECT_ADDITIONAL_TELEMETRY",
                            "name": "Inspect web response bytes",
                            "description": "Check response payload length for EV-RPT-1.",
                            "target": "web-01",
                            "reason": "Determine whether traversal succeeded.",
                            "supporting_evidence": ["EV-RPT-1"],
                            "confidence": 0.85,
                        }
                    ],
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-RPT-1"))

    inc = corr.incidents[0]
    md = Path(inc.report.path).read_text(encoding="utf-8")
    expected_headings = [
        "# Incident Report — INC-0001",
        "## 1. Executive Summary",
        "## 2. Incident Metadata",
        "## 3. Detection and Investigation Overview",
        "## 4. Attack Timeline",
        "## 5. Attack Chain",
        "## 6. Evidence and Findings",
        "## 7. Correlation Analysis",
        "## 8. Impact Assessment",
        "## 9. Recommended Actions",
        "## 10. Missing Information and Next Steps",
        "## 11. Conclusion",
    ]
    for heading in expected_headings:
        assert heading in md
    assert "EV-RPT-1" in md
    assert "PENDING_APPROVAL" in md
    assert "Unconfirmed Outcomes" in md


def test_report_write_failure_preserves_incident_and_marks_partial(tmp_path: Path, monkeypatch) -> None:
    """If writing the .md file fails with OSError, the incident is still saved in repo."""
    orch = make_orchestrator_result(
        alert_id="ALT-RPT-FAIL",
        results=[make_investigation_result(alert_id="ALT-RPT-FAIL", agent_id="WEB")],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Report IO Fail", "assigned_finding_ids": [fid], "summary": "Should persist despite report error."}]}

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))

    # Point reports_dir to a regular file so mkdir/write fails deterministically with OSError
    blocker_file = tmp_path / "not_a_directory"
    blocker_file.write_text("occupied", encoding="utf-8")
    deps.reports_dir = blocker_file

    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-RPT-FAIL"))

    assert corr.status == "PARTIAL"
    assert corr.created_incident_ids == ["INC-0001"]
    inc = asyncio.run(deps.repository.get_incident("INC-0001"))
    assert inc is not None
    assert inc.report.status == "FAILED"
    assert any("Failed to write Markdown report" in w for w in corr.warnings)


def test_report_metadata_persistence_failure_does_not_lose_report_or_incident(tmp_path: Path, monkeypatch) -> None:
    """If update_incident_report_metadata raises, incident and generated .md file remain intact."""
    orch = make_orchestrator_result(
        alert_id="ALT-META-FAIL",
        results=[make_investigation_result(alert_id="ALT-META-FAIL", agent_id="WEB")],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Meta Fail", "assigned_finding_ids": [fid], "summary": "Summary."}]}

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))

    async def _boom(*_args, **_kwargs):
        raise RuntimeError("Simulated DB metadata write error")

    monkeypatch.setattr(deps.repository, "update_incident_report_metadata", _boom)

    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-META-FAIL"))

    # Required durable write failed: never clean COMPLETED/GENERATED, but
    # the generated Markdown file itself remains intact and accessible.
    assert corr.status == "PARTIAL"
    assert corr.incidents[0].report.status == "FAILED"
    assert Path(corr.incidents[0].report.path).exists()
    assert corr.incidents[0].report.content is not None
    assert any("Report metadata persistence failed" in w for w in corr.warnings)
