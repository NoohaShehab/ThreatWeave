"""Tests for idempotent replay, partial-completion retry recovery, and duplicate prevention."""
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


def test_identical_orchestrator_output_replays_idempotently(tmp_path: Path) -> None:
    """Re-processing the exact same OrchestratorResult returns IDEMPOTENT_REPLAY with zero duplicates."""
    orch = make_orchestrator_result(
        alert_id="ALT-IDEM-1",
        results=[
            make_investigation_result(
                alert_id="ALT-IDEM-1",
                agent_id="WEB",
                evidence=[{"event_id": "EV-IDEM-1", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Idempotent Incident",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": [fid],
                    "summary": "Initial correlation.",
                    "recommended_actions": [
                        {
                            "action_type": "MONITOR_HOST",
                            "name": "Monitor host",
                            "description": "Monitor web-01.",
                            "target": "web-01",
                            "reason": "Evidence-backed.",
                            "supporting_evidence": ["EV-IDEM-1"],
                        }
                    ],
                }
            ]
        }

    llm = ScriptedLLMClient([_llm])  # Only 1 response! Second call must NOT invoke LLM.
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-IDEM-1")

    first = correlate_orchestrator_output(orch, deps, alert=alert)
    second = correlate_orchestrator_output(orch, deps, alert=alert)

    assert first.status == "COMPLETED"
    assert second.status == "IDEMPOTENT_REPLAY"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    assert len(asyncio.run(deps.repository.list_findings())) == 1
    assert len(llm.calls) == 1


def test_retry_after_partial_report_failure_recovers_without_duplicate_incident(tmp_path: Path) -> None:
    """If Run 1 saves INC-0001 but fails report write (PARTIAL), Run 2 recovers report without creating INC-0002."""
    orch = make_orchestrator_result(
        alert_id="ALT-RETRY-PART",
        results=[make_investigation_result(alert_id="ALT-RETRY-PART", agent_id="WEB")],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Recoverable Incident",
                    "assigned_finding_ids": [fid],
                    "summary": "Created before report failure.",
                }
            ]
        }

    llm = ScriptedLLMClient([_llm])  # Only 1 LLM response! Recovery must NOT re-call LLM or create INC-0002.
    deps = make_correlator_deps(tmp_path, groq_client=llm)

    blocker = tmp_path / "blocked_reports_dir"
    blocker.write_text("cannot mkdir here", encoding="utf-8")
    deps.reports_dir = blocker

    first = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-RETRY-PART"))
    assert first.status == "PARTIAL"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1

    # Fix reports_dir and retry same Orchestrator output
    deps.reports_dir = tmp_path / "reports"
    second = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-RETRY-PART"))

    assert second.status == "COMPLETED"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    inc = asyncio.run(deps.repository.get_incident("INC-0001"))
    assert inc is not None
    assert inc.report.status == "GENERATED"
    assert Path(inc.report.path).exists()
    assert len(llm.calls) == 1


def test_idempotency_record_failure_downgrades_completed_to_partial(tmp_path: Path, monkeypatch) -> None:
    """save_correlation_run failure must not return clean COMPLETED; retry stays duplicate-free."""
    orch = make_orchestrator_result(
        alert_id="ALT-IDEM-FAIL",
        results=[
            make_investigation_result(
                alert_id="ALT-IDEM-FAIL",
                agent_id="WEB",
                evidence=[{"event_id": "EV-IDEM-FAIL", "timestamp": "2026-11-20T10:00:00Z"}],
            )
        ],
    )

    def _llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Idem Fail Incident",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": [fid],
                    "summary": "Initial correlation.",
                }
            ]
        }

    llm = ScriptedLLMClient([_llm])
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-IDEM-FAIL")

    async def _fail_save(_key, _result):
        raise RuntimeError("run record write failed")

    monkeypatch.setattr(deps.repository, "save_correlation_run", _fail_save)
    first = correlate_orchestrator_output(orch, deps, alert=alert)
    assert first.status == "PARTIAL"
    assert any("idempotency" in e.lower() for e in first.errors)
    assert len(asyncio.run(deps.repository.list_incidents())) == 1

    # Retry with persistence restored: recovers without duplicating the incident.
    monkeypatch.undo()
    second = correlate_orchestrator_output(orch, deps, alert=alert)
    assert second.status == "COMPLETED"
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    assert len(llm.calls) == 1
