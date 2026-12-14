"""Tests for temporal reasoning: event_time vs ingestion_time, late/out-of-order, skew, TZ."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.modules.correlation import CorrelatorInput, correlate_orchestrator_output
from app.modules.correlation.services.extraction_service import extract_normalized_findings
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)


def test_late_arriving_event_uses_event_time_not_ingestion_time(tmp_path: Path) -> None:
    """An event occurring at 10:00 arriving at 13:00 correlates against 10:00 context."""
    t_event_1 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t_ingest_1 = datetime(2026, 11, 20, 10, 1, 0, tzinfo=timezone.utc)

    t_event_2 = datetime(2026, 11, 20, 10, 20, 0, tzinfo=timezone.utc)
    t_ingest_2 = datetime(2026, 11, 20, 13, 30, 0, tzinfo=timezone.utc)  # 3h10m late!

    orch1 = make_orchestrator_result(alert_id="ALT-T1", results=[make_investigation_result(alert_id="ALT-T1", agent_id="WEB")])
    orch2 = make_orchestrator_result(alert_id="ALT-T2", results=[make_investigation_result(alert_id="ALT-T2", agent_id="network_agent")])

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "T1", "assigned_finding_ids": [fid], "summary": "S1"}]}

    def _llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        # Even though ingestion_time was 13:30 (3.5h later), default 2h lookback around event_time 10:20 found ALT-T1 at 10:00!
        assert len(tel["candidate_historical_findings"]) == 1
        assert "Late-arriving event" in (tel["new_findings"][0]["clock_skew_note"] or "")
        new_fid = tel["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Late Event Correlated",
                    "assigned_finding_ids": [new_fid],
                    "summary": "Correlated using event_time.",
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-T1", timestamp=t_event_1), ingestion_time=t_ingest_1)
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-T2", timestamp=t_event_2), ingestion_time=t_ingest_2)

    assert c2.updated_incident_ids == ["INC-0001"]
    inc = c2.incidents[0]
    assert inc.timeline[0].event_time == t_event_1
    assert inc.timeline[1].event_time == t_event_2
    assert inc.timeline[1].ingestion_time == t_ingest_2


def test_out_of_order_events_sort_chronologically_by_event_time(tmp_path: Path) -> None:
    """Earlier event arriving AFTER a later event still appears first in timeline."""
    t_early = datetime(2026, 11, 20, 9, 50, 0, tzinfo=timezone.utc)
    t_late = datetime(2026, 11, 20, 10, 10, 0, tzinfo=timezone.utc)

    orch_late = make_orchestrator_result(alert_id="ALT-LATE", results=[make_investigation_result(alert_id="ALT-LATE", agent_id="network_agent")])
    orch_early = make_orchestrator_result(alert_id="ALT-EARLY", results=[make_investigation_result(alert_id="ALT-EARLY", agent_id="WEB")])

    def _llm1(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Late First", "assigned_finding_ids": [fid], "summary": "Late"}]}

    def _llm2(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        assert len(tel["candidate_historical_findings"]) == 1
        fid = tel["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Ordered Timeline",
                    "assigned_finding_ids": [fid],
                    "summary": "Early event arrived out of order.",
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm1, _llm2]))
    correlate_orchestrator_output(orch_late, deps, alert=make_alert(alert_id="ALT-LATE", timestamp=t_late))
    c2 = correlate_orchestrator_output(orch_early, deps, alert=make_alert(alert_id="ALT-EARLY", timestamp=t_early))

    inc = c2.incidents[0]
    assert [e.alert_id for e in inc.timeline] == ["ALT-EARLY", "ALT-LATE"]
    assert inc.first_observed_time == t_early
    assert inc.last_observed_time == t_late


def test_timezone_normalization_clock_skew_and_missing_timestamp(tmp_path: Path) -> None:
    """Handles timezone offsets, forward clock skew, and missing timestamps cleanly."""
    tz_plus2 = timezone(timedelta(hours=2))
    # 12:00+02:00 == 10:00Z; ingestion at 09:50Z => +10 min clock skew
    alert_tz = make_alert(
        alert_id="ALT-TZ",
        timestamp=datetime(2026, 11, 20, 12, 0, 0, tzinfo=tz_plus2),
    )
    orch_tz = make_orchestrator_result(
        alert_id="ALT-TZ",
        results=[make_investigation_result(alert_id="ALT-TZ", agent_id="WEB")],
    )
    findings_tz, _, _ = extract_normalized_findings(
        CorrelatorInput.from_orchestrator_output(
            orch_tz,
            alert=alert_tz,
            ingestion_time=datetime(2026, 11, 20, 9, 50, 0, tzinfo=timezone.utc),
        )
    )
    assert findings_tz[0].event_time == datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    assert "clock skew" in (findings_tz[0].clock_skew_note or "")

    # Missing event_time: must NOT substitute ingestion_time
    orch_missing = make_orchestrator_result(
        alert_id="ALT-NOTS",
        results=[make_investigation_result(alert_id="ALT-NOTS", agent_id="os_agent", evidence=[])],
    )

    def _llm_missing(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Missing Timestamp Finding",
                    "status": "UNCERTAIN",
                    "assigned_finding_ids": [fid],
                    "summary": "Event lacks original timestamp.",
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm_missing]))
    corr = correlate_orchestrator_output(
        orch_missing,
        deps,
        alert=None,
        ingestion_time=datetime(2026, 11, 20, 15, 0, 0, tzinfo=timezone.utc),
    )

    inc = corr.incidents[0]
    assert inc.first_observed_time is None
    assert inc.timeline[0].event_time is None
    assert inc.timeline[0].ordering_uncertain is True
    assert any("Event timestamp missing" in w for w in corr.warnings)
