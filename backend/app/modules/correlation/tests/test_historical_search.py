"""Tests for configurable historical search, lookback expansion, clamping, and LLM search tools."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from langchain_core.messages import AIMessage

from app.modules.correlation import CorrelationSearchConfig, correlate_orchestrator_output
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    ScriptedToolChatModel,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)


def test_search_config_env_overrides(monkeypatch) -> None:
    """CORRELATION_DEFAULT_LOOKBACK, CORRELATION_MAX_LOOKBACK, CORRELATION_SEARCH_LIMIT work from env."""
    monkeypatch.setenv("CORRELATION_DEFAULT_LOOKBACK", "3h")
    monkeypatch.setenv("CORRELATION_MAX_LOOKBACK", "48h")
    monkeypatch.setenv("CORRELATION_SEARCH_LIMIT", "25")
    cfg = CorrelationSearchConfig.from_env()
    assert cfg.default_lookback_seconds == 3 * 3600
    assert cfg.max_lookback_seconds == 48 * 3600
    assert cfg.search_limit == 25


def test_historical_search_expansion_finds_older_incident_and_clamps_to_max(tmp_path: Path) -> None:
    """An alert 6 hours later is outside 2h default lookback, found via justified search expansion."""
    t0 = datetime(2026, 11, 20, 4, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(hours=6)

    orch1 = make_orchestrator_result(alert_id="ALT-H1", results=[make_investigation_result(alert_id="ALT-H1", agent_id="WEB")])
    orch2 = make_orchestrator_result(alert_id="ALT-H2", results=[make_investigation_result(alert_id="ALT-H2", agent_id="os_agent")])

    def _llm_first(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Early Recon", "assigned_finding_ids": [fid], "summary": "Early recon at 04:00."}]}

    def _llm_expand(messages):
        payload = extract_payload_from_messages(messages)
        tel = payload["untrusted_telemetry_json"]
        assert tel["candidate_historical_findings"] == []  # 2h window does not reach 6h back!
        return {
            "search_expansion": {
                "needs_wider_search": True,
                "requested_lookback_seconds": 999999,  # Exceeds max_lookback=24h -> must clamp!
                "justification": "Check if web-01 had prior web exploitation earlier today.",
                "focus_entities": ["web-01"],
            },
            "incident_decisions": [],
            "analysis_summary": "Requesting wider 24h lookback.",
        }

    def _llm_after_expand(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        assert len(tel["candidate_historical_findings"]) == 1
        new_fid = tel["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "6-Hour Delayed Intrusion Chain",
                    "assigned_finding_ids": [new_fid],
                    "summary": "Expanded search found matching earlier web recon.",
                }
            ],
            "analysis_summary": "Correlated across 6-hour gap.",
        }

    deps = make_correlator_deps(
        tmp_path,
        groq_client=ScriptedLLMClient([_llm_first, _llm_expand, _llm_after_expand]),
        search_config=CorrelationSearchConfig(
            default_lookback_seconds=7200,  # 2h
            max_lookback_seconds=86400,  # 24h
            max_search_rounds=3,
        ),
    )
    correlate_orchestrator_output(orch1, deps, alert=make_alert(alert_id="ALT-H1", timestamp=t0))
    c2 = correlate_orchestrator_output(orch2, deps, alert=make_alert(alert_id="ALT-H2", timestamp=t1))

    assert c2.updated_incident_ids == ["INC-0001"]
    assert len(c2.search_history) == 2
    assert c2.search_history[1].clamped_to_max is True
    assert c2.search_history[1].lookback_seconds == 86400
    assert any("clamped" in w for w in c2.warnings)


def test_max_search_rounds_prevents_infinite_expansion_loop(tmp_path: Path) -> None:
    """Repeated search_expansion requests terminate cleanly at max_search_rounds."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    orch = make_orchestrator_result(alert_id="ALT-LOOP", results=[make_investigation_result(alert_id="ALT-LOOP", agent_id="WEB")])

    def _always_expand(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "search_expansion": {
                "needs_wider_search": True,
                "requested_lookback_seconds": 14400,
                "justification": "Keep looking further back.",
            },
            "incident_decisions": [],
            "unassigned_finding_ids": [fid],
            "analysis_summary": "Uncertain after search.",
        }

    deps = make_correlator_deps(
        tmp_path,
        groq_client=ScriptedLLMClient([_always_expand, _always_expand]),
        search_config=CorrelationSearchConfig(max_search_rounds=2),
    )
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-LOOP", timestamp=t0))

    assert corr.status == "COMPLETED"
    assert len(corr.unassigned_findings) == 1
    assert any("Maximum historical search rounds reached" in w for w in corr.warnings)


def test_tool_calling_loop_retrieves_evidence_and_incident_details(tmp_path: Path) -> None:
    """LangGraph tool_investigate invokes read-only search/detail tools and shares search budget."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=10)

    orch1 = make_orchestrator_result(
        alert_id="ALT-TOOL1",
        results=[
            make_investigation_result(
                alert_id="ALT-TOOL1",
                agent_id="WEB",
                evidence=[{"event_id": "EV-TOOL-1", "timestamp": t0.isoformat()}],
            )
        ],
    )
    orch2 = make_orchestrator_result(
        alert_id="ALT-TOOL2",
        results=[make_investigation_result(alert_id="ALT-TOOL2", agent_id="os_agent")],
    )

    # First run uses simple scripted client; second run uses ScriptedToolChatModel with real LangChain tools!
    def _seed(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Tool Seed", "assigned_finding_ids": [fid], "summary": "Seed"}]}

    deps1 = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_seed]))
    c1 = correlate_orchestrator_output(orch1, deps1, alert=make_alert(alert_id="ALT-TOOL1", timestamp=t0))
    hist_fid = c1.incidents[0].finding_ids[0]

    def _tool_step_1(_messages):
        return AIMessage(
            content="",
            tool_calls=[
                {"name": "get_incident_details", "args": {"incident_id": "INC-0001"}, "id": "tc-1"},
                {"name": "get_evidence_details", "args": {"finding_id": hist_fid}, "id": "tc-2"},
            ],
        )

    def _tool_step_2(_messages):
        return AIMessage(content="Retrieved incident and evidence details.")

    def _final_reason(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        assert len(tel["tool_observations"]) == 2
        new_fid = tel["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "update_existing",
                    "existing_incident_id": "INC-0001",
                    "title": "Tool-Verified Incident",
                    "assigned_finding_ids": [new_fid],
                    "summary": "Verified via get_incident_details and get_evidence_details.",
                }
            ]
        }

    tool_llm = ScriptedToolChatModel(
        tool_responses=[_tool_step_1, _tool_step_2],
        structured_responses=[_final_reason],
    )
    deps2 = make_correlator_deps(
        tmp_path,
        groq_client=tool_llm,
        enable_tool_calling=True,
        max_tool_rounds=3,
    )
    c2 = correlate_orchestrator_output(orch2, deps2, alert=make_alert(alert_id="ALT-TOOL2", timestamp=t1))

    assert c2.status == "COMPLETED"
    assert c2.updated_incident_ids == ["INC-0001"]
