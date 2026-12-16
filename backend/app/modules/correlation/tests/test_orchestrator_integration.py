"""Integration tests verifying Message Queue -> Orchestrator -> Correlator flow."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage

from app.modules.correlation import acorrelate_orchestrator_output, run_correlator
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
    ainvestigate_and_correlate,
    investigate_and_correlate,
    run_orchestrator,
    run_orchestrator_and_correlate,
)


def _orch_triage_client(selected: list[str]) -> MagicMock:
    client = MagicMock()
    client.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "selected_agents": selected,
                "is_ambiguous": False,
                "reasoning": f"Dispatched {', '.join(selected)}.",
            }
        )
    )
    return client


def _orch_deps(selected: list[str], *, web_runner=None, network_runner=None, os_runner=None) -> OrchestratorDependencies:
    return OrchestratorDependencies(
        max_followup_rounds=0,
        agent_timeout_seconds=5.0,
        llm_config=OrchestratorLLMConfig(
            groq_api_key="test-orch-groq",
            groq_model="openai/gpt-oss-20b",
            gemini_api_key=None,
            gemini_model=None,
            timeout_seconds=5.0,
            max_retries=0,
        ),
        groq_client=_orch_triage_client(selected),
        web_events_provider=lambda _a: [],
        network_repository_factory=lambda _a: object(),
        os_repository_factory=lambda _a: object(),
        web_runner=web_runner,
        network_runner=network_runner,
        os_runner=os_runner,
    )


def test_orchestrator_to_correlator_pipeline_via_official_entrypoint(tmp_path: Path) -> None:
    """Alert -> Orchestrator -> Correlator runs end-to-end without bypassing Orchestrator."""
    alert = make_alert(alert_id="ALT-INT-001")
    events: list[tuple[str, dict]] = []

    async def on_progress(name: str, payload: dict) -> None:
        events.append((name, payload))

    orch_deps = _orch_deps(
        ["web", "network"],
        web_runner=lambda a, _ev: make_investigation_result(
            alert_id=a.alert_id,
            agent_id="WEB",
            findings=["SQL injection attempt confirmed in HTTP body"],
            evidence=[{"event_id": "EV-INT-WEB", "timestamp": "2026-11-20T10:00:00Z"}],
        ),
        network_runner=lambda a, _repo: make_investigation_result(
            alert_id=a.alert_id,
            agent_id="network_agent",
            findings=["High-rate HTTP connections from 198.51.100.10"],
            evidence=[{"event_id": "EV-INT-NET", "timestamp": "2026-11-20T10:00:05Z"}],
        ),
    )

    def _corr_llm(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        fids = [f["finding_id"] for f in tel["new_findings"]]
        assert len(fids) == 2
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Integrated Web + Network SQLi Incident",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": fids,
                    "summary": "Orchestrator Web and Network findings correlated into INC-0001.",
                    "cross_agent_analysis": "Web SQLi payload matches high-rate network flow from same source.",
                }
            ]
        }

    corr_deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_corr_llm]))

    output = asyncio.run(
        run_orchestrator_and_correlate(
            alert,
            orchestrator_dependencies=orch_deps,
            correlator_dependencies=corr_deps,
            on_progress=on_progress,
        )
    )

    assert output["status"] == "completed"
    assert output["correlation_status"] == "completed"
    assert output["report"]["alert_id"] == "ALT-INT-001"
    assert output["correlation"]["created_incident_ids"] == ["INC-0001"]
    # Orchestrator emits agent_completed per agent (web + network), then
    # synthesizing; the integration helper then emits correlating before
    # correlation_completed. (No "investigation_completed" event is emitted
    # by the orchestrator graph.)
    event_names = [n for n, _ in events]
    assert event_names.count("agent_completed") == 2
    assert event_names[-3:] == [
        "synthesizing",
        "correlating",
        "correlation_completed",
    ]


def test_correlator_consumes_serialized_run_orchestrator_envelope_directly(tmp_path: Path) -> None:
    """run_correlator accepts the exact serialized dict returned by run_orchestrator(alert)."""
    alert = make_alert(alert_id="ALT-ENV-001")
    # Build an envelope matching run_orchestrator() output shape
    orch_envelope = {
        "status": "completed",
        "report": {
            "alert_id": "ALT-ENV-001",
            "status": "COMPLETED",
            "results": [
                make_investigation_result(
                    alert_id="ALT-ENV-001",
                    agent_id="WEB",
                    evidence=[{"event_id": "EV-ENV-1", "timestamp": "2026-11-20T10:00:00Z"}],
                ).model_dump(mode="json")
            ],
            "outcomes": [],
            "rounds_executed": 1,
            "followup_rounds_executed": 0,
            "current_round": 0,
            "retry_required": False,
            "stop_reason": None,
            "stopped_at_stage": "completed",
            "followup_decisions": [],
            "llm_events": [],
        },
    }

    def _corr_llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Consumed Envelope",
                    "assigned_finding_ids": [fid],
                    "summary": "Correlated directly from run_orchestrator envelope.",
                }
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_corr_llm]))
    res = asyncio.run(run_correlator(orch_envelope, deps, alert=alert))

    assert res["status"] == "completed"
    assert res["correlation"]["created_incident_ids"] == ["INC-0001"]


def test_sync_investigate_and_correlate_preserves_partial_orchestrator_output(tmp_path: Path) -> None:
    """Even when one Orchestrator agent fails, investigate_and_correlate preserves output and correlates."""
    alert = make_alert(alert_id="ALT-SYNC-PART")
    orch_deps = _orch_deps(
        ["web", "os_agent"],
        web_runner=lambda a, _ev: make_investigation_result(alert_id=a.alert_id, agent_id="WEB"),
        os_runner=lambda _a, _repo: (_ for _ in ()).throw(RuntimeError("OS log store offline")),
    )

    def _corr_llm(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Partial Investigation Incident",
                    "severity": "MEDIUM",
                    "confidence": 0.7,
                    "assigned_finding_ids": [fid],
                    "summary": "Web succeeded while OS agent failed.",
                }
            ]
        }

    corr_deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_corr_llm]))
    orch_res, corr_res = investigate_and_correlate(alert, orch_deps, corr_deps)

    assert orch_res.status == "PARTIAL"
    assert corr_res.status == "COMPLETED"
    assert any("PARTIAL" in w for w in corr_res.warnings)
