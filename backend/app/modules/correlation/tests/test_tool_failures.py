"""Tests for tool timeouts, tool exceptions, duplicate tool calls, and repository failures."""
from __future__ import annotations
import asyncio

import asyncio
from datetime import datetime, timezone
from pathlib import Path

from langchain_core.messages import AIMessage

from app.modules.correlation import correlate_orchestrator_output
from app.modules.correlation.repositories.base import CorrelationRepositoryError
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    ScriptedToolChatModel,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)


def test_tool_timeout_unknown_tool_and_duplicate_calls_degrade_gracefully(tmp_path: Path) -> None:
    """Tool timeouts, unknown tools, and duplicate tool calls do not crash correlation."""
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    orch1 = make_orchestrator_result(alert_id="ALT-TF1", results=[make_investigation_result(alert_id="ALT-TF1", agent_id="WEB")])
    orch2 = make_orchestrator_result(alert_id="ALT-TF2", results=[make_investigation_result(alert_id="ALT-TF2", agent_id="os_agent")])

    def _seed(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {"incident_decisions": [{"action": "create_new", "title": "Seed", "assigned_finding_ids": [fid], "summary": "Seed"}]}

    deps1 = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_seed]))
    correlate_orchestrator_output(orch1, deps1, alert=make_alert(alert_id="ALT-TF1", timestamp=t0))

    # Slow repository get_incident to trigger tool_timeout_seconds=0.05
    orig_get_inc = deps1.repository.get_incident

    async def _slow_get_incident(inc_id: str):
        await asyncio.sleep(0.25)
        return await orig_get_inc(inc_id)

    deps1.repository.get_incident = _slow_get_incident  # type: ignore[method-assign]

    def _tool_calls(_messages):
        return AIMessage(
            content="",
            tool_calls=[
                {"name": "get_incident_details", "args": {"incident_id": "INC-0001"}, "id": "t1"},
                {"name": "get_incident_details", "args": {"incident_id": "INC-0001"}, "id": "t2"},  # duplicate
                {"name": "nonexistent_tool", "args": {}, "id": "t3"},  # unknown
            ],
        )

    def _done_tools(_messages):
        return AIMessage(content="Proceeding.")

    def _final(messages):
        fid = extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "Resilient Standalone",
                    "assigned_finding_ids": [fid],
                    "summary": "Completed despite tool timeout.",
                }
            ]
        }

    tool_llm = ScriptedToolChatModel(
        tool_responses=[_tool_calls, _done_tools],
        structured_responses=[_final],
    )
    deps2 = make_correlator_deps(
        tmp_path,
        repository=deps1.repository,
        groq_client=tool_llm,
        enable_tool_calling=True,
        tool_timeout_seconds=0.05,
    )
    corr = correlate_orchestrator_output(orch2, deps2, alert=make_alert(alert_id="ALT-TF2", timestamp=t0))

    assert corr.status == "COMPLETED"
    assert any("timed out" in w for w in corr.warnings)


def test_repository_read_failure_preserves_new_findings(tmp_path: Path, monkeypatch) -> None:
    """Repository failure during idempotency check or search preserves findings in CorrelationResult."""
    orch = make_orchestrator_result(
        alert_id="ALT-REPO-ERR",
        results=[make_investigation_result(alert_id="ALT-REPO-ERR", agent_id="WEB")],
    )
    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([]))

    async def _fail_read(_key):
        raise CorrelationRepositoryError("Disk read failed")

    monkeypatch.setattr(deps.repository, "get_correlation_run", _fail_read)
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-REPO-ERR"))

    assert corr.status == "FAILED"
    assert len(corr.unassigned_findings) == 1
    assert corr.unassigned_findings[0].alert_id == "ALT-REPO-ERR"
    assert any("Repository lookup failed" in e for e in corr.errors)


def test_partial_persistence_failure_preserves_other_valid_data(tmp_path: Path, monkeypatch) -> None:
    """If saving an incident fails mid-plan, findings and other incidents still persist."""
    orch = make_orchestrator_result(
        alert_id="ALT-PERSIST-PART",
        results=[
            make_investigation_result(alert_id="ALT-PERSIST-PART", agent_id="WEB"),
            make_investigation_result(alert_id="ALT-PERSIST-PART", agent_id="network_agent"),
        ],
    )

    def _llm(messages):
        fids = [f["finding_id"] for f in extract_payload_from_messages(messages)["untrusted_telemetry_json"]["new_findings"]]
        return {
            "incident_decisions": [
                {"action": "create_new", "title": "Inc One", "assigned_finding_ids": [fids[0]], "summary": "First."},
                {"action": "create_new", "title": "Inc Two", "assigned_finding_ids": [fids[1]], "summary": "Second."},
            ]
        }

    deps = make_correlator_deps(tmp_path, groq_client=ScriptedLLMClient([_llm]))
    orig_create = deps.repository.create_incident
    calls = 0

    async def _flaky_create(inc):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise CorrelationRepositoryError("Transient write error on INC-0001")
        return await orig_create(inc)

    monkeypatch.setattr(deps.repository, "create_incident", _flaky_create)
    corr = correlate_orchestrator_output(orch, deps, alert=make_alert(alert_id="ALT-PERSIST-PART"))

    assert corr.status == "PARTIAL"
    assert len(corr.incidents) == 1
    assert len(asyncio.run(deps.repository.list_findings())) == 2
    assert any("Failed to persist incident plan" in e for e in corr.errors)
