"""Unit and integration tests for the LangGraph Response / Action Agent."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from app.modules.agents.response import PlannedToolCall, ResponseAgent
from app.modules.agents.response.planner import _LLMActionPlanDraft
from app.modules.approvals.repository import InMemoryActionExecutionRepository
from app.modules.approvals.service import ApprovalService
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.tool_management import DryRunExecutionAdapter


class _FakeStructuredLLM:
    def with_structured_output(self, _schema: Any) -> "_FakeStructuredLLM":
        return self

    async def ainvoke(self, _prompt: Any) -> _LLMActionPlanDraft:
        return _LLMActionPlanDraft(
            summary="LLM planned firewall rule and telemetry check",
            steps=[
                PlannedToolCall(
                    tool_name="manage_firewall_rule",
                    arguments={
                        "action": "deny",
                        "ip": "198.51.100.77",
                        "port": 22,
                        "protocol": "tcp",
                    },
                    rationale="Block SSH brute force port from attacker IP.",
                )
            ],
        )


def _make_incident(action: RecommendedAction) -> IncidentRecord:
    return IncidentRecord(
        incident_id=action.incident_id,
        title="Test Incident",
        status="OPEN",
        severity="HIGH",
        confidence=0.9,
        summary="Test incident for Response Agent.",
        recommended_actions=[action],
    )


def test_response_agent_executes_and_rolls_back_ip_block(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    action = RecommendedAction(
        action_id="ACT-1",
        incident_id="INC-RESP-1",
        action_type="TEMPORARY_IP_BLOCK",
        name="Block attacker",
        description="Block 185.220.101.42",
        target="185.220.101.42",
        reason="Brute force",
        confidence=0.9,
    )
    asyncio.run(repo.create_incident(_make_incident(action)))

    adapter = DryRunExecutionAdapter()
    agent = ResponseAgent(adapter=adapter)
    service = ApprovalService(
        findings_repository=repo,
        execution_repository=InMemoryActionExecutionRepository(),
        runner=agent,
    )

    updated_action, execution = asyncio.run(
        service.approve_and_execute(
            incident_id="INC-RESP-1",
            action_id="ACT-1",
            decided_by="analyst1",
            decision_reason="Confirmed attack",
            parameters={"ttl_seconds": 1800},
        )
    )
    assert updated_action.approval_status == "EXECUTED"
    assert execution.approval_status == "EXECUTED"
    assert len(execution.tool_calls) == 1
    assert execution.tool_calls[0].verified is True
    assert execution.rollback is not None and execution.rollback.supported is True

    _, rolled_back = asyncio.run(
        service.rollback_action(
            incident_id="INC-RESP-1",
            action_id="ACT-1",
            requested_by="analyst1",
            reason="False positive",
        )
    )
    assert rolled_back.rollback is not None
    assert rolled_back.rollback.rolled_back is True
    assert adapter.executed_commands[-1] == [
        "iptables",
        "-D",
        "INPUT",
        "-s",
        "185.220.101.42",
        "-j",
        "DROP",
    ]


def test_response_agent_blocks_protected_ip_via_guardrails(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    action = RecommendedAction(
        action_id="ACT-GUARD-1",
        incident_id="INC-RESP-2",
        action_type="TEMPORARY_IP_BLOCK",
        name="Block localhost",
        description="Bad recommendation targeting loopback",
        target="127.0.0.1",
        reason="Noisy log",
        confidence=0.4,
    )
    asyncio.run(repo.create_incident(_make_incident(action)))

    adapter = DryRunExecutionAdapter()
    service = ApprovalService(
        findings_repository=repo,
        execution_repository=InMemoryActionExecutionRepository(),
        runner=ResponseAgent(adapter=adapter),
    )

    updated_action, execution = asyncio.run(
        service.approve_and_execute(
            incident_id="INC-RESP-2",
            action_id="ACT-GUARD-1",
            decided_by="analyst1",
        )
    )
    assert updated_action.approval_status == "FAILED"
    assert execution.error is not None
    assert "protected" in execution.error.lower()
    assert adapter.executed_commands == []


def test_response_agent_containment_review_with_llm_and_fallback() -> None:
    action = RecommendedAction(
        action_id="ACT-LLM-1",
        incident_id="INC-RESP-3",
        action_type="CONTAINMENT_REVIEW",
        name="Contain SSH attacker",
        description="Deny SSH from 198.51.100.77",
        target="198.51.100.77",
        reason="Repeated failed root logins",
        confidence=0.85,
    )
    incident = _make_incident(action)

    # With fake LLM
    adapter_llm = DryRunExecutionAdapter()
    agent_llm = ResponseAgent(adapter=adapter_llm, llm=_FakeStructuredLLM())
    res_llm = asyncio.run(
        agent_llm.execute_action(incident=incident, action=action, parameters={})
    )
    assert res_llm.success is True
    assert res_llm.tool_calls[0].tool_name == "manage_firewall_rule"

    # Without LLM -> heuristic fallback
    adapter_fb = DryRunExecutionAdapter()
    agent_fb = ResponseAgent(adapter=adapter_fb, llm=None)
    res_fb = asyncio.run(
        agent_fb.execute_action(incident=incident, action=action, parameters={})
    )
    assert res_fb.success is True
    assert res_fb.tool_calls[0].tool_name == "block_ip"


def test_response_agent_advisory_action_runs_no_commands() -> None:
    action = RecommendedAction(
        action_id="ACT-DOC-1",
        incident_id="INC-RESP-4",
        action_type="DOCUMENT_AND_CLOSE",
        name="Document incident",
        description="Close benign alert",
        target="web-01",
        reason="Authorized pentest",
        confidence=0.95,
    )
    adapter = DryRunExecutionAdapter()
    agent = ResponseAgent(adapter=adapter)
    res = asyncio.run(
        agent.execute_action(
            incident=_make_incident(action),
            action=action,
            parameters={},
        )
    )
    assert res.success is True
    assert res.tool_calls == []
    assert adapter.executed_commands == []
