"""Shared deterministic fixtures and mock LLM helpers for Correlator tests."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from app.modules.correlation.llm import CorrelatorLLMConfig
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.services.search_service import CorrelationSearchConfig
from app.modules.correlation.state import CorrelatorDependencies
from app.modules.orchestration.models import (
    AgentExecutionRecord,
    OrchestratorResult,
    OrchestratorStatus,
)
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.investigations import InvestigationResultSchema


def make_alert(
    *,
    alert_id: str = "ALT-001",
    rule_id: str = "RULE-001",
    rule_type: str = "web_attack",
    alert_type: str = "SQLI_ATTEMPT",
    severity: str = "high",
    timestamp: datetime | None = None,
    source_ip: str = "198.51.100.10",
    target_ip: str | None = "10.0.0.20",
    target_asset: str | None = "web-01",
    evidence: list[Any] | None = None,
    details: dict[str, Any] | None = None,
) -> AlertSchema:
    return AlertSchema(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_type=rule_type,
        alert_type=alert_type,
        severity=severity,
        timestamp=(
            timestamp
            if timestamp is not None
            else datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
        ),
        source=Source(ip=source_ip),
        target=Target(ip=target_ip, asset=target_asset),
        evidence=evidence or [],
        details=details or {},
    )


def make_investigation_result(
    *,
    result_id: str | None = None,
    alert_id: str = "ALT-001",
    agent_id: str = "WEB",
    status: str = "COMPLETED",
    findings: list[str] | None = None,
    evidence: list[Any] | None = None,
    confidence: float = 0.85,
    recommended_actions: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> InvestigationResultSchema:
    return InvestigationResultSchema(
        result_id=result_id or f"RES-{agent_id}-{uuid4().hex[:8].upper()}",
        alert_id=alert_id,
        agent_id=agent_id,
        status=status,
        findings=findings if findings is not None else [f"{agent_id} suspicious finding"],
        evidence=evidence if evidence is not None else [],
        confidence=confidence,
        recommended_actions=recommended_actions or [],
        details=details or {},
    )


def make_orchestrator_result(
    *,
    alert_id: str = "ALT-001",
    status: OrchestratorStatus = "COMPLETED",
    results: list[InvestigationResultSchema] | None = None,
    outcomes: list[AgentExecutionRecord] | None = None,
    stop_reason: str | None = None,
    retry_required: bool = False,
) -> OrchestratorResult:
    res_list = results if results is not None else []
    if outcomes is None:
        outcomes_list = []
        for r in res_list:
            agent_key = (
                "web"
                if r.agent_id == "WEB"
                else ("network" if r.agent_id == "network_agent" else "os_agent")
            )
            outcomes_list.append(
                AgentExecutionRecord(
                    task_key=f"{agent_key}|{alert_id}|{r.result_id}",
                    agent_id=r.agent_id,
                    agent_key=agent_key,  # type: ignore[arg-type]
                    round_number=0,
                    execution_status="COMPLETED",
                    result_id=r.result_id,
                )
            )
    else:
        outcomes_list = outcomes

    return OrchestratorResult(
        alert_id=alert_id,
        status=status,
        results=res_list,
        outcomes=outcomes_list,
        rounds_executed=1 if outcomes_list else 0,
        followup_rounds_executed=0,
        current_round=0,
        retry_required=retry_required,
        stop_reason=stop_reason,
        stopped_at_stage="completed" if not retry_required else "review",
    )


class ScriptedLLMClient:
    """Simple invoke/ainvoke mock LLM returning scripted dicts, JSON strings, or exceptions."""

    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.calls: list[list[Any]] = []

    def invoke(self, messages: list[Any]) -> Any:
        self.calls.append(messages)
        if not self._responses:
            raise RuntimeError("No scripted responses left.")
        nxt = self._responses.pop(0)
        if callable(nxt):
            nxt = nxt(messages)
        if isinstance(nxt, BaseException):
            raise nxt
        if isinstance(nxt, dict):
            return AIMessage(content=json.dumps(nxt))
        if isinstance(nxt, str):
            return AIMessage(content=nxt)
        return nxt


class ScriptedToolChatModel(BaseChatModel):
    """Fake BaseChatModel supporting bind_tools and with_structured_output for graph tests."""

    tool_responses: list[Any]
    structured_responses: list[Any]
    recorded_messages: list[Any] = []

    @property
    def _llm_type(self) -> str:
        return "scripted-tool-chat-model"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self

    def with_structured_output(self, schema: Any, **kwargs: Any) -> Any:
        parent = self

        class _StructuredRunnable:
            async def ainvoke(self, messages: list[Any]) -> Any:
                parent.recorded_messages.append(messages)
                if not parent.structured_responses:
                    raise RuntimeError("No structured responses left.")
                nxt = parent.structured_responses.pop(0)
                if callable(nxt):
                    nxt = nxt(messages)
                if isinstance(nxt, BaseException):
                    raise nxt
                if isinstance(nxt, dict):
                    return schema.model_validate(nxt)
                return nxt

        return _StructuredRunnable()

    def _generate(
        self,
        messages: list[Any],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        self.recorded_messages.append(messages)
        if not self.tool_responses:
            msg = AIMessage(content="Done.")
        else:
            nxt = self.tool_responses.pop(0)
            if callable(nxt):
                nxt = nxt(messages)
            if isinstance(nxt, BaseException):
                raise nxt
            msg = nxt if isinstance(nxt, AIMessage) else AIMessage(content=str(nxt))
        return ChatResult(generations=[ChatGeneration(message=msg)])


def make_correlator_deps(
    tmp_path: Path,
    *,
    groq_client: Any = None,
    gemini_client: Any = None,
    search_config: CorrelationSearchConfig | None = None,
    enable_tool_calling: bool | None = False,
    max_tool_rounds: int = 3,
    tool_timeout_seconds: float = 2.0,
    repository: Any = None,
) -> CorrelatorDependencies:
    mock_file = tmp_path / "mock_findings.json"
    reports_dir = tmp_path / "reports"
    repo = repository or MockFindingsRepository(file_path=mock_file)
    return CorrelatorDependencies(
        repository=repo,
        mock_file_path=mock_file,
        reports_dir=reports_dir,
        search_config=search_config or CorrelationSearchConfig(),
        llm_config=CorrelatorLLMConfig(
            groq_api_key="test-groq" if groq_client is not None else None,
            groq_model="openai/gpt-oss-20b" if groq_client is not None else None,
            gemini_api_key="test-gemini" if gemini_client is not None else None,
            gemini_model="gemini/gemini-2.5-flash" if gemini_client is not None else None,
            timeout_seconds=5.0,
            max_retries=1,
        ),
        groq_client=groq_client,
        gemini_client=gemini_client,
        enable_tool_calling=enable_tool_calling,
        max_tool_rounds=max_tool_rounds,
        tool_timeout_seconds=tool_timeout_seconds,
    )


def extract_payload_from_messages(messages: list[Any]) -> dict[str, Any]:
    """Parse the JSON payload sent to the Correlator LLM from HumanMessage."""
    text = str(messages[-1].content)
    start_tag = "<untrusted_telemetry_json>"
    end_tag = "</untrusted_telemetry_json>"
    if start_tag in text and end_tag in text:
        body = text.split(start_tag, 1)[1].split(end_tag, 1)[0].strip()
    else:
        body = text
    return json.loads(body)
