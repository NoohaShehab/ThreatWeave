"""LangGraph Authentication Agent.

The graph collects authentication evidence with read-only tools, then asks
the LLM for a typed structured assessment. Python validates the evidence
references and derives the final classification so the agent cannot report a
compromise without supporting logs.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Annotated, Literal, TypedDict
from uuid import uuid4

from langchain_core.messages import (
    AnyMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode
from pydantic import BaseModel, Field

from app.modules.agents.authentication.llm import build_auth_llm
from app.modules.agents.authentication.mock_logs import MOCK_AUTH_LOGS
from app.modules.agents.authentication.prompts import (
    AUTH_SYNTHESIS_PROMPT,
    AUTH_SYSTEM_PROMPT,
    build_alert_prompt,
)
from app.modules.agents.authentication.repository import (
    AuthLogRepository,
    MockAuthLogRepository,
)
from app.modules.agents.authentication.tools import build_auth_tools
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema


Assessment = Literal[
    "attempted_attack",
    "compromise",
    "inconclusive",
]

SAFE_RECOMMENDATIONS = (
    "Review the cited authentication events and confirm whether the activity was authorized.",
    "Correlate authentication findings with host, network, and endpoint telemetry.",
    "If compromise is suspected, follow incident response procedures; do not auto-execute remediation.",
)

RAW_COMMAND_PREFIXES = (
    "sudo ",
    "rm ",
    "iptables",
    "ufw ",
    "systemctl ",
    "curl ",
    "wget ",
    "bash",
    "sh ",
    "chmod ",
    "chown ",
    "kill ",
)


class AuthFinding(BaseModel):
    """An evidence-backed finding produced by the LLM."""

    text: str = Field(
        description=(
            "Concise, evidence-grounded finding for a SOC analyst. "
            "Do not invent facts."
        )
    )
    event_ids: list[str] = Field(
        description=(
            "One or more real event_id values from the supplied evidence. "
            "Never fabricate IDs."
        )
    )


class AuthDraft(BaseModel):
    """Typed LLM output. Keep every field explicit for Groq JSON schema mode."""

    assessment: Assessment = Field(
        description=(
            "attempted_attack for failed logins only; compromise when an "
            "Accepted password or post-login sudo activity is present; "
            "inconclusive when evidence is missing or incomplete."
        )
    )
    findings: list[AuthFinding] = Field(
        description=(
            "Evidence-backed findings. Each finding must cite real event IDs."
        )
    )
    confidence: float = Field(
        ge=0,
        le=1,
        description=(
            "Confidence from 0 to 1. Use 0.4 or below when evidence is "
            "insufficient."
        ),
    )
    missing_evidence: list[str] = Field(
        description=(
            "Specific evidence that is missing or incomplete. Empty only when "
            "the investigation is fully supported."
        )
    )
    recommended_actions: list[str] = Field(
        description=(
            "High-level SOC recommendations for human approval are allowed, "
            "including containment such as 'Block source IP', 'Disable "
            "account', or 'Isolate host'. Never include raw shell commands or "
            "automatic remediation."
        )
    )


class AuthAgentState(TypedDict):
    """State shared by the LangGraph nodes."""

    messages: Annotated[list[AnyMessage], add_messages]
    alert: AlertSchema
    source_ip: str
    tool_rounds: int
    result: InvestigationResultSchema | None


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _records_from_tool_content(content: object) -> list[dict]:
    if isinstance(content, str):
        try:
            payload = json.loads(content)
        except json.JSONDecodeError:
            return []
    else:
        payload = content

    if isinstance(payload, dict):
        payload = [payload]

    if not isinstance(payload, list):
        return []

    records = []

    for item in payload:
        if not isinstance(item, dict):
            continue

        if not {
            "event_id",
            "timestamp",
            "raw_message",
        }.issubset(item):
            continue

        records.append(item)

    return records


def _stringify_tool_message(message: ToolMessage) -> ToolMessage:
    """Ensure Groq receives non-empty string tool content.

    An empty list tool result otherwise becomes an empty-list content block,
    which Groq rejects with a 400 invalid-request error.
    """

    content = message.content

    if isinstance(content, str):
        if content:
            return message

        normalized = "[]"
    else:
        normalized = json.dumps(content, default=str)

    return message.model_copy(
        update={"content": normalized}
    )


def _extract_evidence(messages: list[AnyMessage]) -> list[dict]:
    """Collect unique event records from tool results only."""

    by_event_id: dict[str, dict] = {}

    for message in messages:
        if not isinstance(message, ToolMessage):
            continue

        for record in _records_from_tool_content(message.content):
            by_event_id[record["event_id"]] = record

    return sorted(
        by_event_id.values(),
        key=lambda record: _parse_timestamp(record["timestamp"]),
    )


def _classify_evidence(evidence: list[dict]) -> Assessment:
    """Derive the assessment from logs, not from LLM confidence."""

    event_types = {
        event.get("event_type")
        for event in evidence
    }

    if "accepted_password" in event_types:
        return "compromise"

    if "sudo_command" in event_types:
        return "compromise"

    if any(
        str(event_type).startswith("failed_")
        for event_type in event_types
        if event_type is not None
    ):
        return "attempted_attack"

    return "inconclusive"


def _contains_raw_command(text: str) -> bool:
    lowered = text.lower()

    return any(
        lowered.startswith(prefix)
        or f"`{prefix}" in lowered
        or f"run {prefix}" in lowered
        or f"execute {prefix}" in lowered
        for prefix in RAW_COMMAND_PREFIXES
    )


def _safe_recommendations(draft: AuthDraft) -> tuple[list[str], bool]:
    recommendations = []
    sanitized = False

    for action in draft.recommended_actions:
        text = action.strip()

        if not text:
            continue

        if _contains_raw_command(text):
            sanitized = True
            continue

        recommendations.append(text)

    recommendations.extend(SAFE_RECOMMENDATIONS)

    return list(dict.fromkeys(recommendations)), sanitized


def _render_finding(finding: AuthFinding) -> str:
    text = finding.text.strip()
    event_refs = ", ".join(finding.event_ids)

    return f"{text} [event_ids: {event_refs}]"


def _validate_findings(
    draft: AuthDraft,
    evidence: list[dict],
    assessment: Assessment,
) -> None:
    valid_ids = {
        event["event_id"]
        for event in evidence
    }

    if evidence and not draft.findings and assessment != "inconclusive":
        raise ValueError(
            "LLM returned no investigation findings"
        )

    for finding in draft.findings:
        if not finding.text.strip():
            raise ValueError(
                "Investigation finding cannot be empty"
            )

        if evidence and not finding.event_ids:
            raise ValueError(
                "Every finding must cite real event IDs"
            )

        unknown = set(finding.event_ids) - valid_ids

        if unknown:
            raise ValueError(
                f"Unknown evidence IDs: {sorted(unknown)}"
            )


def _build_result(
    alert: AlertSchema,
    source_ip: str,
    evidence: list[dict],
    draft: AuthDraft,
) -> InvestigationResultSchema:
    assessment = _classify_evidence(evidence)

    _validate_findings(
        draft=draft,
        evidence=evidence,
        assessment=assessment,
    )

    missing_evidence = list(dict.fromkeys(
        item.strip()
        for item in draft.missing_evidence
        if item.strip()
    ))

    if assessment == "inconclusive" and not missing_evidence:
        missing_evidence.append(
            "Authentication logs are incomplete or do not establish "
            "a successful login or compromise."
        )

    confidence = draft.confidence

    if assessment == "inconclusive":
        confidence = min(confidence, 0.4)

    recommended_actions, recommendations_sanitized = (
        _safe_recommendations(draft)
    )

    timestamps = sorted(
        _parse_timestamp(event["timestamp"])
        for event in evidence
    )

    details = {
        "assessment": assessment,
        "llm_assessment": draft.assessment,
        "source_ip": source_ip,
        "event_count": len(evidence),
        "time_window": {
            "start": timestamps[0].isoformat() if timestamps else None,
            "end": timestamps[-1].isoformat() if timestamps else None,
        },
        "missing_evidence": missing_evidence,
        "finding_evidence_refs": [
            finding.model_dump()
            for finding in draft.findings
        ],
        "recommendations_sanitized": recommendations_sanitized,
    }

    if draft.assessment != assessment:
        details["assessment_correction"] = {
            "llm_assessment": draft.assessment,
            "verified_assessment": assessment,
        }

    return InvestigationResultSchema(
        result_id=f"RES-AUTH-{uuid4().hex[:8]}",
        alert_id=alert.alert_id,
        agent_id="authentication_agent",
        status=(
            "inconclusive"
            if assessment == "inconclusive"
            else "completed"
        ),
        findings=[
            _render_finding(finding)
            for finding in draft.findings
        ],
        evidence=evidence,
        confidence=confidence,
        recommended_actions=recommended_actions,
        details=details,
    )


def _build_no_evidence_result(
    alert: AlertSchema,
    source_ip: str,
) -> InvestigationResultSchema:
    missing_evidence = [
        "No authentication events were returned for the alert source IP.",
        "A preceding successful login or post-login activity could not be confirmed.",
    ]

    return InvestigationResultSchema(
        result_id=f"RES-AUTH-{uuid4().hex[:8]}",
        alert_id=alert.alert_id,
        agent_id="authentication_agent",
        status="inconclusive",
        findings=[],
        evidence=[],
        confidence=0.0,
        recommended_actions=list(SAFE_RECOMMENDATIONS),
        details={
            "assessment": "inconclusive",
            "llm_assessment": None,
            "source_ip": source_ip,
            "event_count": 0,
            "time_window": {
                "start": None,
                "end": None,
            },
            "missing_evidence": missing_evidence,
            "finding_evidence_refs": [],
            "recommendations_sanitized": False,
        },
    )


def _prepare_investigation(
    alert: AlertSchema,
    repository: AuthLogRepository | None,
    llm,
) -> tuple[str, list[BaseTool], object, int]:
    source_ip = str(alert.source.ip)

    if repository is None:
        repository = MockAuthLogRepository(MOCK_AUTH_LOGS)

    tools = build_auth_tools(
        repository,
        allowed_source_ip=source_ip,
    )

    model = llm if llm is not None else build_auth_llm()

    max_rounds = int(
        os.getenv("AUTH_LLM_MAX_TOOL_ROUNDS", "4")
    )

    if max_rounds < 1:
        raise ValueError(
            "AUTH_LLM_MAX_TOOL_ROUNDS must be >= 1"
        )

    return source_ip, tools, model, max_rounds


def _initial_state(
    alert: AlertSchema,
    source_ip: str,
) -> AuthAgentState:
    return {
        "messages": [
            SystemMessage(content=AUTH_SYSTEM_PROMPT),
            HumanMessage(
                content=build_alert_prompt(alert, source_ip)
            ),
        ],
        "alert": alert,
        "source_ip": source_ip,
        "tool_rounds": 0,
        "result": None,
    }


def _build_auth_graph(
    *,
    alert: AlertSchema,
    source_ip: str,
    tools: list[BaseTool],
    model,
    max_rounds: int,
):
    """Compile the Authentication Agent LangGraph workflow."""

    tool_node = ToolNode(tools)

    def investigate_node(state: AuthAgentState) -> dict:
        rounds = state.get("tool_rounds", 0)

        if rounds == 0:
            tool_choice = "required"
        elif rounds >= max_rounds:
            tool_choice = "none"
        else:
            tool_choice = "auto"

        response = model.bind_tools(
            tools,
            tool_choice=tool_choice,
        ).invoke(state["messages"])

        return {
            "messages": [response],
            "tool_rounds": rounds + 1,
        }

    def tools_node(state: AuthAgentState) -> dict:
        result = tool_node.invoke(state)

        return {
            "messages": [
                (
                    _stringify_tool_message(message)
                    if isinstance(message, ToolMessage)
                    else message
                )
                for message in result.get("messages", [])
            ]
        }

    def synthesize_node(state: AuthAgentState) -> dict:
        evidence = _extract_evidence(state["messages"])

        if not evidence:
            return {
                "result": _build_no_evidence_result(
                    alert=state["alert"],
                    source_ip=state["source_ip"],
                )
            }

        structured_llm = model.with_structured_output(
            AuthDraft,
            method="json_schema",
            strict=True,
        )

        draft = structured_llm.invoke([
            SystemMessage(content=AUTH_SYNTHESIS_PROMPT),
            HumanMessage(content=json.dumps({
                "alert_id": alert.alert_id,
                "alert_type": alert.alert_type,
                "severity": alert.severity,
                "source_ip": state["source_ip"],
                "timestamp": alert.timestamp.isoformat(),
                "evidence": evidence,
            }, default=str)),
        ])

        return {
            "result": _build_result(
                alert=alert,
                source_ip=state["source_ip"],
                evidence=evidence,
                draft=draft,
            )
        }

    def route_after_investigate(state: AuthAgentState) -> str:
        last_message = state["messages"][-1]

        if (
            getattr(last_message, "tool_calls", None)
            and state.get("tool_rounds", 0) < max_rounds
        ):
            return "tools_node"

        return "synthesize_node"

    graph_builder = StateGraph(AuthAgentState)

    graph_builder.add_node("investigate_node", investigate_node)
    graph_builder.add_node("tools_node", tools_node)
    graph_builder.add_node("synthesize_node", synthesize_node)

    graph_builder.add_edge(START, "investigate_node")
    graph_builder.add_conditional_edges(
        "investigate_node",
        route_after_investigate,
        {
            "tools_node": "tools_node",
            "synthesize_node": "synthesize_node",
        },
    )
    graph_builder.add_edge("tools_node", "investigate_node")
    graph_builder.add_edge("synthesize_node", END)

    return graph_builder.compile()


def _result_from_state(
    final_state: dict,
) -> InvestigationResultSchema:
    result = final_state.get("result")

    if result is None:
        raise RuntimeError(
            "Authentication investigation completed without a result"
        )

    return result


def investigate_authentication(
    alert: AlertSchema,
    repository: AuthLogRepository | None = None,
    *,
    llm=None,
) -> InvestigationResultSchema:
    """Investigate an authentication alert with a LangGraph workflow."""

    source_ip, tools, model, max_rounds = (
        _prepare_investigation(alert, repository, llm)
    )

    graph = _build_auth_graph(
        alert=alert,
        source_ip=source_ip,
        tools=tools,
        model=model,
        max_rounds=max_rounds,
    )

    final_state = graph.invoke(
        _initial_state(alert, source_ip),
        config={
            "recursion_limit": (max_rounds * 2) + 5,
        },
    )

    return _result_from_state(final_state)


async def ainvestigate_authentication(
    alert: AlertSchema,
    repository: AuthLogRepository | None = None,
    *,
    llm=None,
) -> InvestigationResultSchema:
    """Async variant of ``investigate_authentication``."""

    source_ip, tools, model, max_rounds = (
        _prepare_investigation(alert, repository, llm)
    )

    graph = _build_auth_graph(
        alert=alert,
        source_ip=source_ip,
        tools=tools,
        model=model,
        max_rounds=max_rounds,
    )

    final_state = await graph.ainvoke(
        _initial_state(alert, source_ip),
        config={
            "recursion_limit": (max_rounds * 2) + 5,
        },
    )

    return _result_from_state(final_state)
