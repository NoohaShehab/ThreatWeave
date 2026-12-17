"""Action planning (deterministic fast-path + optional LLM structured planner)."""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.tool_management.registry import ToolRegistry

logger = logging.getLogger(__name__)

_ADVISORY_ACTION_TYPES = frozenset(
    {
        "REVIEW_AUTH_HISTORY",
        "VERIFY_AUTHORIZED_ACTIVITY",
        "INVESTIGATE_RELATED_EVENTS",
        "DOCUMENT_AND_CLOSE",
    }
)


class PlannedToolCall(BaseModel):
    """Single validated tool invocation in a Response Agent execution plan."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


class ActionPlan(BaseModel):
    """Execution plan produced for one approved RecommendedAction."""

    plan_source: Literal["deterministic", "llm", "heuristic_fallback"]
    summary: str
    steps: list[PlannedToolCall] = Field(default_factory=list)
    advisory_only: bool = False


class _LLMActionPlanDraft(BaseModel):
    """Structured output schema for LLM-assisted containment planning."""

    summary: str
    steps: list[PlannedToolCall] = Field(default_factory=list)


class ReActStepDecision(BaseModel):
    """Single Observe-Think-Act step returned by the Response ReAct loop."""

    done: bool = False
    summary: str = ""
    next_step: PlannedToolCall | None = None


class TelemetryTriageDraft(BaseModel):
    """Post-action AI summary of collected live telemetry."""

    findings_summary: str
    suggested_follow_up: str | None = None


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def _parse_int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def plan_deterministic(
    action: RecommendedAction,
    parameters: dict[str, Any],
) -> ActionPlan | None:
    """Map unambiguous ActionTypes to deterministic tool calls without LLM calls."""

    atype = action.action_type
    target = action.target.strip()

    if atype == "TEMPORARY_IP_BLOCK":
        direction = str(parameters.get("direction", "INPUT")).upper()
        ttl_seconds = int(parameters.get("ttl_seconds", 3600))
        return ActionPlan(
            plan_source="deterministic",
            summary=f"Block IP {target} ({direction}) for {ttl_seconds}s.",
            steps=[
                PlannedToolCall(
                    tool_name="block_ip",
                    arguments={
                        "ip": target,
                        "direction": direction,
                        "ttl_seconds": ttl_seconds,
                    },
                    rationale="Deterministic containment for approved TEMPORARY_IP_BLOCK.",
                )
            ],
        )

    if atype == "COLLECT_ADDITIONAL_TELEMETRY":
        scope = str(parameters.get("scope", "processes"))
        return ActionPlan(
            plan_source="deterministic",
            summary=f"Collect {scope} telemetry from {target}.",
            steps=[
                PlannedToolCall(
                    tool_name="collect_telemetry",
                    arguments={"target": target, "scope": scope},
                    rationale="Deterministic telemetry collection.",
                )
            ],
        )

    if atype in ("MONITOR_HOST", "MONITOR_ACCOUNT", "MONITOR_NETWORK_ACTIVITY"):
        watch_map = {
            "MONITOR_HOST": "host",
            "MONITOR_ACCOUNT": "account",
            "MONITOR_NETWORK_ACTIVITY": "network",
        }
        watch_type = watch_map[atype]
        return ActionPlan(
            plan_source="deterministic",
            summary=f"Activate {watch_type} monitoring watch on {target}.",
            steps=[
                PlannedToolCall(
                    tool_name="create_monitor_watch",
                    arguments={"target": target, "watch_type": watch_type},
                    rationale=f"Deterministic watch setup for {atype}.",
                )
            ],
        )

    if atype in _ADVISORY_ACTION_TYPES:
        return ActionPlan(
            plan_source="deterministic",
            summary=f"Recorded approved operational action {atype} for {target}.",
            steps=[],
            advisory_only=True,
        )

    if atype == "KILL_PROCESS":
        pid = _parse_int_or_none(parameters.get("pid"))
        if pid is None and target.isdigit():
            pid = int(target)
        if pid is not None:
            sig = str(parameters.get("signal", "TERM")).upper()
            return ActionPlan(
                plan_source="deterministic",
                summary=f"Terminate process PID {pid} with SIG{sig}.",
                steps=[
                    PlannedToolCall(
                        tool_name="kill_process",
                        arguments={"pid": pid, "signal": sig},
                        rationale="Deterministic process termination for explicit PID.",
                    )
                ],
            )
        return None

    if atype == "BLOCK_PORT":
        port = _parse_int_or_none(parameters.get("port"))
        ip = str(parameters.get("ip") or (target if _is_ip_literal(target) else "")).strip()
        if port is not None and _is_ip_literal(ip):
            proto = str(parameters.get("protocol", "tcp")).lower()
            return ActionPlan(
                plan_source="deterministic",
                summary=f"Block {ip}:{port}/{proto} via firewall rule.",
                steps=[
                    PlannedToolCall(
                        tool_name="manage_firewall_rule",
                        arguments={
                            "action": "deny",
                            "ip": ip,
                            "port": port,
                            "protocol": proto,
                        },
                        rationale="Deterministic firewall block for explicit IP and port.",
                    )
                ],
            )
        return None

    if atype == "DISABLE_ACCOUNT":
        username = str(parameters.get("username") or target).strip()
        if username and not _is_ip_literal(username):
            return ActionPlan(
                plan_source="deterministic",
                summary=f"Disable compromised account {username}.",
                steps=[
                    PlannedToolCall(
                        tool_name="disable_account",
                        arguments={"username": username},
                        rationale="Deterministic account lock via usermod -L.",
                    )
                ],
            )
        return None

    if atype == "ISOLATE_HOST":
        host = str(parameters.get("host") or target).strip()
        if host:
            return ActionPlan(
                plan_source="deterministic",
                summary=f"Isolate host {host} while preserving SSH management.",
                steps=[
                    PlannedToolCall(
                        tool_name="isolate_host",
                        arguments={"target": host},
                        rationale="Deterministic host isolation.",
                    )
                ],
            )
        return None

    return None


def _heuristic_containment_plan(
    action: RecommendedAction,
    parameters: dict[str, Any],
) -> ActionPlan:
    """Safe offline fallback for CONTAINMENT_REVIEW when no LLM is available."""

    target = action.target.strip()
    if _is_ip_literal(target):
        return ActionPlan(
            plan_source="heuristic_fallback",
            summary=f"Containment review resolved to IP block for {target}.",
            steps=[
                PlannedToolCall(
                    tool_name="block_ip",
                    arguments={
                        "ip": target,
                        "direction": str(parameters.get("direction", "INPUT")).upper(),
                        "ttl_seconds": int(parameters.get("ttl_seconds", 3600)),
                    },
                    rationale="Fallback IP containment for IP-targeted CONTAINMENT_REVIEW.",
                )
            ],
        )

    return ActionPlan(
        plan_source="heuristic_fallback",
        summary=f"Containment review resolved to telemetry collection on {target}.",
        steps=[
            PlannedToolCall(
                tool_name="collect_telemetry",
                arguments={
                    "target": target,
                    "scope": str(parameters.get("scope", "processes")),
                },
                rationale="Collect host telemetry before invasive containment.",
            )
        ],
    )


def _build_endpoint_llm(
    endpoint: Any,
    *,
    temperature: float,
    timeout: float,
    max_retries: int,
) -> Any:
    prov = endpoint.normalized_provider()
    if prov == "groq" and not endpoint.api_base:
        from langchain_groq import ChatGroq

        return ChatGroq(
            model=endpoint.model,
            api_key=endpoint.api_key,
            temperature=temperature,
            timeout=timeout,
            max_retries=max_retries,
        )

    from langchain_litellm import ChatLiteLLM

    kwargs: dict[str, Any] = {
        "model": endpoint.litellm_model(),
        "api_key": endpoint.api_key,
        "temperature": temperature,
        "request_timeout": timeout,
        "max_retries": max_retries,
    }
    if endpoint.api_base:
        kwargs["api_base"] = endpoint.api_base
    return ChatLiteLLM(**kwargs)


def _build_default_llm() -> Any | None:
    """Build a chat model strictly from RESPONSE_LLM_* and RESPONSE_FALLBACK_LLM_* env vars."""

    try:
        from app.core.llm_config import AgentLLMConfig

        cfg = AgentLLMConfig.from_env(
            "RESPONSE",
            default_temperature=0.0,
            default_timeout=30.0,
            default_max_retries=1,
            require_primary=False,
        )
        if cfg.primary is None:
            return None
        primary = _build_endpoint_llm(
            cfg.primary,
            temperature=cfg.temperature,
            timeout=cfg.timeout_seconds,
            max_retries=cfg.max_retries,
        )
        if cfg.fallback is not None:
            fallback = _build_endpoint_llm(
                cfg.fallback,
                temperature=cfg.temperature,
                timeout=cfg.timeout_seconds,
                max_retries=cfg.max_retries,
            )
            return primary.with_fallbacks([fallback])
        return primary
    except Exception:  # noqa: BLE001
        logger.debug("Unable to initialize LLM for Response Agent", exc_info=True)
    return None


async def build_action_plan(
    *,
    incident: IncidentRecord,
    action: RecommendedAction,
    parameters: dict[str, Any],
    registry: ToolRegistry,
    llm: Any | None = None,
) -> ActionPlan:
    """Produce a validated ActionPlan using deterministic routing or LLM planning."""

    if not parameters.get("force_llm"):
        deterministic = plan_deterministic(action, parameters)
        if deterministic is not None:
            return deterministic

    resolved_llm = llm if llm is not None else _build_default_llm()
    if resolved_llm is not None:
        try:
            tools_desc = "\n".join(
                f"- {spec.name}: {spec.description}" for spec in registry.list_specs()
            )
            prompt = (
                "You are a Senior SOC Response Planner.\n"
                "Select the minimal, safest registered tools to execute the approved SOC action.\n"
                f"Available tools:\n{tools_desc}\n\n"
                f"Incident: {incident.incident_id} ({incident.severity}) - {incident.title}\n"
                f"Summary: {incident.summary}\n"
                f"Approved Action: {action.action_type} | target={action.target} | "
                f"description={action.description} | reason={action.reason}\n"
                f"Analyst parameters: {parameters}"
            )
            structured = resolved_llm.with_structured_output(_LLMActionPlanDraft)
            draft = await structured.ainvoke(prompt)
            if isinstance(draft, _LLMActionPlanDraft) and draft.steps:
                return ActionPlan(
                    plan_source="llm",
                    summary=draft.summary,
                    steps=draft.steps,
                )
        except Exception:  # noqa: BLE001
            logger.warning(
                "LLM action planning failed for %s/%s; using heuristic fallback",
                incident.incident_id,
                action.action_id,
                exc_info=True,
            )

    return _heuristic_containment_plan(action, parameters)


async def decide_next_react_step(
    *,
    incident: IncidentRecord,
    action: RecommendedAction,
    parameters: dict[str, Any],
    registry: ToolRegistry,
    observations: list[dict[str, Any]],
    iteration: int,
    llm: Any | None = None,
) -> ReActStepDecision:
    """Decide the next Observe/Act tool call or finish in the ReAct loop."""

    resolved_llm = llm if llm is not None else _build_default_llm()
    if resolved_llm is not None:
        try:
            tools_desc = "\n".join(
                f"- {spec.name}: {spec.description}" for spec in registry.list_specs()
            )
            prompt = (
                "You are a Senior SOC Response Agent executing an approved action.\n"
                "Use an Observe -> Think -> Act workflow:\n"
                "- If required parameters (like PID or port) are missing, first call "
                "`collect_telemetry` to inspect the live host.\n"
                "- Once you observe the exact PID/IP/port/username in tool output, call "
                "the appropriate containment tool (`kill_process`, `manage_firewall_rule`, "
                "`block_ip`, `disable_account`, `isolate_host`).\n"
                "- When the approved action is complete, set `done=true` and provide a clear summary.\n\n"
                f"Available tools:\n{tools_desc}\n\n"
                f"Incident: {incident.incident_id} ({incident.severity}) - {incident.title}\n"
                f"Summary: {incident.summary}\n"
                f"Approved Action: {action.action_type} | target={action.target} | "
                f"description={action.description} | reason={action.reason}\n"
                f"Analyst parameters: {parameters}\n"
                f"Iteration: {iteration}\n"
                f"Prior observations:\n{observations}"
            )
            structured = resolved_llm.with_structured_output(ReActStepDecision)
            decision = await structured.ainvoke(prompt)
            if isinstance(decision, ReActStepDecision):
                return decision
        except Exception:  # noqa: BLE001
            logger.warning(
                "LLM ReAct decision failed for %s/%s; falling back",
                incident.incident_id,
                action.action_id,
                exc_info=True,
            )

    if iteration == 0:
        fallback = _heuristic_containment_plan(action, parameters)
        if fallback.steps:
            return ReActStepDecision(
                done=False,
                summary=fallback.summary,
                next_step=fallback.steps[0],
            )
    last_summary = (
        observations[-1].get("summary", "") if observations else action.description
    )
    return ReActStepDecision(done=True, summary=str(last_summary))


async def summarize_telemetry_output(
    *,
    incident: IncidentRecord,
    action: RecommendedAction,
    stdout_text: str,
    llm: Any | None = None,
) -> str:
    """Summarize live telemetry stdout and suggest follow-up actions (never auto-executed)."""

    cleaned = stdout_text.strip()
    if not cleaned:
        return ""

    resolved_llm = llm if llm is not None else _build_default_llm()
    if resolved_llm is not None:
        try:
            prompt = (
                "You are a Senior SOC Analyst triaging live telemetry collected from a host.\n"
                "Identify any suspicious processes, reverse shells, unexpected outbound "
                "connections, or anomalous logins. If containment is warranted, propose a "
                "concise follow-up action for SOC Analyst approval.\n\n"
                f"Incident: {incident.incident_id} - {incident.title}\n"
                f"Action: {action.action_type} on {action.target}\n"
                f"Telemetry output (truncated to 4000 chars):\n{cleaned[:4000]}"
            )
            structured = resolved_llm.with_structured_output(TelemetryTriageDraft)
            draft = await structured.ainvoke(prompt)
            if isinstance(draft, TelemetryTriageDraft):
                if draft.suggested_follow_up:
                    return (
                        f"{draft.findings_summary} "
                        f"[Suggested follow-up: {draft.suggested_follow_up}]"
                    )
                return draft.findings_summary
        except Exception:  # noqa: BLE001
            logger.debug("Telemetry triage LLM failed; using line summary", exc_info=True)

    line_count = len(cleaned.splitlines())
    return f"Collected {line_count} lines of live telemetry from {action.target}."
