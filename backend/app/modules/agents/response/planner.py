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


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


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
