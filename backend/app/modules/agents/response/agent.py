"""LangGraph Response / Action Agent (Hybrid Deterministic + ReAct Loop + Telemetry Triage)."""

from __future__ import annotations

from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from app.modules.agents.response.planner import (
    ActionPlan,
    PlannedToolCall,
    decide_next_react_step,
    plan_deterministic,
    summarize_telemetry_output,
)
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.tool_management.adapters import (
    ExecutionAdapter,
    create_execution_adapter,
)
from app.modules.tool_management.guardrails import GuardrailViolation
from app.modules.tool_management.registry import (
    ToolRegistry,
    build_default_tool_registry,
)
from app.schemas.approvals import (
    ActionExecutionRecord,
    ActionExecutionResult,
    RollbackSpec,
    ToolCallRecord,
)

DEFAULT_MAX_REACT_ITERATIONS = 4


class ResponseAgentState(TypedDict):
    """LangGraph state for executing one approved SOC recommendation."""

    incident: IncidentRecord
    action: RecommendedAction
    parameters: dict[str, Any]
    adapter: Any
    plan: ActionPlan | None
    use_react: bool
    iteration: int
    max_iterations: int
    pending_step: PlannedToolCall | None
    react_summary: str
    observations: list[dict[str, Any]]
    tool_calls: list[ToolCallRecord]
    rollback: RollbackSpec | None
    errors: list[str]
    result: ActionExecutionResult | None


def build_response_graph(
    *,
    adapter: ExecutionAdapter,
    registry: ToolRegistry,
    llm: Any | None = None,
):
    """Compile the Hybrid LangGraph workflow for the SOC Response Agent."""

    async def route_node(state: ResponseAgentState) -> dict[str, Any]:
        if state["parameters"].get("force_llm"):
            return {"plan": None, "use_react": True}

        deterministic = plan_deterministic(state["action"], state["parameters"])
        if deterministic is not None:
            return {"plan": deterministic, "use_react": False}
        return {"plan": None, "use_react": True}

    def _route_after_classify(state: ResponseAgentState) -> str:
        return "react_reason" if state["use_react"] else "execute_deterministic"

    async def _invoke_step(
        step: PlannedToolCall,
        active_adapter: ExecutionAdapter,
    ) -> tuple[list[ToolCallRecord], RollbackSpec | None, str | None, str]:
        try:
            output = await registry.invoke(
                step.tool_name,
                active_adapter,
                **step.arguments,
            )
        except (GuardrailViolation, KeyError, ValueError, TypeError) as exc:
            failed = ToolCallRecord(
                tool_name=step.tool_name,
                arguments=step.arguments,
                mode=active_adapter.mode,
                success=False,
                verified=False,
                stderr=str(exc),
            )
            return [failed], None, f"{step.tool_name}: {exc}", ""

        rb = (
            output.rollback
            if output.rollback is not None and output.rollback.supported
            else None
        )
        err = (
            None
            if output.success
            else (output.error or output.summary or f"{step.tool_name} failed.")
        )
        return output.records, rb, err, output.summary

    async def execute_deterministic_node(
        state: ResponseAgentState,
    ) -> dict[str, Any]:
        active_adapter = state.get("adapter") or adapter
        plan = state["plan"]
        if plan is None or plan.advisory_only or not plan.steps:
            return {"tool_calls": [], "rollback": None, "errors": []}

        collected_calls: list[ToolCallRecord] = []
        collected_errors: list[str] = []
        last_rollback: RollbackSpec | None = None

        for step in plan.steps:
            records, rb, err, _ = await _invoke_step(step, active_adapter)
            collected_calls.extend(records)
            if rb is not None:
                last_rollback = rb
            if err is not None:
                collected_errors.append(err)
                break

        return {
            "tool_calls": collected_calls,
            "rollback": last_rollback,
            "errors": collected_errors,
        }

    async def react_reason_node(state: ResponseAgentState) -> dict[str, Any]:
        if state["iteration"] >= state["max_iterations"] or state["errors"]:
            return {"pending_step": None}

        decision = await decide_next_react_step(
            incident=state["incident"],
            action=state["action"],
            parameters=state["parameters"],
            registry=registry,
            observations=state["observations"],
            iteration=state["iteration"],
            llm=llm,
        )
        if decision.done or decision.next_step is None:
            return {
                "pending_step": None,
                "react_summary": decision.summary or state["react_summary"],
            }
        return {
            "pending_step": decision.next_step,
            "react_summary": decision.summary or state["react_summary"],
        }

    def _route_after_reason(state: ResponseAgentState) -> str:
        return "react_act" if state["pending_step"] is not None else "finalize"

    def _validate_react_scope(
        step: PlannedToolCall,
        incident: IncidentRecord,
        action: RecommendedAction,
        observations: list[dict[str, Any]],
    ) -> None:
        context_blob = " ".join(
            [
                action.target,
                action.description,
                incident.title,
                incident.summary,
                *incident.confirmed_facts,
                *(str(obs.get("stdout", "")) for obs in observations),
            ]
        ).lower()

        if step.tool_name in ("collect_telemetry", "create_monitor_watch", "isolate_host"):
            req_target = str(step.arguments.get("target", "")).strip()
            if req_target and req_target.lower() not in context_blob:
                raise GuardrailViolation(
                    f"ReAct scope violation: target {req_target!r} is outside authorized incident scope."
                )

        if step.tool_name in ("block_ip", "unblock_ip", "manage_firewall_rule"):
            req_ip = str(step.arguments.get("ip", "")).strip()
            if req_ip and req_ip.lower() not in context_blob:
                raise GuardrailViolation(
                    f"ReAct scope violation: IP {req_ip!r} is outside authorized incident scope."
                )

    async def react_act_node(state: ResponseAgentState) -> dict[str, Any]:
        active_adapter = state.get("adapter") or adapter
        step = state["pending_step"]
        if step is None:
            return {}

        try:
            _validate_react_scope(
                step, state["incident"], state["action"], state["observations"]
            )
        except GuardrailViolation as exc:
            failed = ToolCallRecord(
                tool_name=step.tool_name,
                arguments=step.arguments,
                mode=active_adapter.mode,
                success=False,
                verified=False,
                stderr=str(exc),
            )
            return {
                "iteration": state["iteration"] + 1,
                "pending_step": None,
                "tool_calls": [*state["tool_calls"], failed],
                "errors": [*state["errors"], f"{step.tool_name}: {exc}"],
            }

        records, rb, err, step_summary = await _invoke_step(step, active_adapter)
        calls = [*state["tool_calls"], *records]
        errors = [*state["errors"], err] if err is not None else list(state["errors"])
        obs_stdout = "\n".join(r.stdout for r in records if r.stdout).strip()
        obs_stderr = "\n".join(r.stderr for r in records if r.stderr).strip()
        observations = [
            *state["observations"],
            {
                "iteration": state["iteration"],
                "tool_name": step.tool_name,
                "arguments": step.arguments,
                "success": err is None,
                "summary": step_summary,
                "stdout": obs_stdout[:2000],
                "stderr": obs_stderr[:500],
            },
        ]
        return {
            "iteration": state["iteration"] + 1,
            "pending_step": None,
            "tool_calls": calls,
            "rollback": rb if rb is not None else state["rollback"],
            "errors": errors,
            "observations": observations,
        }

    async def finalize_node(state: ResponseAgentState) -> dict[str, Any]:
        active_adapter = state.get("adapter") or adapter
        plan = state["plan"]
        errors = state["errors"]
        calls = state["tool_calls"]
        success = len(errors) == 0

        if not success:
            summary = f"Action execution blocked or failed: {errors[0]}"
        elif state["use_react"]:
            summary = state["react_summary"] or f"Completed {state['action'].action_type}."
        elif plan is not None:
            summary = plan.summary
        else:
            summary = f"Completed {state['action'].action_type}."

        if (
            success
            and state["action"].action_type == "COLLECT_ADDITIONAL_TELEMETRY"
            and calls
        ):
            combined_stdout = "\n".join(c.stdout for c in calls if c.stdout).strip()
            if combined_stdout:
                triage = await summarize_telemetry_output(
                    incident=state["incident"],
                    action=state["action"],
                    stdout_text=combined_stdout,
                    llm=llm,
                )
                if triage:
                    summary = triage

        return {
            "result": ActionExecutionResult(
                success=success,
                mode=active_adapter.mode,
                summary=summary,
                error="; ".join(errors) if errors else None,
                tool_calls=calls,
                rollback=state["rollback"] if success else None,
            )
        }

    graph = StateGraph(ResponseAgentState)
    graph.add_node("route_action", route_node)
    graph.add_node("execute_deterministic", execute_deterministic_node)
    graph.add_node("react_reason", react_reason_node)
    graph.add_node("react_act", react_act_node)
    graph.add_node("finalize", finalize_node)

    graph.add_edge(START, "route_action")
    graph.add_conditional_edges(
        "route_action",
        _route_after_classify,
        {
            "execute_deterministic": "execute_deterministic",
            "react_reason": "react_reason",
        },
    )
    graph.add_edge("execute_deterministic", "finalize")
    graph.add_conditional_edges(
        "react_reason",
        _route_after_reason,
        {
            "react_act": "react_act",
            "finalize": "finalize",
        },
    )
    graph.add_edge("react_act", "react_reason")
    graph.add_edge("finalize", END)
    return graph.compile()


class ResponseAgent:
    """ResponseAgentRunner implementation backed by LangGraph and ToolRegistry."""

    def __init__(
        self,
        *,
        adapter: ExecutionAdapter | None = None,
        registry: ToolRegistry | None = None,
        llm: Any | None = None,
        max_iterations: int = DEFAULT_MAX_REACT_ITERATIONS,
    ) -> None:
        self._adapter = adapter or create_execution_adapter()
        self._registry = registry or build_default_tool_registry()
        self._llm = llm
        self._max_iterations = max(1, max_iterations)
        self._graph = build_response_graph(
            adapter=self._adapter,
            registry=self._registry,
            llm=self._llm,
        )

    def _scope_adapter(
        self,
        incident: IncidentRecord,
        action: RecommendedAction,
        parameters: dict[str, Any],
    ) -> ExecutionAdapter:
        for_target = getattr(self._adapter, "for_target", None)
        if not callable(for_target):
            return self._adapter
        for hint in (
            parameters.get("ssh_target"),
            parameters.get("host"),
            action.target,
            incident.title,
            incident.summary,
        ):
            if isinstance(hint, str) and hint.strip():
                scoped = for_target(hint)
                if scoped is not self._adapter:
                    return scoped
        return self._adapter

    async def execute_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        parameters: dict[str, Any],
    ) -> ActionExecutionResult:
        scoped_adapter = self._scope_adapter(incident, action, parameters)
        initial_state: ResponseAgentState = {
            "incident": incident,
            "action": action,
            "parameters": parameters,
            "adapter": scoped_adapter,
            "plan": None,
            "use_react": False,
            "iteration": 0,
            "max_iterations": self._max_iterations,
            "pending_step": None,
            "react_summary": "",
            "observations": [],
            "tool_calls": [],
            "rollback": None,
            "errors": [],
            "result": None,
        }
        final_state = await self._graph.ainvoke(initial_state)
        result = final_state.get("result")
        if result is None:
            return ActionExecutionResult(
                success=False,
                mode=scoped_adapter.mode,
                summary="Response Agent finished without producing a result.",
                error="Missing final result",
            )
        return result

    async def rollback_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        execution: ActionExecutionRecord,
    ) -> ActionExecutionResult:
        scoped_adapter = self._scope_adapter(incident, action, {})
        if execution.rollback is None or not execution.rollback.supported:
            return ActionExecutionResult(
                success=False,
                mode=scoped_adapter.mode,
                summary="Rollback is not supported for this execution.",
                error="Rollback not supported",
            )
        tool_name = execution.rollback.tool_name
        if not tool_name:
            return ActionExecutionResult(
                success=False,
                mode=scoped_adapter.mode,
                summary="Rollback tool_name is missing.",
                error="Missing rollback tool_name",
            )

        try:
            output = await self._registry.invoke(
                tool_name,
                scoped_adapter,
                **execution.rollback.arguments,
            )
        except (GuardrailViolation, KeyError, ValueError, TypeError) as exc:
            return ActionExecutionResult(
                success=False,
                mode=scoped_adapter.mode,
                summary=f"Rollback failed: {exc}",
                error=str(exc),
            )

        return ActionExecutionResult(
            success=output.success,
            mode=scoped_adapter.mode,
            summary=output.summary,
            error=output.error,
            tool_calls=output.records,
        )
