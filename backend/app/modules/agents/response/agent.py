"""LangGraph Response / Action Agent for human-approved SOC actions."""

from __future__ import annotations

from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from app.modules.agents.response.planner import ActionPlan, build_action_plan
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


class ResponseAgentState(TypedDict):
    """LangGraph state for executing one approved SOC recommendation."""

    incident: IncidentRecord
    action: RecommendedAction
    parameters: dict[str, Any]
    adapter: Any
    plan: ActionPlan | None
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
    """Compile the LangGraph workflow for the SOC Response Agent."""

    async def plan_node(state: ResponseAgentState) -> dict[str, Any]:
        plan = await build_action_plan(
            incident=state["incident"],
            action=state["action"],
            parameters=state["parameters"],
            registry=registry,
            llm=llm,
        )
        return {"plan": plan}

    async def execute_node(state: ResponseAgentState) -> dict[str, Any]:
        active_adapter = state.get("adapter") or adapter
        plan = state["plan"]
        if plan is None or plan.advisory_only or not plan.steps:
            return {"tool_calls": [], "rollback": None, "errors": []}

        collected_calls: list[ToolCallRecord] = []
        collected_errors: list[str] = []
        last_rollback: RollbackSpec | None = None

        for step in plan.steps:
            try:
                output = await registry.invoke(
                    step.tool_name,
                    active_adapter,
                    **step.arguments,
                )
            except (GuardrailViolation, KeyError, ValueError, TypeError) as exc:
                collected_calls.append(
                    ToolCallRecord(
                        tool_name=step.tool_name,
                        arguments=step.arguments,
                        mode=active_adapter.mode,
                        success=False,
                        verified=False,
                        stderr=str(exc),
                    )
                )
                collected_errors.append(f"{step.tool_name}: {exc}")
                break

            collected_calls.extend(output.records)
            if output.rollback is not None and output.rollback.supported:
                last_rollback = output.rollback
            if not output.success:
                collected_errors.append(
                    output.error or output.summary or f"{step.tool_name} failed."
                )
                break

        return {
            "tool_calls": collected_calls,
            "rollback": last_rollback,
            "errors": collected_errors,
        }

    async def finalize_node(state: ResponseAgentState) -> dict[str, Any]:
        active_adapter = state.get("adapter") or adapter
        plan = state["plan"]
        errors = state["errors"]
        calls = state["tool_calls"]
        success = len(errors) == 0
        summary = plan.summary if plan is not None else "No execution plan generated."
        if not success:
            summary = f"Action execution blocked or failed: {errors[0]}"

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
    graph.add_node("plan_action", plan_node)
    graph.add_node("execute_tools", execute_node)
    graph.add_node("finalize", finalize_node)

    graph.add_edge(START, "plan_action")
    graph.add_edge("plan_action", "execute_tools")
    graph.add_edge("execute_tools", "finalize")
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
    ) -> None:
        self._adapter = adapter or create_execution_adapter()
        self._registry = registry or build_default_tool_registry()
        self._llm = llm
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
