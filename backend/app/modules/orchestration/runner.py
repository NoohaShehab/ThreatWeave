"""Orchestrator entrypoint contract between the ARQ worker and multi-agent graph."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from app.schemas.alerts import AlertSchema


ProgressCallback = Callable[[str, dict[str, Any]], Awaitable[None]]


class OrchestratorRunner(Protocol):
    """Contract expected by the ARQ worker to execute a full investigation."""

    async def __call__(
        self,
        alert: AlertSchema,
        on_progress: ProgressCallback | None = None,
    ) -> dict[str, Any]: ...


async def _emit(
    on_progress: ProgressCallback | None,
    step: str,
    data: dict[str, Any],
) -> None:
    if on_progress is not None:
        await on_progress(step, data)


async def run_orchestrator(
    alert: AlertSchema,
    on_progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Run the multi-agent ThreatWeave orchestrator for a single alert.

    TODO (Orchestrator Owner):
        Replace this placeholder with the real LangGraph orchestrator invocation
        that routes to network_agent / web_agent / os_agent and synthesizes the
        final InvestigationReport.

    Expected return shape:
        {
            "status": "completed" | "partial" | "failed",
            "overall_assessment": "confirmed_compromise" | "suspected_compromise"
                                  | "attempted_attack" | "inconclusive",
            "summary": str,
            "confidence": float,
            "findings": list[str],
            "evidence": list[dict[str, Any]],
            "recommended_actions": list[str],
            "agent_results": list[dict[str, Any]],
        }
    """

    await _emit(
        on_progress,
        "routing_completed",
        {
            "alert_id": alert.alert_id,
            "alert_type": alert.alert_type,
            "selected_agents": [],
        },
    )
    await _emit(
        on_progress,
        "synthesizing",
        {"alert_id": alert.alert_id},
    )

    return {
        "status": "partial",
        "overall_assessment": "inconclusive",
        "summary": (
            f"Orchestrator placeholder executed for alert '{alert.alert_id}' "
            f"({alert.alert_type}). Awaiting LangGraph orchestrator integration."
        ),
        "confidence": 0.0,
        "findings": [],
        "evidence": [],
        "recommended_actions": [],
        "agent_results": [],
    }