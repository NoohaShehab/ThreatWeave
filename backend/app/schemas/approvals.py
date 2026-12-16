"""Pydantic schemas for SOC action approvals, execution records, and rollbacks."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.modules.correlation.schemas.recommendations import (
    ApprovalStatus,
    RecommendedAction,
)

ExecutionMode = Literal["dry_run", "docker", "ssh", "local"]


class ActionDecisionRequest(BaseModel):
    """Payload submitted by a SOC analyst when approving or rejecting an action."""

    decision_reason: str = Field(default="", max_length=1000)
    parameters: dict[str, Any] = Field(default_factory=dict)


class ActionRollbackRequest(BaseModel):
    """Payload submitted when rolling back an executed response action."""

    reason: str = Field(default="", max_length=1000)


class ToolCallRecord(BaseModel):
    """Audit record for a single tool invocation executed by the Response Agent."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    command_preview: str | None = None
    mode: ExecutionMode = "dry_run"
    success: bool
    verified: bool = False
    stdout: str = ""
    stderr: str = ""
    duration_ms: float = Field(default=0.0, ge=0.0)
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RollbackSpec(BaseModel):
    """Reversal metadata produced when an active containment action succeeds."""

    supported: bool = False
    tool_name: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    command_preview: str | None = None
    rolled_back: bool = False
    rolled_back_at: datetime | None = None
    rolled_back_by: str | None = None
    rollback_reason: str | None = None


class ActionExecutionResult(BaseModel):
    """Outcome returned by a Response Agent runner for one approved action."""

    success: bool
    mode: ExecutionMode = "dry_run"
    summary: str = ""
    error: str | None = None
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    rollback: RollbackSpec | None = None


class ActionExecutionRecord(BaseModel):
    """Durable record of an action's approval and execution lifecycle."""

    execution_id: str
    incident_id: str
    action_id: str
    action_type: str
    target: str
    approval_status: ApprovalStatus
    approved_by: str | None = None
    decision_reason: str | None = None
    mode: ExecutionMode = "dry_run"
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    summary: str = ""
    error: str | None = None
    rollback: RollbackSpec | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ActionDecisionResponse(BaseModel):
    """API response returned after approving, rejecting, or rolling back an action."""

    action: RecommendedAction
    execution: ActionExecutionRecord | None = None


class IncidentActionsResponse(BaseModel):
    """API response listing all recommended actions and execution records for an incident."""

    incident_id: str
    actions: list[RecommendedAction] = Field(default_factory=list)
    executions: list[ActionExecutionRecord] = Field(default_factory=list)
