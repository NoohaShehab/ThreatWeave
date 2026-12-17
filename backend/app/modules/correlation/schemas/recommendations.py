"""Data contracts for recommended SOC response actions and approval lifecycle."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

ApprovalStatus = Literal[
    "PENDING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "EXECUTED",
    "FAILED",
    "CANCELLED",
]

ActionType = Literal[
    "REVIEW_AUTH_HISTORY",
    "VERIFY_AUTHORIZED_ACTIVITY",
    "MONITOR_ACCOUNT",
    "MONITOR_HOST",
    "MONITOR_NETWORK_ACTIVITY",
    "COLLECT_ADDITIONAL_TELEMETRY",
    "INVESTIGATE_RELATED_EVENTS",
    "TEMPORARY_IP_BLOCK",
    "BLOCK_PORT",
    "KILL_PROCESS",
    "DISABLE_ACCOUNT",
    "ISOLATE_HOST",
    "CONTAINMENT_REVIEW",
    "DOCUMENT_AND_CLOSE",
]

ALLOWED_ACTION_TYPES: tuple[ActionType, ...] = (
    "REVIEW_AUTH_HISTORY",
    "VERIFY_AUTHORIZED_ACTIVITY",
    "MONITOR_ACCOUNT",
    "MONITOR_HOST",
    "MONITOR_NETWORK_ACTIVITY",
    "COLLECT_ADDITIONAL_TELEMETRY",
    "INVESTIGATE_RELATED_EVENTS",
    "TEMPORARY_IP_BLOCK",
    "BLOCK_PORT",
    "KILL_PROCESS",
    "DISABLE_ACCOUNT",
    "ISOLATE_HOST",
    "CONTAINMENT_REVIEW",
    "DOCUMENT_AND_CLOSE",
)


class RecommendedAction(BaseModel):
    """Case-specific SOC recommendation awaiting explicit human approval."""

    action_id: str
    incident_id: str
    action_type: ActionType
    name: str
    description: str
    target: str
    reason: str
    supporting_evidence: list[str] = Field(default_factory=list)
    expected_benefit: str = ""
    risks: list[str] = Field(default_factory=list)
    prerequisites: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    approval_status: ApprovalStatus = "PENDING_APPROVAL"
    approved_by: str | None = None
    decision_reason: str | None = None
    decided_at: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
