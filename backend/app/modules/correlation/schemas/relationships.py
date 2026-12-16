"""Data contracts for correlation relationships, uncertainty, and merge proposals."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

RelationshipStatus = Literal[
    "CONFIRMED",
    "LIKELY",
    "POSSIBLE",
    "UNRELATED",
    "INSUFFICIENT_INFO",
]

RelationshipType = Literal[
    "DIRECT",
    "INDIRECT",
    "CONTEXTUAL_ONLY",
    "NONE",
]


class RelationshipAssessment(BaseModel):
    """Evidence-backed assessment of the relationship between two findings or an incident."""

    relationship_id: str
    source_finding_id: str
    target_finding_id: str | None = None
    target_incident_id: str | None = None
    status: RelationshipStatus
    relationship_type: RelationshipType
    reasoning: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    shared_entities_contextual: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class UncertainRelationship(BaseModel):
    """Explicit record of an unresolved candidate relationship requiring more evidence."""

    uncertainty_id: str
    finding_id: str
    candidate_incident_id: str | None = None
    candidate_finding_id: str | None = None
    reason_for_uncertainty: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    needed_evidence: list[str] = Field(default_factory=list)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class MergeRecommendation(BaseModel):
    """Non-destructive proposal to merge existing incidents pending SOC review."""

    merge_id: str
    canonical_incident_id: str
    source_incident_ids: list[str] = Field(default_factory=list)
    status: Literal["PENDING_REVIEW", "APPROVED", "REJECTED", "EXECUTED"] = "PENDING_REVIEW"
    reasoning: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_reason: str | None = None
    executed_at: datetime | None = None
