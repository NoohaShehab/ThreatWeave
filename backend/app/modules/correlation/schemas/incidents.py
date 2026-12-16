"""Data contracts for incidents, attack chains, timelines, and audit history."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.correlation.schemas.relationships import (
    RelationshipAssessment,
    UncertainRelationship,
)
from app.schemas.incidents import IncidentReportSchema

SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO"]
ReportStatus = Literal["PENDING", "GENERATED", "FAILED"]


class ReportMetadata(BaseModel):
    """Metadata and storage location for an incident's generated Markdown report."""

    format: Literal["markdown"] = "markdown"
    path: str | None = None
    status: ReportStatus = "PENDING"
    generated_at: datetime | None = None
    error_message: str | None = None
    # Full Markdown content when generated, so the report remains accessible
    # from the persisted incident record even if the local file is lost or
    # the worker filesystem is not shared/persistent. None for legacy records.
    content: str | None = None


class AttackChainStep(BaseModel):
    """Single observed or hypothesized step in a reconstructed attack chain."""

    step_id: str
    order: int = Field(ge=1)
    timestamp: datetime | None = None
    timestamp_uncertain: bool = False
    alert_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    agent_source: str
    description: str
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    is_inferred: bool = False
    uncertainty_note: str | None = None
    next_step_relationship: str | None = None


class TimelineEntry(BaseModel):
    """Chronological timeline entry distinguishing event time from ingestion time."""

    entry_id: str
    event_time: datetime | None = None
    ingestion_time: datetime | None = None
    ordering_uncertain: bool = False
    alert_id: str
    finding_id: str
    agent_id: str
    description: str
    evidence_refs: list[str] = Field(default_factory=list)


class IncidentAuditEntry(BaseModel):
    """Immutable audit log entry for incident creation, updates, reopening, or merges."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    action: Literal[
        "CREATED",
        "UPDATED",
        "MERGE_RECOMMENDED",
        "MERGE_APPROVED",
        "MERGE_REJECTED",
        "MERGED",
        "REPORT_GENERATED",
        "REPORT_FAILED",
        "APPROVAL_UPDATED",
    ]
    reason: str
    alert_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentRecord(BaseModel):
    """Complete persistent incident record synthesized by the Correlator."""

    incident_id: str
    title: str
    severity: SeverityLevel = "MEDIUM"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    confidence_rationale: str = ""
    alert_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    agent_sources: list[str] = Field(default_factory=list)
    first_observed_time: datetime | None = None
    last_observed_time: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: str
    confirmed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    cross_agent_analysis: str = ""
    impact_assessment: str = ""
    unconfirmed_impact: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    rejected_candidates: list[str] = Field(default_factory=list)
    historical_context_used: str = ""
    attack_chain: list[AttackChainStep] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    relationship_assessments: list[RelationshipAssessment] = Field(default_factory=list)
    uncertain_relationships: list[UncertainRelationship] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    report: ReportMetadata = Field(default_factory=ReportMetadata)
    audit_history: list[IncidentAuditEntry] = Field(default_factory=list)
    merged_into_incident_id: str | None = None
    merged_source_incident_ids: list[str] = Field(default_factory=list)

    def to_incident_report_schema(self) -> IncidentReportSchema:
        """Convert to the shared IncidentReportSchema contract."""
        return IncidentReportSchema(
            incident_id=self.incident_id,
            title=self.title,
            severity=self.severity,
            confidence=self.confidence,
            incident_summary=self.summary,
            attack_timeline=[entry.model_dump(mode="json") for entry in self.timeline],
            attack_chain=[step.model_dump(mode="json") for step in self.attack_chain],
            evidence=[
                rel.model_dump(mode="json") for rel in self.relationship_assessments
            ],
            recommended_actions=[
                act.model_dump(mode="json") for act in self.recommended_actions
            ],
            details={
                "alert_ids": list(self.alert_ids),
                "finding_ids": list(self.finding_ids),
                "impact_assessment": self.impact_assessment,
                "missing_information": list(self.missing_information),
                "report": self.report.model_dump(mode="json"),
            },
        )
