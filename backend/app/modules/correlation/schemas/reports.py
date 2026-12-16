"""Data contracts for Correlator output, report summaries, and LLM structured drafts."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import (
    IncidentRecord,
    SeverityLevel,
)
from app.modules.correlation.schemas.recommendations import ActionType
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    RelationshipStatus,
    RelationshipType,
    UncertainRelationship,
)

CorrelatorStatus = Literal[
    "COMPLETED",
    "PARTIAL",
    "FAILED",
    "IDEMPOTENT_REPLAY",
]


class CorrelatorLLMProviderEvent(BaseModel):
    """Audit event for Correlator LLM provider attempts and failover."""

    stage: Literal["investigate", "correlate"]
    round_number: int = Field(default=0, ge=0)
    provider: Literal["groq", "gemini", "packet"]
    outcome: Literal["succeeded", "failed", "skipped"]
    error_category: str | None = None
    error_message: str | None = None


class SearchExecutionRecord(BaseModel):
    """Audit record of a historical search executed during correlation."""

    round_number: int = Field(ge=0)
    window_start: datetime
    window_end: datetime
    lookback_seconds: int = Field(ge=0)
    justification: str
    candidate_findings_count: int = Field(default=0, ge=0)
    candidate_incidents_count: int = Field(default=0, ge=0)
    clamped_to_max: bool = False


class CorrelationResult(BaseModel):
    """Final structured output of a Correlator run."""

    correlation_run_id: str
    alert_id: str
    # Originating durable investigation identity when supplied by the
    # caller (Worker investigation_id). Optional/backward-compatible:
    # previously stored correlation-run JSON without this field validates
    # with investigation_id=None.
    investigation_id: str | None = None
    status: CorrelatorStatus
    incidents: list[IncidentRecord] = Field(default_factory=list)
    created_incident_ids: list[str] = Field(default_factory=list)
    updated_incident_ids: list[str] = Field(default_factory=list)
    unassigned_findings: list[NormalizedFinding] = Field(default_factory=list)
    uncertain_relationships: list[UncertainRelationship] = Field(default_factory=list)
    merge_recommendations: list[MergeRecommendation] = Field(default_factory=list)
    search_history: list[SearchExecutionRecord] = Field(default_factory=list)
    llm_events: list[CorrelatorLLMProviderEvent] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    analysis_summary: str = ""
    completed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ---------------------------------------------------------------------------
# Structured LLM Draft Schemas
# ---------------------------------------------------------------------------


class DraftRelationshipAssessment(BaseModel):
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


class DraftAttackChainStep(BaseModel):
    step_id: str
    order: int = Field(ge=1)
    timestamp: str | None = None
    timestamp_uncertain: bool = False
    finding_ids: list[str] = Field(default_factory=list)
    agent_source: str
    description: str
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    is_inferred: bool = False
    uncertainty_note: str | None = None
    next_step_relationship: str | None = None


class DraftRecommendedAction(BaseModel):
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


class DraftIncidentDecision(BaseModel):
    action: Literal["create_new", "update_existing"]
    existing_incident_id: str | None = None
    title: str
    severity: SeverityLevel = "MEDIUM"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    confidence_rationale: str = ""
    assigned_finding_ids: list[str] = Field(default_factory=list)
    summary: str
    confirmed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    cross_agent_analysis: str = ""
    impact_assessment: str = ""
    unconfirmed_impact: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    rejected_candidates: list[str] = Field(default_factory=list)
    historical_context_used: str = ""
    relationships: list[DraftRelationshipAssessment] = Field(default_factory=list)
    attack_chain: list[DraftAttackChainStep] = Field(default_factory=list)
    recommended_actions: list[DraftRecommendedAction] = Field(default_factory=list)


class DraftUncertainLink(BaseModel):
    finding_id: str
    candidate_incident_id: str | None = None
    candidate_finding_id: str | None = None
    reason_for_uncertainty: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    needed_evidence: list[str] = Field(default_factory=list)


class DraftMergeProposal(BaseModel):
    canonical_incident_id: str
    source_incident_ids: list[str] = Field(default_factory=list)
    reasoning: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)


class DraftHistoricalSearchRequest(BaseModel):
    needs_wider_search: bool = False
    requested_lookback_seconds: int = Field(default=0, ge=0)
    justification: str = ""
    focus_entities: list[str] = Field(default_factory=list)


class CorrelationDecisionDraft(BaseModel):
    """Structured LLM output representing complete correlation reasoning."""

    search_expansion: DraftHistoricalSearchRequest | None = None
    incident_decisions: list[DraftIncidentDecision] = Field(default_factory=list)
    unassigned_finding_ids: list[str] = Field(default_factory=list)
    uncertain_relationships: list[DraftUncertainLink] = Field(default_factory=list)
    merge_proposals: list[DraftMergeProposal] = Field(default_factory=list)
    analysis_summary: str = ""
