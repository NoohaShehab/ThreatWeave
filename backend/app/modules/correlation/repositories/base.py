"""Storage repository protocol and exceptions for the Correlator."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord, ReportMetadata
from app.modules.correlation.schemas.recommendations import ApprovalStatus, RecommendedAction
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    RelationshipAssessment,
    UncertainRelationship,
)
from app.modules.correlation.schemas.reports import CorrelationResult


class CorrelationRepositoryError(Exception):
    """Raised when the correlation storage backend fails to read or persist data."""


@runtime_checkable
class FindingsRepository(Protocol):
    """Abstract repository interface separating Correlator logic from storage."""

    def search_previous_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        alert_id: str | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        """Search findings within a time range and optional entity hints."""
        ...

    def search_historical_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        """Search historical findings across an expanded time range."""
        ...

    def search_incidents(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        statuses: list[str] | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        """Search candidate incidents overlapping the search window."""
        ...

    def get_finding(self, finding_id: str) -> NormalizedFinding | None:
        """Retrieve a single persisted finding by ID."""
        ...

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        """Retrieve a single persisted incident by ID."""
        ...

    def get_evidence_details(
        self,
        *,
        finding_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve original evidence details associated with a finding or evidence ID."""
        ...

    def save_finding(self, finding: NormalizedFinding) -> NormalizedFinding:
        """Persist or idempotently update a normalized finding."""
        ...

    def allocate_incident_id(self) -> str:
        """Generate the next sequential incident identifier (e.g., INC-0001)."""
        ...

    def create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        """Persist a new incident record."""
        ...

    def update_incident(self, incident: IncidentRecord) -> IncidentRecord:
        """Persist updates to an existing incident record."""
        ...

    def save_relationship(
        self,
        relationship: RelationshipAssessment,
    ) -> RelationshipAssessment:
        """Persist a relationship assessment."""
        ...

    def save_uncertain_relationship(
        self,
        uncertain: UncertainRelationship,
    ) -> UncertainRelationship:
        """Persist an explicit uncertain relationship record."""
        ...

    def save_recommendation(
        self,
        recommendation: RecommendedAction,
    ) -> RecommendedAction:
        """Persist a recommended SOC action."""
        ...

    def update_recommendation_approval(
        self,
        *,
        incident_id: str,
        action_id: str,
        approval_status: ApprovalStatus,
        decided_by: str,
        decision_reason: str = "",
    ) -> RecommendedAction:
        """Update SOC approval status on a persisted recommendation."""
        ...

    def save_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        """Persist a non-destructive incident merge recommendation."""
        ...

    def get_merge_recommendation(self, merge_id: str) -> MergeRecommendation | None:
        """Retrieve a merge recommendation by ID."""
        ...

    def update_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        """Update an existing merge recommendation."""
        ...

    def update_incident_report_metadata(
        self,
        incident_id: str,
        report: ReportMetadata,
    ) -> IncidentRecord:
        """Persist report metadata and path onto an incident record."""
        ...

    def get_correlation_run(self, idempotency_key: str) -> CorrelationResult | None:
        """Return a previously completed CorrelationResult for idempotent replay."""
        ...

    def save_correlation_run(
        self,
        idempotency_key: str,
        result: CorrelationResult,
    ) -> None:
        """Record a completed correlation run by idempotency key."""
        ...

    def list_findings(self) -> list[NormalizedFinding]:
        """List all persisted findings."""
        ...

    def list_incidents(self) -> list[IncidentRecord]:
        """List all persisted incidents."""
        ...
