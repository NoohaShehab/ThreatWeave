"""Placeholder PostgreSQL repository contract for future database integration."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord, ReportMetadata
from app.modules.correlation.schemas.recommendations import ApprovalStatus, RecommendedAction
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    RelationshipAssessment,
    UncertainRelationship,
)
from app.modules.correlation.schemas.reports import CorrelationResult


class PostgresFindingsRepository:
    """Future PostgreSQL implementation of FindingsRepository.

    PostgreSQL integration is intentionally deferred until ThreatWeave's
    database models and connection pool in ``app.infrastructure.postgres``
    are implemented. Set ``CORRELATION_STORAGE=mock`` until then.
    """

    def __init__(self, dsn: str | None = None) -> None:
        self.dsn = dsn

    def _not_implemented(self, method_name: str) -> Any:
        raise NotImplementedError(
            f"PostgresFindingsRepository.{method_name} is not implemented yet. "
            "Configure CORRELATION_STORAGE=mock or implement PostgreSQL persistence "
            "in app.infrastructure.postgres."
        )

    def search_previous_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        alert_id: str | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        return self._not_implemented("search_previous_findings")

    def search_historical_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        return self._not_implemented("search_historical_findings")

    def search_incidents(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        statuses: list[str] | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        return self._not_implemented("search_incidents")

    def get_finding(self, finding_id: str) -> NormalizedFinding | None:
        return self._not_implemented("get_finding")

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        return self._not_implemented("get_incident")

    def get_evidence_details(
        self,
        *,
        finding_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[dict[str, Any]]:
        return self._not_implemented("get_evidence_details")

    def save_finding(self, finding: NormalizedFinding) -> NormalizedFinding:
        return self._not_implemented("save_finding")

    def allocate_incident_id(self) -> str:
        return self._not_implemented("allocate_incident_id")

    def create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        return self._not_implemented("create_incident")

    def update_incident(self, incident: IncidentRecord) -> IncidentRecord:
        return self._not_implemented("update_incident")

    def save_relationship(
        self,
        relationship: RelationshipAssessment,
    ) -> RelationshipAssessment:
        return self._not_implemented("save_relationship")

    def save_uncertain_relationship(
        self,
        uncertain: UncertainRelationship,
    ) -> UncertainRelationship:
        return self._not_implemented("save_uncertain_relationship")

    def save_recommendation(
        self,
        recommendation: RecommendedAction,
    ) -> RecommendedAction:
        return self._not_implemented("save_recommendation")

    def update_recommendation_approval(
        self,
        *,
        incident_id: str,
        action_id: str,
        approval_status: ApprovalStatus,
        decided_by: str,
        decision_reason: str = "",
    ) -> RecommendedAction:
        return self._not_implemented("update_recommendation_approval")

    def save_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        return self._not_implemented("save_merge_recommendation")

    def get_merge_recommendation(self, merge_id: str) -> MergeRecommendation | None:
        return self._not_implemented("get_merge_recommendation")

    def update_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        return self._not_implemented("update_merge_recommendation")

    def update_incident_report_metadata(
        self,
        incident_id: str,
        report: ReportMetadata,
    ) -> IncidentRecord:
        return self._not_implemented("update_incident_report_metadata")

    def get_correlation_run(self, idempotency_key: str) -> CorrelationResult | None:
        return self._not_implemented("get_correlation_run")

    def save_correlation_run(
        self,
        idempotency_key: str,
        result: CorrelationResult,
    ) -> None:
        return self._not_implemented("save_correlation_run")

    def list_findings(self) -> list[NormalizedFinding]:
        return self._not_implemented("list_findings")

    def list_incidents(self) -> list[IncidentRecord]:
        return self._not_implemented("list_incidents")
