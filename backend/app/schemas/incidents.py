from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.dashboard import AlertRow


IncidentStatusValue = Literal["OPEN", "INVESTIGATING", "UNCERTAIN", "CLOSED", "MERGED"]


class IncidentReportSchema(BaseModel):
    incident_id: str
    title: str
    severity: str
    status: str | None = None
    confidence: float = Field(ge=0, le=1)
    incident_summary: str
    attack_timeline: list[Any] = Field(default_factory=list)
    attack_chain: list[Any] = Field(default_factory=list)
    evidence: list[Any] = Field(default_factory=list)
    recommended_actions: list[Any] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentSummary(BaseModel):
    """Read-only summary row for the Incidents table."""

    incident_id: str
    title: str
    summary: str = ""
    severity: str
    status: IncidentStatusValue
    confidence: float = Field(default=0.5, ge=0, le=1)
    alert_ids: list[str] = Field(default_factory=list)
    investigation_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    linked_alerts_count: int = Field(default=0, ge=0)
    linked_investigations_count: int = Field(default=0, ge=0)
    agent_sources: list[str] = Field(default_factory=list)
    first_observed_time: datetime | None = None
    last_observed_time: datetime | None = None
    created_at: datetime
    updated_at: datetime


class IncidentsPage(BaseModel):
    """Paginated read-only list of incidents."""

    items: list[IncidentSummary] = Field(default_factory=list)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=100)
    total_items: int = Field(ge=0)
    total_pages: int = Field(ge=0)


class LinkedInvestigationSummary(BaseModel):
    """Investigation and report summary linked to an incident."""

    investigation_id: str
    alert_id: str
    status: str
    confidence: float | None = Field(default=None, ge=0, le=1)
    findings: list[Any] = Field(default_factory=list)
    recommended_actions: list[Any] = Field(default_factory=list)
    created_at: datetime
    completed_at: datetime | None = None


class IncidentDetail(IncidentSummary):
    """Full PostgreSQL-backed incident record rendered in Incident Details."""

    confidence_rationale: str = ""
    confirmed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    cross_agent_analysis: str = ""
    impact_assessment: str = ""
    unconfirmed_impact: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    attack_chain: list[Any] = Field(default_factory=list)
    timeline: list[Any] = Field(default_factory=list)
    evidence: list[Any] = Field(default_factory=list)
    recommended_actions: list[Any] = Field(default_factory=list)
    audit_history: list[Any] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    linked_alerts: list[AlertRow] = Field(default_factory=list)
    linked_investigations: list[LinkedInvestigationSummary] = Field(
        default_factory=list
    )


class IncidentStatusUpdate(BaseModel):
    """Payload for authorized incident status updates."""

    status: IncidentStatusValue
    reason: str | None = Field(default=None, max_length=500)
