"""Dashboard read models for alerts, totals, investigations, and reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AlertRow(BaseModel):
    """One row in the alerts and investigations table."""

    alert_id: str
    alert_type: str
    severity: str
    source_ip: str
    target: str | None = None
    event_timestamp: datetime
    duplicate_count: int = Field(default=1, ge=1)
    investigation_id: str | None = None
    status: str | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    rule_id: str | None = None
    rule_title: str | None = None
    target_ip: str | None = None
    target_asset: str | None = None
    description: str | None = None


class AlertTotals(BaseModel):
    """All-history KPI totals."""

    alerts: int = Field(ge=0)
    duplicates_collapsed: int = Field(ge=0)
    in_progress: int = Field(ge=0)
    completed: int = Field(ge=0)
    failed: int = Field(ge=0)


class AlertsPage(BaseModel):
    """Paginated alerts response."""

    items: list[AlertRow] = Field(default_factory=list)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=100)
    total_items: int = Field(ge=0)
    total_pages: int = Field(ge=0)
    totals: AlertTotals


class ReportPayload(BaseModel):
    """Stored report rendered by the report view."""

    investigation_id: str
    alert_id: str
    status: str
    confidence: float | None = Field(default=None, ge=0, le=1)
    results: dict[str, Any] | list[Any] = Field(default_factory=dict)
    findings: list[Any] = Field(default_factory=list)
    evidence: list[Any] = Field(default_factory=list)
    outcomes: list[Any] = Field(default_factory=list)
    llm_events: list[Any] = Field(default_factory=list)
    recommended_actions: list[Any] = Field(default_factory=list)
    created_at: datetime | None = None
