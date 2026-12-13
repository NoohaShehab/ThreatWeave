"""Pydantic schemas for asynchronous alert ingestion, queue state, and telemetry."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.alerts import AlertSchema


InvestigationStatus = Literal[
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
]


class AlertIngestionResponse(BaseModel):
    """Response returned by POST /api/v1/alerts."""

    investigation_id: str
    alert_id: str
    status: Literal["queued", "deduplicated"]
    deduplicated: bool
    linked_alert_ids: list[str] = Field(default_factory=list)


class InvestigationRecord(BaseModel):
    """Persisted state of an investigation tracked in Redis."""

    investigation_id: str
    dedup_key: str
    status: InvestigationStatus
    alert_ids: list[str] = Field(default_factory=list)
    primary_alert: AlertSchema
    progress: list[dict[str, Any]] = Field(default_factory=list)
    report: dict[str, Any] | None = None
    error: str | None = None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None


class QueueStatsResponse(BaseModel):
    """Live ARQ queue and worker pool telemetry."""

    queued_jobs: int = Field(ge=0)
    active_workers: int = Field(ge=0)
    max_workers: int = Field(ge=1)
    active_investigation_ids: list[str] = Field(default_factory=list)


class InvestigationListResponse(BaseModel):
    """Response returned by GET /api/v1/investigations."""

    investigations: list[InvestigationRecord] = Field(default_factory=list)
    stats: QueueStatsResponse
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=100)
    total_items: int = Field(default=0, ge=0)
    total_pages: int = Field(default=0, ge=0)
