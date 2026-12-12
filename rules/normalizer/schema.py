"""Exact mirror of Backend contract (backend/app/schemas/alerts.py). Do NOT modify fields or types."""
from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field, IPvAnyAddress


class Source(BaseModel):
    ip: IPvAnyAddress


class Target(BaseModel):
    ip: IPvAnyAddress | None = None
    asset: str | None = None


class AlertSchema(BaseModel):
    alert_id: str
    rule_id: str
    rule_type: str
    alert_type: str
    severity: str
    timestamp: datetime
    source: Source
    target: Target
    evidence: list[Any] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
