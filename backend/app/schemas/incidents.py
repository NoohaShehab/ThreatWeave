from typing import Any
from pydantic import BaseModel, Field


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
