from typing import Any
from pydantic import BaseModel, Field


class InvestigationResultSchema(BaseModel):
    result_id: str
    alert_id: str
    agent_id: str
    status: str
    findings: list[str] = Field(default_factory=list)
    evidence: list[Any] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    recommended_actions: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
