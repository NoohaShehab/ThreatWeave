
from uuid import uuid4
from typing import Any

from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema

from app.modules.agents.web.services.confidence import (
    EvidenceStrength,
    calculate_confidence,
)
from app.modules.agents.web.services.evidence import build_evidence


def build_investigation_result(
    alert: AlertSchema,
    findings: list[str],
    events: list[dict],
    evidence_strengths: list[EvidenceStrength],
    recommended_actions: list[str] | None = None,
    details: dict[str, Any] | None = None,
    status: str = "COMPLETED",
    evidence: list[Any] | None = None,
) -> InvestigationResultSchema:
    """Build the final investigation result for the Web Agent."""

    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    # Reuse prepared evidence when provided.
    # Otherwise, build it here.
    final_evidence = (
        evidence if evidence is not None
        else build_evidence(events)
    )

    return InvestigationResultSchema(
        result_id=f"web-result-{uuid4().hex[:12]}",
        alert_id=alert.alert_id,
        agent_id="WEB",
        status=status,
        findings=findings,
        evidence=final_evidence,
        confidence=calculate_confidence(evidence_strengths),
        recommended_actions=recommended_actions or [],
        details=details or {},
    )
