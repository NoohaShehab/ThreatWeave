from uuid import uuid4
from typing import Any
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema
from app.modules.agents.web.services.evidence import build_evidence
from app.modules.agents.web.services.confidence import validate_confidence


def build_investigation_result(
    alert: AlertSchema,
    findings: list[str],
    events: list[dict],
    confidence: float,
    recommended_actions: list[str] | None = None,
    details: dict[str, Any] | None = None,
    status: str = "COMPLETED",
    evidence: list[Any] | None = None,
) -> InvestigationResultSchema:
    """Build the final investigation result for the Web Agent."""

    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    validated_confidence = validate_confidence(confidence)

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
        confidence=float(validated_confidence),
        recommended_actions=recommended_actions or [],
        details=details or {},
    )
