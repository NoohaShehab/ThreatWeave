import logging
from typing import Any
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema
from app.modules.agents.web.tools.event_tools import get_related_events
from app.modules.agents.web.services.ai_analyzer import analyze_events_with_ai
from app.modules.agents.web.services.investigation import (
    build_investigation_result,
)
from app.modules.agents.web.services.confidence import (
    calculate_investigation_confidence,
)
logger = logging.getLogger(__name__)

def _validate_input(
    alert: AlertSchema,
    events: list[dict[str, Any]],
) -> None:
    if not isinstance(alert, AlertSchema):
        raise ValueError("alert must be an AlertSchema object.")

    if not isinstance(events, list):
        raise ValueError("events must be a list.")

    if not all(isinstance(event, dict) for event in events):
        raise ValueError("Every event must be a dictionary.")


def _build_findings(ai_result: dict[str, Any]) -> list[str]:
    findings = []

    summary = ai_result.get("summary")
    attack_assessment = ai_result.get("attack_assessment")

    if summary:
        findings.append(summary)

    if attack_assessment:
        findings.append(attack_assessment)

    for assessment in ai_result.get("assessments", []):
        if assessment.get("verdict") != "suspicious":
            continue

        indicators = assessment.get("indicators", [])
        reasoning = assessment.get("reasoning")

        if indicators:
            findings.append(
                "Suspicious indicators: " + "; ".join(indicators)
            )

        if reasoning:
            findings.append(reasoning)

    return list(dict.fromkeys(findings))


def investigate_web_alert(
    alert: AlertSchema,
    events: list[dict[str, Any]],
) -> InvestigationResultSchema:

    _validate_input(alert, events)

    # Step 1: Retrieve related events.
    related_events = get_related_events(
        alert,
        source_events=events,
    )

    # Step 2: Handle missing related events.
    if not related_events:
        ai_result = {
            "status": "SKIPPED",
            "assessments": [],
            "matched_event_indices": [],
            "evidence": [],
            "summary": "",
            "attack_assessment": "",
            "attack_chain": [],
            "impact_assessment": "",
            "recommended_actions": [],
            "limitations": [
                "No related events were found for this alert."
            ],
            "assessment_status": "SKIPPED",
            "unassessed_event_references": [],
            "overall_confidence": None,
        }

    else:
        # Step 3: Run one AI investigation.
        try:
            ai_result = analyze_events_with_ai(
                alert=alert,
                events=related_events,
            )

        except Exception as exc:
            logger.exception(
                "AI investigation failed for alert_id=%s, "
                "alert_type=%s, rule_type=%s, event_count=%d: %s",
                getattr(alert, "alert_id", None),
                getattr(alert, "alert_type", None),
                getattr(alert, "rule_type", None),
                len(related_events),
                type(exc).__name__,
            )

            # Keep the agent operational if AI investigation fails.
            ai_result = {
                "status": "FAILED",
                "assessments": [],
                "matched_event_indices": [],
                "evidence": [],
                "summary": "",
                "attack_assessment": "",
                "attack_chain": [],
                "impact_assessment": "",
                "recommended_actions": [],
                "limitations": [
                    "AI investigation failed due to an internal error."
                ],
                "assessment_status": "FAILED",
                "unassessed_event_references": [],
                "overall_confidence": None,
            }

    ai_status = ai_result.get("status", "FAILED")

    # Step 4: Preserve valid findings from complete and partial results.
    if ai_status in {"COMPLETED", "PARTIAL"}:
        findings = _build_findings(ai_result)
    else:
        findings = []

    # Step 5: Build investigation details.
    details = {
        "alert_type": alert.alert_type,
        "rule_type": alert.rule_type,
        "ai_investigation": {
            "status": ai_status,
            "assessment_status": ai_result.get(
                "assessment_status",
                ai_status,
            ),
            "summary": ai_result.get("summary", ""),
            "attack_assessment": ai_result.get(
                "attack_assessment", ""
            ),
            "attack_chain": ai_result.get("attack_chain", []),
            "impact_assessment": ai_result.get(
                "impact_assessment", ""
            ),
            "assessments": ai_result.get("assessments", []),
            "unassessed_event_references": ai_result.get(
                "unassessed_event_references", []
            ),
            "limitations": ai_result.get("limitations", []),
        },
    }

    # Step 6: Calculate evidence-based analytical confidence.
    confidence, confidence_status = calculate_investigation_confidence(
        ai_result=ai_result,
        total_supplied_events=len(related_events),
    )

    details["ai_investigation"]["confidence_status"] = (
        confidence_status
    )
    
    
    # Step 7: Determine final investigation status.
    status = (
        ai_status
        if ai_status in {"COMPLETED", "PARTIAL", "FAILED", "SKIPPED"}
        else "FAILED"
    )
    # Step 8: Preserve sanitized evidence from complete or partial results.
    evidence = (
        ai_result.get("evidence")
        if ai_status in {"COMPLETED", "PARTIAL"}
        else None
    )

    # Step 9: Build final investigation result.
    return build_investigation_result(
        alert=alert,
        findings=findings,
        events=related_events,
        confidence=confidence,
        recommended_actions=(
            ai_result.get("recommended_actions", [])
            if ai_status in {"COMPLETED", "PARTIAL"}
            else []
        ),
        details=details,
        status=status,
        evidence=evidence,
    )
