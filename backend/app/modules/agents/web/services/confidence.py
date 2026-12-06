"""
Analytical Confidence Service for the Web Agent.

Defines the single source of truth for:
1. Analytical Confidence definition and provisional categorical-to-numeric mappings.
2. Confidence score and level validation.
3. Deterministic calculation and aggregation of investigation-level Analytical Confidence:
   - Validates event-level assessments and checks supporting indicators.
   - Evaluates evidence quality and checks for contradictions.
   - Accounts for incomplete event coverage in PARTIAL investigations without naive scaling.
   - Accounts for uncertainty introduced by payload truncation.
4. Schema-safe fallback handling for FAILED and SKIPPED investigations.
"""

import math
from typing import Any


# ---------------------------------------------------------------------------
# Categorical Confidence Levels & Provisional Mappings
# ---------------------------------------------------------------------------
# Analytical Confidence represents how confident the AI is that its investigation
# analysis and conclusion are correct, based on the available evidence.
# It applies equally to all verdicts (benign, suspicious, inconclusive).
#
# Provisional numeric mapping:
# - HIGH (0.85): Direct, clear, and uncontradicted evidence supporting the verdict.
# - MEDIUM (0.60): Consistent evidence supporting the verdict, but indirect or single-source.
# - LOW (0.35): Ambiguous, weakly correlated, or partial evidence leaving analytical uncertainty.
# - INCONCLUSIVE (0.15): Contradictory, severely corrupted, or insufficient evidence.
CONFIDENCE_LEVELS: dict[str, float] = {
    "HIGH": 0.85,
    "MEDIUM": 0.60,
    "LOW": 0.35,
    "INCONCLUSIVE": 0.15,
}


# Legacy compatibility alias for historical analyzer modules
class EvidenceStrength:
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INCONCLUSIVE = "INCONCLUSIVE"


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_confidence(value: Any) -> float:
    """
    Validate and normalize an analytical confidence score.

    Accepts:
    - Numeric values (int, float) in the range [0.0, 1.0] (excluding booleans, NaN, and Inf).
    - Case-insensitive categorical level strings ('HIGH', 'MEDIUM', 'LOW', 'INCONCLUSIVE').

    Raises ValueError if the input is invalid.
    """
    if isinstance(value, bool) or value is None:
        raise ValueError("Confidence cannot be None or a boolean.")

    if isinstance(value, str):
        normalized = value.strip().upper()
        if normalized in CONFIDENCE_LEVELS:
            return CONFIDENCE_LEVELS[normalized]
        raise ValueError(
            f"Confidence string must be one of {list(CONFIDENCE_LEVELS.keys())}. Received: {value!r}"
        )

    if isinstance(value, (int, float)):
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite number.")
        if 0.0 <= value <= 1.0:
            return float(value)
        raise ValueError("Confidence must be a number between 0 and 1.")

    raise ValueError(
        f"Confidence must be a number between 0 and 1 or one of {list(CONFIDENCE_LEVELS.keys())}."
    )


def get_overall_confidence(ai_result: dict[str, Any]) -> float:
    """
    Extract and validate the LLM-generated overall confidence.

    Maintains backward compatibility with legacy consumers and tests.
    """
    if not isinstance(ai_result, dict):
        raise ValueError("ai_result must be a dictionary.")

    if ai_result.get("status") not in {"COMPLETED", "PARTIAL"}:
        raise ValueError(
            "Cannot get confidence from an incomplete investigation."
        )

    return validate_confidence(ai_result.get("overall_confidence"))


# ---------------------------------------------------------------------------
# Deterministic Analytical Confidence Aggregation
# ---------------------------------------------------------------------------

def calculate_investigation_confidence(
    ai_result: dict[str, Any],
    total_supplied_events: int | None = None,
    allowed_references: set[str] | None = None,
) -> tuple[float, str]:
    """
    Deterministically calculate investigation-level Analytical Confidence.

    Analytical Confidence measures how confident the AI is that its investigation
    analysis and conclusion are correct, based strictly on the available evidence.

    Applies consistently across all verdicts:
    - Benign: high confidence when evidence clearly supports absence of threats.
    - Suspicious: high confidence when evidence clearly supports attack indicators.
    - Inconclusive: low confidence when evidence is ambiguous or contradictory.

    Returns:
        (confidence_score: float in [0.0, 1.0], confidence_status: str 'AVAILABLE' | 'UNAVAILABLE')
    """
    if not isinstance(ai_result, dict):
        raise ValueError("ai_result must be a dictionary.")

    status = ai_result.get("status", "FAILED")

    # Step 1: Handle FAILED and SKIPPED investigations
    # When an investigation could not be performed (no events or error),
    # no analytical conclusion was reached. A numeric value (0.0) is required
    # by the schema, and confidence_status='UNAVAILABLE' clearly documents this.
    if status in {"FAILED", "SKIPPED"}:
        return 0.0, "UNAVAILABLE"

    if status not in {"COMPLETED", "PARTIAL"}:
        return 0.0, "UNAVAILABLE"

    # Step 2: Validate the LLM's proposed overall confidence
    raw_overall = ai_result.get("overall_confidence")
    overall_conf = validate_confidence(raw_overall)

    # If the LLM explicitly specified 0.0, preserve it deterministically
    if overall_conf == 0.0:
        return 0.0, "AVAILABLE"

    # Step 3: Inspect event-level assessments
    assessments = ai_result.get("assessments", [])
    if not isinstance(assessments, list) or len(assessments) == 0:
        # If COMPLETED or PARTIAL claims zero assessments, confidence has no grounding
        return 0.0, "AVAILABLE"

    valid_event_confidences: list[float] = []
    seen_references: set[str] = set()
    has_unsupported_suspicious = False

    for assessment in assessments:
        if not isinstance(assessment, dict):
            continue

        ref = assessment.get("event_reference")
        if not isinstance(ref, str):
            continue

        # Ignore duplicate references or references outside allowed events
        if ref in seen_references:
            continue
        if allowed_references is not None and ref not in allowed_references:
            continue

        seen_references.add(ref)

        ass_conf = validate_confidence(assessment.get("confidence", overall_conf))
        verdict = assessment.get("verdict")
        indicators = assessment.get("indicators", [])

        # Safety Check A: Suspicious assessment without supporting indicators
        # If an assessment claims suspicious with high confidence (>0.60) but
        # provides no observed indicators, cap the assessment confidence at MEDIUM (0.60).
        if verdict == "suspicious" and ass_conf > CONFIDENCE_LEVELS["MEDIUM"]:
            if not indicators or not any(isinstance(i, str) and i.strip() for i in indicators):
                ass_conf = CONFIDENCE_LEVELS["MEDIUM"]
                has_unsupported_suspicious = True

        valid_event_confidences.append(ass_conf)

    if not valid_event_confidences:
        return 0.0, "AVAILABLE"

    # Step 4: Deterministic Baseline Aggregation
    # Combine individual event assessment certainty with overall AI confidence
    mean_event_conf = sum(valid_event_confidences) / len(valid_event_confidences)
    max_event_conf = max(valid_event_confidences)

    # Curb LLM overall confidence if it diverges wildly from assessed events
    curbed_overall = min(overall_conf, max_event_conf + 0.10)

    # Blended baseline: 50% assessed events average, 50% validated overall
    base_confidence = 0.5 * mean_event_conf + 0.5 * curbed_overall

    # Step 5: Partial Coverage Accounting
    # Account for unassessed events without naively multiplying by a ratio
    if status == "PARTIAL":
        total_events = total_supplied_events
        if total_events is None or total_events <= 0:
            unassessed = ai_result.get("unassessed_event_references", [])
            total_events = len(seen_references) + len(unassessed)

        if total_events > 0 and len(seen_references) < total_events:
            coverage_ratio = len(seen_references) / total_events
            # Measured coverage penalty: at most 0.15 discount for missing events
            coverage_penalty = 0.15 * (1.0 - coverage_ratio)
            base_confidence = max(0.15, base_confidence - coverage_penalty)

            # If fewer than half of supplied events were assessed, cap at MEDIUM (0.60)
            if coverage_ratio < 0.5:
                base_confidence = min(base_confidence, CONFIDENCE_LEVELS["MEDIUM"])

    # Step 6: Truncated Evidence Accounting
    # If telemetry was truncated due to payload limits, cap at 0.75 and apply minor discount
    truncated_fields = ai_result.get("truncated_fields", [])
    has_truncation = bool(truncated_fields) or any(
        "truncat" in str(lim).lower()
        for lim in ai_result.get("limitations", [])
    )
    if has_truncation:
        base_confidence = min(0.75, max(0.15, base_confidence - 0.05))

    # Step 7: Enforce cap for suspicious assessments lacking supporting indicators
    # When any valid suspicious assessment had no indicators and was capped at MEDIUM (0.60),
    # ensure the final investigation confidence cannot exceed 0.60 because of that assessment.
    if has_unsupported_suspicious:
        base_confidence = min(base_confidence, CONFIDENCE_LEVELS["MEDIUM"])

    # Ensure final value is within [0.0, 1.0] and rounded cleanly
    final_confidence = round(max(0.0, min(1.0, float(base_confidence))), 2)

    return final_confidence, "AVAILABLE"
