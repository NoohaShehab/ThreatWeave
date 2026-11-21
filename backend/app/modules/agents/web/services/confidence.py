
from enum import Enum


class EvidenceStrength(str, Enum):
    WEAK = "weak"
    STRONG = "strong"
    CONFIRMED = "confirmed"


CONFIDENCE_SCORES = {
    EvidenceStrength.WEAK: 0.3,
    EvidenceStrength.STRONG: 0.6,
    EvidenceStrength.CONFIRMED: 0.9,
}


def calculate_confidence(
    strengths: list[EvidenceStrength],
) -> float:
    """Calculate confidence using cumulative independent evidence."""

    if not strengths:
        return 0.0

    if not all(
        isinstance(item, EvidenceStrength)
        for item in strengths
    ):
        raise ValueError("Invalid evidence strength.")

    remaining_uncertainty = 1.0

    for strength in strengths:
        score = CONFIDENCE_SCORES[strength]
        remaining_uncertainty *= (1.0 - score)

    confidence = 1.0 - remaining_uncertainty

    return round(min(confidence, 0.99), 4)
