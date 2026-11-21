import pytest

from app.modules.agents.web.services.confidence import (
    EvidenceStrength,
    calculate_confidence,
)


def test_empty_evidence_returns_zero():
    assert calculate_confidence([]) == 0.0


@pytest.mark.parametrize(
    ("strength", "expected"),
    [
        (EvidenceStrength.WEAK, 0.3),
        (EvidenceStrength.STRONG, 0.6),
        (EvidenceStrength.CONFIRMED, 0.9),
    ],
)
def test_confidence_for_each_evidence_strength(strength, expected):
    assert calculate_confidence([strength]) == expected


def test_uses_highest_evidence_strength():
    strengths = [
        EvidenceStrength.WEAK,
        EvidenceStrength.STRONG,
        EvidenceStrength.WEAK,
    ]

    assert calculate_confidence(strengths) == 0.804


def test_confirmed_is_highest_score():
    strengths = [
        EvidenceStrength.WEAK,
        EvidenceStrength.STRONG,
        EvidenceStrength.CONFIRMED,
    ]

    assert calculate_confidence(strengths) == 0.972

def test_invalid_evidence_strength_raises_value_error():
    with pytest.raises(ValueError):
        calculate_confidence(["strong"])
        
        
def test_multiple_weak_evidence_increases_confidence():
    strengths = [
        EvidenceStrength.WEAK,
        EvidenceStrength.WEAK,
        EvidenceStrength.WEAK,
    ]

    assert calculate_confidence(strengths) == 0.657