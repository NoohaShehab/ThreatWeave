import math
from datetime import datetime, timezone
import pytest

from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema
from app.modules.agents.web.services.confidence import (
    CONFIDENCE_LEVELS,
    validate_confidence,
    get_overall_confidence,
    calculate_investigation_confidence,
)
from app.modules.agents.web.services.investigation import build_investigation_result


# ---------------------------------------------------------------------------
# Existing Legacy Tests (Preserved Exactly)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "value",
    [0, 0.3, 0.85, 1],
)
def test_validate_confidence_accepts_valid_values(value):
    assert validate_confidence(value) == float(value)


@pytest.mark.parametrize(
    "value",
    [None, True, False, "0.5", -0.1, 1.1, float("nan"), float("inf")],
)
def test_validate_confidence_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        validate_confidence(value)


@pytest.mark.parametrize("status", ["COMPLETED", "PARTIAL"])
def test_get_overall_confidence_returns_llm_confidence(status):
    result = {
        "status": status,
        "overall_confidence": 0.85,
    }

    assert get_overall_confidence(result) == 0.85


@pytest.mark.parametrize("status", ["FAILED", "SKIPPED"])
def test_get_overall_confidence_rejects_unavailable_result(status):
    result = {
        "status": status,
        "overall_confidence": None,
    }

    with pytest.raises(ValueError):
        get_overall_confidence(result)


def test_get_overall_confidence_rejects_missing_confidence():
    with pytest.raises(ValueError):
        get_overall_confidence({
            "status": "COMPLETED",
        })


# ---------------------------------------------------------------------------
# Categorical Confidence Level Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "level,expected",
    [
        ("HIGH", 0.85),
        ("high", 0.85),
        ("  HIGH  ", 0.85),
        ("MEDIUM", 0.60),
        ("medium", 0.60),
        ("LOW", 0.35),
        ("low", 0.35),
        ("INCONCLUSIVE", 0.15),
        ("inconclusive", 0.15),
    ],
)
def test_validate_confidence_accepts_categorical_levels(level, expected):
    assert validate_confidence(level) == expected


def test_validate_confidence_rejects_unknown_categorical_level():
    with pytest.raises(ValueError, match="Confidence string must be one of"):
        validate_confidence("SUPER_HIGH")


# ---------------------------------------------------------------------------
# Test Fixtures for Analytical Confidence Scenarios
# ---------------------------------------------------------------------------

def _create_test_alert() -> AlertSchema:
    return AlertSchema(
        alert_id="ALERT-CONF-001",
        rule_id="RULE-CONF-001",
        rule_type="web_attack",
        alert_type="SQL_INJECTION",
        severity="high",
        timestamp=datetime.now(timezone.utc),
        source={"ip": "192.0.2.10"},
        target={"ip": "192.0.2.1"},
        evidence=[],
        details={},
    )


# ---------------------------------------------------------------------------
# Scenarios Required by Section 8
# ---------------------------------------------------------------------------

def test_scenario_1_high_confidence_benign_analysis():
    """Scenario 1: High-confidence benign conclusion is preserved without forcing 0.0."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": "HIGH",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "benign",
                "confidence": "HIGH",
                "indicators": [],
                "reasoning": "Standard static asset request; normal status 200 OK.",
            }
        ],
        "summary": "Verified benign static request.",
        "attack_assessment": "No threat activity observed.",
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    assert conf == CONFIDENCE_LEVELS["HIGH"]
    assert conf == 0.85


def test_scenario_2_high_confidence_suspicious_analysis():
    """Scenario 2: High-confidence suspicious conclusion with supporting indicators."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": "HIGH",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": "HIGH",
                "indicators": ["UNION SELECT syntax in id parameter"],
                "reasoning": "Direct SQL injection attempt observed in query string.",
            }
        ],
        "summary": "SQL injection detected.",
        "attack_assessment": "Targeted SQL injection against products API.",
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    assert conf == CONFIDENCE_LEVELS["HIGH"]
    assert conf == 0.85


def test_scenario_3_low_confidence_benign_analysis():
    """Scenario 3: Low-confidence benign conclusion reflecting analytical ambiguity."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": "LOW",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "benign",
                "confidence": "LOW",
                "indicators": [],
                "reasoning": "Parameters appear unusual but no malicious intent confirmed.",
            }
        ],
        "summary": "Ambiguous but likely benign request.",
        "attack_assessment": "Activity is unclassified.",
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    assert conf == CONFIDENCE_LEVELS["LOW"]
    assert conf == 0.35


def test_scenario_4_low_confidence_suspicious_analysis():
    """Scenario 4: Low-confidence suspicious conclusion with weak indicators."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 0.35,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.35,
                "indicators": ["Single tick in user-agent"],
                "reasoning": "Heuristic flag in header without exploitative behavior.",
            }
        ],
        "summary": "Weak anomaly in user agent.",
        "attack_assessment": "Possible automated probe.",
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    assert conf == 0.35


def test_scenario_5_inconclusive_analysis():
    """Scenario 5: Inconclusive analysis due to insufficient evidence."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": "INCONCLUSIVE",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "inconclusive",
                "confidence": "INCONCLUSIVE",
                "indicators": [],
                "reasoning": "Payload was empty; cannot determine intent.",
            }
        ],
        "summary": "Insufficient telemetry.",
        "attack_assessment": "Inconclusive.",
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    assert conf == CONFIDENCE_LEVELS["INCONCLUSIVE"]
    assert conf == 0.15


def test_scenario_6_http_error_codes_do_not_trigger_downgrade():
    """Scenario 6: HTTP 401/403/404 responses alone do not downgrade analytical confidence."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 0.90,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.90,
                "indicators": ["SQL syntax"],
                "reasoning": "Attacker attempted injection.",
            }
        ],
        "attack_assessment": "Attacker achieved successful exploitation of database.",
        "evidence": [
            {
                "event_id": "EV-01",
                "response": {"status_code": 403, "size": 100},
            }
        ],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    # HTTP error codes alone (e.g. 403) must NOT trigger a confidence downgrade
    assert conf > CONFIDENCE_LEVELS["LOW"]
    assert conf == 0.90


def test_scenario_7_missing_supporting_indicators_for_high_suspicious():
    """Scenario 7: AI claims HIGH confidence on suspicious without indicators."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 0.90,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.90,
                "indicators": [],  # Empty indicators!
                "reasoning": "I believe this is an attack without specific indicators.",
            }
        ],
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    # Strictly capped at MEDIUM (0.60) after aggregation
    assert conf <= CONFIDENCE_LEVELS["MEDIUM"]
    assert conf == 0.60


def test_scenario_7b_suspicious_without_indicators_strictly_caps_final_confidence_at_medium():
    """Scenario 7b: Final investigation confidence cannot exceed 0.60 when suspicious lacks indicators."""
    # Even if LLM proposes 1.0 overall and per-assessment confidence
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 1.0,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 1.0,
                "indicators": ["   "],  # Whitespace only
                "reasoning": "Claiming max confidence with no actual indicators.",
            }
        ],
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    assert conf <= CONFIDENCE_LEVELS["MEDIUM"]
    assert conf == 0.60


def test_scenario_8_invalid_or_duplicate_event_references():
    """Scenario 8: Duplicate or unsupplied references are handled safely."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 0.85,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["SQLi payload"],
                "reasoning": "Valid assessment.",
            },
            {
                "event_reference": "event-0",  # Duplicate!
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["SQLi payload"],
                "reasoning": "Duplicate assessment.",
            },
            {
                "event_reference": "event-99",  # Unsupplied reference!
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["SQLi payload"],
                "reasoning": "Hallucinated reference.",
            },
        ],
        "evidence": [{"event_id": "EV-01"}],
    }

    allowed = {"event-0"}
    conf, status = calculate_investigation_confidence(
        ai_result,
        total_supplied_events=1,
        allowed_references=allowed,
    )

    assert status == "AVAILABLE"
    assert conf == 0.85


def test_scenario_9_partial_investigation_with_incomplete_coverage():
    """Scenario 9: Significant omission of events reduces confidence proportionally."""
    ai_result = {
        "status": "PARTIAL",
        "overall_confidence": 0.85,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["SQL injection"],
                "reasoning": "Exploitative payload.",
            }
        ],
        "unassessed_event_references": [f"event-{i}" for i in range(1, 10)],
        "evidence": [{"event_id": f"EV-0{i}"} for i in range(10)],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=10)

    assert status == "AVAILABLE"
    # Coverage is only 1/10 (10%); confidence capped at MEDIUM (0.60) and discounted
    assert conf <= CONFIDENCE_LEVELS["MEDIUM"]
    assert conf < 0.85


def test_scenario_10_partial_investigation_where_evidence_is_sufficient():
    """Scenario 10: Minor omission (4 of 5 events assessed) applies only small discount."""
    ai_result = {
        "status": "PARTIAL",
        "overall_confidence": 0.85,
        "assessments": [
            {
                "event_reference": f"event-{i}",
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["SQL payload"],
                "reasoning": "Valid attack observation.",
            }
            for i in range(4)
        ],
        "unassessed_event_references": ["event-4"],
        "evidence": [{"event_id": f"EV-0{i}"} for i in range(5)],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=5)

    assert status == "AVAILABLE"
    # Coverage is 80%; confidence remains strong (above 0.75) but slightly discounted
    assert 0.75 <= conf <= 0.85


def test_scenario_11_truncated_evidence_discount():
    """Scenario 11: Truncated fields introduce uncertainty and limit confidence."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 0.90,
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.90,
                "indicators": ["Partial script tag"],
                "reasoning": "Payload truncated in middle.",
            }
        ],
        "truncated_fields": ["root.events[0].body"],
        "limitations": ["Some input fields were truncated."],
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    assert status == "AVAILABLE"
    # Truncation caps confidence at 0.75
    assert conf <= 0.75


def test_scenario_12_malformed_llm_response():
    """Scenario 12: Non-dictionary AI input raises ValueError."""
    with pytest.raises(ValueError):
        calculate_investigation_confidence("not a dictionary")


def test_scenario_13_invalid_confidence_level_or_numeric_value():
    """Scenario 13: Invalid confidence strings or out-of-range floats raise ValueError."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": "INVALID_CONFIDENCE_STRING",
        "assessments": [],
    }

    with pytest.raises(ValueError):
        calculate_investigation_confidence(ai_result)


def test_scenario_14_failed_investigation():
    """Scenario 14: FAILED investigations yield 0.0 with UNAVAILABLE status."""
    ai_result = {
        "status": "FAILED",
        "overall_confidence": None,
        "assessments": [],
    }

    conf, status = calculate_investigation_confidence(ai_result)

    assert status == "UNAVAILABLE"
    assert conf == 0.0


def test_scenario_15_skipped_investigation():
    """Scenario 15: SKIPPED investigations yield 0.0 with UNAVAILABLE status."""
    ai_result = {
        "status": "SKIPPED",
        "overall_confidence": None,
        "assessments": [],
    }

    conf, status = calculate_investigation_confidence(ai_result)

    assert status == "UNAVAILABLE"
    assert conf == 0.0


def test_scenario_16_empty_assessments_in_completed_status():
    """Scenario 16: Zero assessments in COMPLETED yields 0.0."""
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": 0.85,
        "assessments": [],
    }

    conf, status = calculate_investigation_confidence(ai_result)

    assert conf == 0.0


def test_scenario_17_confidence_always_within_bounds():
    """Scenario 17: Property check that confidence is strictly within [0.0, 1.0]."""
    for raw_conf in [0.0, 0.1, 0.5, 0.99, 1.0, "HIGH", "LOW"]:
        ai_result = {
            "status": "COMPLETED",
            "overall_confidence": raw_conf,
            "assessments": [
                {
                    "event_reference": "event-0",
                    "verdict": "benign",
                    "confidence": raw_conf,
                    "indicators": [],
                    "reasoning": "Valid reasoning.",
                }
            ],
        }
        conf, status = calculate_investigation_confidence(ai_result, total_supplied_events=1)
        assert 0.0 <= conf <= 1.0
        assert math.isfinite(conf)


def test_scenario_18_final_output_validates_against_unchanged_schema():
    """Scenario 18: Output builds InvestigationResultSchema without schema mutation."""
    alert = _create_test_alert()
    ai_result = {
        "status": "COMPLETED",
        "overall_confidence": "HIGH",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "benign",
                "confidence": "HIGH",
                "indicators": [],
                "reasoning": "No attack observed.",
            }
        ],
        "summary": "Normal web browsing.",
        "attack_assessment": "Clean traffic.",
        "recommended_actions": ["No action needed."],
        "evidence": [{"event_id": "EV-01"}],
    }

    conf, conf_status = calculate_investigation_confidence(ai_result, total_supplied_events=1)

    result = build_investigation_result(
        alert=alert,
        findings=[ai_result["summary"]],
        events=[{"event_id": "EV-01"}],
        confidence=conf,
        recommended_actions=ai_result["recommended_actions"],
        details={"ai_investigation": {"confidence_status": conf_status}},
        status="COMPLETED",
        evidence=ai_result["evidence"],
    )

    assert isinstance(result, InvestigationResultSchema)
    assert result.confidence == 0.85
    assert result.status == "COMPLETED"
    assert result.details["ai_investigation"]["confidence_status"] == "AVAILABLE"
    # Ensure all original schema fields exist and match
    assert result.result_id.startswith("web-result-")
    assert result.alert_id == alert.alert_id
    assert result.agent_id == "WEB"
