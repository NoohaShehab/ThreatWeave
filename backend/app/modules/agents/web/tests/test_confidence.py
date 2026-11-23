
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


def test_uses_strongest_evidence_only():
    strengths = [
        EvidenceStrength.WEAK,
        EvidenceStrength.STRONG,
        EvidenceStrength.WEAK,
    ]

    assert calculate_confidence(strengths) == 0.6


def test_confirmed_is_highest_score():
    strengths = [
        EvidenceStrength.WEAK,
        EvidenceStrength.STRONG,
        EvidenceStrength.CONFIRMED,
    ]

    assert calculate_confidence(strengths) == 0.9


def test_multiple_weak_evidence_does_not_increase_confidence():
    strengths = [
        EvidenceStrength.WEAK,
        EvidenceStrength.WEAK,
        EvidenceStrength.WEAK,
    ]

    assert calculate_confidence(strengths) == 0.3


def test_repeated_strong_evidence_does_not_increase_confidence():
    strengths = [
        EvidenceStrength.STRONG,
        EvidenceStrength.STRONG,
        EvidenceStrength.STRONG,
    ]

    assert calculate_confidence(strengths) == 0.6


def test_invalid_evidence_strength_raises_value_error():
    with pytest.raises(ValueError, match="Invalid evidence strength"):
        calculate_confidence(["strong"])


def test_non_list_input_raises_value_error():
    with pytest.raises(ValueError, match="strengths must be a list"):
        calculate_confidence(EvidenceStrength.WEAK)

from app.modules.agents.web.services.confidence import (
    EvidenceStrength,
    evaluate_investigation_strength,
)


def make_ai_result(verdict="suspicious", reasoning="Suspicious request"):
    return {
        "status": "COMPLETED",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": verdict,
                "indicators": [],
                "reasoning": reasoning,
            }
        ],
    }


def make_event(url, status_code, body_excerpt=""):
    return {
        "event_id": "EVENT-001",
        "request": {
            "method": "GET",
            "url": url,
            "body": "",
        },
        "response": {
            "status_code": status_code,
            "body_excerpt": body_excerpt,
        },
    }


def test_benign_assessment_returns_no_confidence():
    result = evaluate_investigation_strength(
        make_ai_result(verdict="benign"),
        [make_event("/products?id=1", 200)],
    )

    assert result == []


def test_suspicious_probe_returns_weak():
    result = evaluate_investigation_strength(
        make_ai_result(),
        [make_event("/download?file=../../etc/passwd", 403, "Access denied")],
    )

    assert result == [EvidenceStrength.WEAK]


def test_sql_injection_with_database_error_returns_strong():
    result = evaluate_investigation_strength(
        make_ai_result(),
        [
            make_event(
                "/products?id=1%27%20OR%20%271%27=%271",
                500,
                "Database query error",
            )
        ],
    )

    assert result == [EvidenceStrength.STRONG]


def test_xss_reflected_payload_returns_strong():
    payload = "<script>alert(1)</script>"

    result = evaluate_investigation_strength(
        make_ai_result(),
        [
            make_event(
                f"/search?q={payload}",
                200,
                payload,
            )
        ],
    )

    assert result == [EvidenceStrength.STRONG]


def test_lfi_with_sensitive_file_contents_returns_confirmed():
    result = evaluate_investigation_strength(
        make_ai_result(),
        [
            make_event(
                "/page?template=../../../../etc/passwd",
                200,
                "root:x:0:0:root:/root:/bin/bash",
            )
        ],
    )

    assert result == [EvidenceStrength.CONFIRMED]


def test_http_500_alone_does_not_increase_confidence():
    result = evaluate_investigation_strength(
        make_ai_result(),
        [
            make_event(
                "/products?id=1%27%20OR%20%271%27=%271",
                500,
                "Internal server error",
            )
        ],
    )

    assert result == [EvidenceStrength.WEAK]


def test_ai_failure_returns_no_confidence():
    ai_result = make_ai_result()
    ai_result["status"] = "FAILED"

    result = evaluate_investigation_strength(
        ai_result,
        [make_event("/products?id=1", 500)],
    )

    assert result == []


# ---------------------------------------------------------
# Response body confidence evaluation tests
# ---------------------------------------------------------

def test_confidence_evaluates_response_body_for_sql_injection():
    event = {
        "event_id": "EVENT-001",
        "request": {
            "method": "GET",
            "url": "/products?id=1' OR '1'='1",
            "body": "",
        },
        "response": {
            "status_code": 500,
            "body": "Database query error: syntax error near '1'",
        },
    }

    result = evaluate_investigation_strength(
        make_ai_result(),
        [event],
    )

    assert result == [EvidenceStrength.STRONG]


def test_confidence_evaluates_response_body_for_file_disclosure():
    event = {
        "event_id": "EVENT-001",
        "request": {
            "method": "GET",
            "url": "/page?template=../../../../etc/passwd",
            "body": "",
        },
        "response": {
            "status_code": 200,
            "body": "root:x:0:0:root:/root:/bin/bash",
        },
    }

    result = evaluate_investigation_strength(
        make_ai_result(),
        [event],
    )

    assert result == [EvidenceStrength.CONFIRMED]


def test_confidence_evaluates_response_body_for_reflected_xss():
    payload = "<script>alert(1)</script>"
    event = {
        "event_id": "EVENT-001",
        "request": {
            "method": "GET",
            "url": f"/search?q={payload}",
            "body": "",
        },
        "response": {
            "status_code": 200,
            "body": f"Results for: {payload}",
        },
    }

    result = evaluate_investigation_strength(
        make_ai_result(),
        [event],
    )

    assert result == [EvidenceStrength.STRONG]


def test_confidence_handles_both_response_body_and_excerpt():
    # Both identical
    event_identical = {
        "event_id": "EVENT-001",
        "request": {
            "method": "GET",
            "url": "/products?id=1' OR '1'='1",
            "body": "",
        },
        "response": {
            "status_code": 500,
            "body": "Database query error",
            "body_excerpt": "Database query error",
        },
    }
    result_identical = evaluate_investigation_strength(
        make_ai_result(),
        [event_identical],
    )
    assert result_identical == [EvidenceStrength.STRONG]

    # Substring excerpt inside body
    event_sub = {
        "event_id": "EVENT-001",
        "request": {
            "method": "GET",
            "url": "/page?file=../../etc/passwd",
            "body": "",
        },
        "response": {
            "status_code": 200,
            "body": "Header\nroot:x:0:0:root:/root:/bin/bash\nFooter",
            "body_excerpt": "root:x:0:0:",
        },
    }
    result_sub = evaluate_investigation_strength(
        make_ai_result(),
        [event_sub],
    )
    assert result_sub == [EvidenceStrength.CONFIRMED]


def test_confidence_handles_missing_and_malformed_response_bodies():
    events = [
        {
            "event_id": "EVENT-001",
            "request": {"method": "GET", "url": "/search?q=test"},
            "response": None,
        },
        {
            "event_id": "EVENT-001",
            "request": {"method": "GET", "url": "/search?q=test"},
            "response": {"body": None, "body_excerpt": None},
        },
        {
            "event_id": "EVENT-001",
            "request": {"method": "GET", "url": "/search?q=test"},
            "response": {"body": 12345, "body_excerpt": {"nested": "value"}},
        },
    ]

    for event in events:
        result = evaluate_investigation_strength(
            make_ai_result(),
            [event],
        )
        assert result == [EvidenceStrength.WEAK]
