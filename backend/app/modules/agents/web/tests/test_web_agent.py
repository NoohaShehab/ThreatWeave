
from datetime import datetime, timezone
from unittest.mock import patch
import logging

import pytest

from app.schemas.alerts import AlertSchema
from app.modules.agents.web.agent import investigate_web_alert


TEST_TIMESTAMP = datetime(2026, 11, 22, 0, 0, tzinfo=timezone.utc)


def create_alert():
    return AlertSchema(
        alert_id="ALERT-TEST-001",
        rule_id="RULE-TEST-001",
        rule_type="SQLI",
        alert_type="SQL_INJECTION",
        severity="HIGH",
        timestamp=TEST_TIMESTAMP,
        source={"ip": "10.0.0.10"},
        target={"ip": "10.0.0.1"},
        evidence=[],
        details={},
    )


def create_event(
    event_id="EVENT-001",
    source_ip="10.0.0.10",
    target="10.0.0.1",
):
    return {
        "event_id": event_id,
        "timestamp": TEST_TIMESTAMP.isoformat(),
        "source_ip": source_ip,
        "target": target,
        "request": {
            "method": "GET",
            "url": "/products?id=1",
            "headers": {},
            "body": "",
        },
        "response": {
            "status_code": 200,
            "body": "OK",
            "headers": {},
        },
    }


def create_ai_result(
    status="COMPLETED",
    assessments=None,
    evidence=None,
    overall_confidence=0.3,
):
    return {
        "status": status,
        "overall_confidence": overall_confidence,
        "assessments": assessments if assessments is not None else [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.3,
                "indicators": ["Suspicious SQL payload"],
                "reasoning": "The request contains suspicious SQL syntax.",
            }
        ],
        "matched_event_indices": [0],
        "evidence": evidence if evidence is not None else [
            {
                "event_id": "EVENT-001",
                "request": {
                    "method": "GET",
                    "url": "/products?id=1",
                },
            }
        ],
        "summary": "SQL injection attempt detected.",
        "attack_assessment": "The request appears malicious.",
        "attack_chain": [
            "Attacker sent a suspicious HTTP request."
        ],
        "impact_assessment": "Potential database exposure.",
        "recommended_actions": [
            "Review database logs.",
            "Validate user input.",
        ],
        "limitations": [
            "Successful exploitation is not confirmed."
        ],
    }


def test_investigates_alert_using_ai_once():
    alert = create_alert()
    event = create_event()
    fake_result = create_ai_result()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=fake_result,
    ) as mock_ai:
        result = investigate_web_alert(alert, [event])

    assert result.agent_id == "WEB"
    assert result.alert_id == alert.alert_id
    assert result.status == "COMPLETED"

    mock_ai.assert_called_once_with(
        alert=alert,
        events=[event],
    )


def test_ai_receives_only_related_events():
    alert = create_alert()

    related_event = create_event(
        event_id="EVENT-RELATED",
        source_ip="10.0.0.10",
    )

    unrelated_event = create_event(
        event_id="EVENT-UNRELATED",
        source_ip="192.168.1.50",
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ) as mock_ai:
        investigate_web_alert(
            alert,
            [related_event, unrelated_event],
        )

    received_events = mock_ai.call_args.kwargs["events"]

    assert related_event in received_events
    assert unrelated_event not in received_events


def test_explicit_alert_evidence_is_retrieved():
    alert = create_alert()
    alert.evidence = ["EVENT-EVIDENCE"]

    referenced_event = create_event(
        event_id="EVENT-EVIDENCE",
        source_ip="192.168.1.50",
    )

    unrelated_event = create_event(
        event_id="EVENT-OTHER",
        source_ip="192.168.1.60",
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ) as mock_ai:
        investigate_web_alert(
            alert,
            [referenced_event, unrelated_event],
        )

    received_events = mock_ai.call_args.kwargs["events"]

    assert referenced_event in received_events
    assert unrelated_event not in received_events


def test_builds_findings_from_ai_result():
    alert = create_alert()
    fake_result = create_ai_result()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=fake_result,
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert "SQL injection attempt detected." in result.findings
    assert "The request appears malicious." in result.findings

    assert any(
        "Suspicious SQL payload" in finding
        for finding in result.findings
    )


def test_returns_ai_recommended_actions():
    alert = create_alert()
    fake_result = create_ai_result()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=fake_result,
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert result.recommended_actions == [
        "Review database logs.",
        "Validate user input.",
    ]


def test_preserves_ai_investigation_details():
    alert = create_alert()
    fake_result = create_ai_result()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=fake_result,
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    ai_details = result.details["ai_investigation"]

    assert ai_details["status"] == "COMPLETED"
    assert ai_details["summary"] == fake_result["summary"]
    assert ai_details["attack_assessment"] == fake_result["attack_assessment"]
    assert ai_details["attack_chain"] == fake_result["attack_chain"]
    assert ai_details["impact_assessment"] == fake_result["impact_assessment"]
    assert ai_details["limitations"] == fake_result["limitations"]


def test_preserves_ai_evidence_in_result():
    alert = create_alert()
    fake_result = create_ai_result()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=fake_result,
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert result.evidence == fake_result["evidence"]


def test_ai_assessment_uses_weak_confidence():
    alert = create_alert()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert result.confidence == 0.3


def test_no_related_events_skips_ai_investigation():
    alert = create_alert()

    unrelated_event = create_event(
        source_ip="192.168.1.50",
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai"
    ) as mock_ai:
        result = investigate_web_alert(
            alert,
            [unrelated_event],
        )

    mock_ai.assert_not_called()

    assert result.findings == []
    assert result.confidence == 0.0
    assert result.status == "SKIPPED"


def test_ai_skipped_result_has_no_findings():
    alert = create_alert()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(
            status="SKIPPED",
            assessments=[],
            evidence=[],
            overall_confidence=None,
        ),
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert result.status == "SKIPPED"
    assert result.findings == []
    assert result.confidence == 0.0
    assert result.recommended_actions == []


def test_invalid_alert():
    with pytest.raises(ValueError):
        investigate_web_alert("invalid", [])


def test_invalid_events_type():
    alert = create_alert()

    with pytest.raises(ValueError):
        investigate_web_alert(alert, "invalid")


def test_events_must_be_dictionaries():
    alert = create_alert()

    with pytest.raises(ValueError):
        investigate_web_alert(alert, ["invalid event"])


def test_ai_failure_returns_partial_result():
    alert = create_alert()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        side_effect=RuntimeError("AI service unavailable"),
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert result.status == "FAILED"
    assert result.findings == []
    assert result.confidence == 0.0
    assert result.details["ai_investigation"]["status"] == "FAILED"
    assert result.recommended_actions == []


def test_benign_assessments_do_not_increase_confidence():
    alert = create_alert()

    benign_result = create_ai_result(
        assessments=[
            {
                "event_reference": "event-0",
                "verdict": "benign",
                "confidence": 0.3,
                "indicators": [],
                "reasoning": "No suspicious behavior found.",
            }
        ],
        overall_confidence=0.0,
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=benign_result,
    ):
        result = investigate_web_alert(
            alert,
            [create_event()],
        )

    assert result.status == "COMPLETED"
    assert result.confidence == 0.0


def test_ai_failure_preserves_sanitized_evidence():
    alert = create_alert()
    event = create_event()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        side_effect=RuntimeError("AI service unavailable"),
    ):
        result = investigate_web_alert(alert, [event])

    assert result.status == "FAILED"
    assert len(result.evidence) == 1
    assert result.evidence[0]["event_id"] == event["event_id"]


def test_partial_ai_result_preserves_valid_findings_and_evidence():
    alert = create_alert()
    event = create_event()

    partial_result = create_ai_result()

    partial_result["status"] = "PARTIAL"
    partial_result["assessment_status"] = "PARTIAL"
    partial_result["unassessed_event_references"] = ["event-1"]
    partial_result["limitations"].append(
        "The AI did not assess event-1."
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=partial_result,
    ):
        result = investigate_web_alert(alert, [event])

    assert result.status == "PARTIAL"

    assert "SQL injection attempt detected." in result.findings
    assert "The request appears malicious." in result.findings

    assert any(
        "Suspicious SQL payload" in finding
        for finding in result.findings
    )

    assert result.recommended_actions == partial_result["recommended_actions"]
    assert result.evidence == partial_result["evidence"]

    ai_details = result.details["ai_investigation"]

    assert ai_details["status"] == "PARTIAL"
    assert ai_details["assessment_status"] == "PARTIAL"
    assert ai_details["unassessed_event_references"] == ["event-1"]


# ---------------------------------------------------------
# Safe error handling and logging tests
# ---------------------------------------------------------


def test_ai_investigation_failure_is_logged_with_context(caplog):
    alert = create_alert()
    event = create_event()

    with caplog.at_level(
        logging.ERROR,
        logger="app.modules.agents.web.agent",
    ):
        with patch(
            "app.modules.agents.web.agent.analyze_events_with_ai",
            side_effect=RuntimeError("LLM API connection timed out"),
        ):
            result = investigate_web_alert(alert, [event])

    assert result.status == "FAILED"
    assert result.details["ai_investigation"]["status"] == "FAILED"

    assert len(caplog.records) >= 1
    log_record = caplog.records[0]

    assert log_record.levelno == logging.ERROR
    assert alert.alert_id in log_record.message
    assert "RuntimeError" in log_record.message
    assert alert.rule_type in log_record.message
    assert alert.alert_type in log_record.message
    assert "event_count=1" in log_record.message


def test_ai_investigation_failure_never_logs_sensitive_telemetry(caplog):
    alert = create_alert()
    sensitive_cookie = "secret_session_token_xyz999"
    sensitive_auth = "secret_bearer_key_777"
    sensitive_password = "SuperSecretPassword123!"
    sensitive_body = "private_database_leak_data"

    sensitive_event = create_event()
    sensitive_event["request"]["headers"] = {
        "Authorization": f"Bearer {sensitive_auth}",
        "Cookie": f"session={sensitive_cookie}",
    }
    sensitive_event["request"]["body"] = {"password": sensitive_password}
    sensitive_event["response"] = {
        "status_code": 200,
        "body": sensitive_body,
    }

    with caplog.at_level(logging.DEBUG):
        with patch(
            "app.modules.agents.web.agent.analyze_events_with_ai",
            side_effect=RuntimeError("AI gateway timeout"),
        ):
            investigate_web_alert(alert, [sensitive_event])

    all_logs = caplog.text

    assert sensitive_cookie not in all_logs
    assert sensitive_auth not in all_logs
    assert sensitive_password not in all_logs
    assert sensitive_body not in all_logs


def test_ai_investigation_failure_does_not_expose_exception_to_consumer():
    alert = create_alert()
    event = create_event()

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        side_effect=RuntimeError(
            "Secret internal database connection failed: "
            "postgres://user:pass@10.0.0.99"
        ),
    ):
        result = investigate_web_alert(alert, [event])

    assert result.status == "FAILED"

    limitations = result.details["ai_investigation"]["limitations"]

    assert limitations == [
        "AI investigation failed due to an internal error."
    ]

    assert "Secret internal database" not in str(result.model_dump())
    assert "postgres://" not in str(result.model_dump())


# ---------------------------------------------------------
# Analytical Confidence Tests at Agent Level
# ---------------------------------------------------------

def test_high_confidence_benign_investigation_preserves_high_confidence():
    """Analytical confidence in a benign verdict must remain high when evidence is clear."""
    alert = create_alert()
    benign_ai_result = create_ai_result(
        status="COMPLETED",
        overall_confidence=0.85,
        assessments=[
            {
                "event_reference": "event-0",
                "verdict": "benign",
                "confidence": 0.85,
                "indicators": [],
                "reasoning": "Standard legitimate browsing without malicious indicators.",
            }
        ],
    )
    benign_ai_result["summary"] = "Legitimate static request verified."
    benign_ai_result["attack_assessment"] = "Clean web traffic."

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=benign_ai_result,
    ):
        result = investigate_web_alert(alert, [create_event()])

    assert result.status == "COMPLETED"
    assert result.confidence == 0.85
    assert result.details["ai_investigation"]["confidence_status"] == "AVAILABLE"


def test_categorical_confidence_level_propagation():
    """Categorical confidence level 'HIGH' propagates to 0.85 in final InvestigationResultSchema."""
    alert = create_alert()
    categorical_result = create_ai_result(
        status="COMPLETED",
        overall_confidence="HIGH",
        assessments=[
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": "HIGH",
                "indicators": ["Clear SQL injection payload"],
                "reasoning": "Verified attack evidence.",
            }
        ],
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=categorical_result,
    ):
        result = investigate_web_alert(alert, [create_event()])

    assert result.status == "COMPLETED"
    assert result.confidence == 0.85
    assert isinstance(result.confidence, float)
    assert result.details["ai_investigation"]["confidence_status"] == "AVAILABLE"


def test_invalid_confidence_in_completed_investigation_raises_value_error():
    """Invalid confidence in COMPLETED investigation raises ValueError."""
    alert = create_alert()
    invalid_result = create_ai_result(
        status="COMPLETED",
        overall_confidence="SUPER_HIGH_UNKNOWN",
    )

    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=invalid_result,
    ):
        with pytest.raises(ValueError):
            investigate_web_alert(alert, [create_event()])
