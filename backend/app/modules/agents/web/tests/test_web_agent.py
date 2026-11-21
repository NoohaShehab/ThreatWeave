
from datetime import datetime, timezone

from app.schemas.alerts import AlertSchema

from app.modules.agents.web.agent import investigate_web_alert
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS


def create_alert(rule_type, alert_type):
    return AlertSchema(
        alert_id="ALERT-TEST-001",
        rule_id="RULE-TEST-001",
        rule_type=rule_type,
        alert_type=alert_type,
        severity="HIGH",
        timestamp=datetime.now(timezone.utc),
        source={"ip": "10.0.0.10"},
        target={"ip": "10.0.0.1"},
        evidence=[],
        details={},
    )


def test_investigates_sqli_alert():
    alert = create_alert("SQLI", "SQL_INJECTION")

    result = investigate_web_alert(
        alert,
        [DUMMY_HTTP_EVENTS[0], DUMMY_HTTP_EVENTS[3]],
    )

    assert result.agent_id == "WEB"
    assert "SQL_INJECTION_ATTEMPT" in result.findings
    assert "analyze_sqli" in result.details["selected_analyzers"]


def test_uses_http_behavior_as_fallback():
    alert = create_alert("UNKNOWN", "UNKNOWN_ALERT")

    result = investigate_web_alert(
        alert,
        [DUMMY_HTTP_EVENTS[7]],
    )

    assert "analyze_http_behavior" in result.details["selected_analyzers"]
    assert "SUSPICIOUS_HTTP_BEHAVIOR" in result.findings


def test_no_indicators_returns_empty_findings():
    alert = create_alert("SQLI", "SQL_INJECTION")

    result = investigate_web_alert(
        alert,
        [DUMMY_HTTP_EVENTS[8]],
    )

    assert result.findings == []
    assert result.confidence == 0.0


def test_invalid_alert():
    import pytest

    with pytest.raises(ValueError):
        investigate_web_alert("invalid", [])


def test_invalid_events():
    import pytest

    alert = create_alert("SQLI", "SQL_INJECTION")

    with pytest.raises(ValueError):
        investigate_web_alert(alert, "invalid")


from unittest.mock import patch


def test_llm_generates_recommendations():
    alert = create_alert("SQLI", "SQL_INJECTION")

    fake_llm_result = {
        "summary": "SQL injection attempt detected.",
        "attack_assessment": "Suspicious SQL payload found.",
        "attack_chain": ["SQL injection request observed."],
        "recommended_actions": ["Review database logs."],
        "limitations": ["Successful exploitation is not confirmed."],
    }

    with patch(
        "app.modules.agents.web.agent.generate_web_investigation",
        return_value=fake_llm_result,
    ) as mock_llm:

        result = investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[0]],
        )

    assert result.status == "COMPLETED"
    assert result.recommended_actions == ["Review database logs."]
    assert result.details["llm_investigation"]["status"] == "COMPLETED"
    mock_llm.assert_called_once()


def test_llm_failure_preserves_analyzer_results():
    alert = create_alert("SQLI", "SQL_INJECTION")

    with patch(
        "app.modules.agents.web.agent.generate_web_investigation",
        side_effect=RuntimeError("LLM connection failed"),
    ):

        result = investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[0]],
        )

    assert result.status == "PARTIAL"
    assert result.findings
    assert result.details["llm_investigation"]["status"] == "FAILED"


def test_llm_is_skipped_without_findings():
    alert = create_alert("SQLI", "SQL_INJECTION")

    with patch(
        "app.modules.agents.web.agent.generate_web_investigation"
    ) as mock_llm:

        result = investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[8]],
        )

    assert result.findings == []
    assert result.details["llm_investigation"]["status"] == "SKIPPED"
    mock_llm.assert_not_called()


def test_llm_receives_analyzer_results_and_evidence():
    alert = create_alert("SQLI", "SQL_INJECTION")

    fake_llm_result = {
        "summary": "SQL injection attempt detected.",
        "attack_assessment": "Suspicious request.",
        "attack_chain": [],
        "recommended_actions": ["Review logs."],
        "limitations": ["No confirmed exploitation."],
    }

    with patch(
        "app.modules.agents.web.agent.generate_web_investigation",
        return_value=fake_llm_result,
    ) as mock_llm:

        investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[0]],
        )

    call_kwargs = mock_llm.call_args.kwargs

    assert "SQLI" in call_kwargs["analyzer_results"]["analyzers"]
    assert call_kwargs["analyzer_results"]["evidence"]



from app.modules.agents.web.services.evidence import build_evidence as real_build_evidence


def test_evidence_is_built_only_once():
    alert = create_alert("SQLI", "SQL_INJECTION")

    fake_llm_result = {
        "summary": "SQL injection attempt detected.",
        "attack_assessment": "Suspicious SQL payload found.",
        "attack_chain": [],
        "recommended_actions": ["Review database logs."],
        "limitations": ["Exploitation is not confirmed."],
    }

    with patch(
        "app.modules.agents.web.agent.build_evidence",
        wraps=real_build_evidence,
    ) as mock_evidence, patch(
        "app.modules.agents.web.agent.generate_web_investigation",
        return_value=fake_llm_result,
    ):
        investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[0]],
        )

    mock_evidence.assert_called_once()


def test_llm_failure_does_not_expose_internal_error():
    alert = create_alert("SQLI", "SQL_INJECTION")

    with patch(
        "app.modules.agents.web.agent.generate_web_investigation",
        side_effect=RuntimeError("Sensitive internal error details"),
    ):
        result = investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[0]],
        )

    assert result.status == "PARTIAL"
    assert result.findings
    assert result.details["llm_investigation"]["status"] == "FAILED"
    assert (
        result.details["llm_investigation"]["error"]
        == "LLM investigation could not be completed."
    )
    assert (
        "Sensitive internal error details"
        not in str(result.details)
    )


def test_llm_receives_same_evidence_stored_in_result():
    alert = create_alert("SQLI", "SQL_INJECTION")

    fake_llm_result = {
        "summary": "SQL injection attempt detected.",
        "attack_assessment": "Suspicious SQL payload found.",
        "attack_chain": [],
        "recommended_actions": ["Review database logs."],
        "limitations": ["Exploitation is not confirmed."],
    }

    with patch(
        "app.modules.agents.web.agent.generate_web_investigation",
        return_value=fake_llm_result,
    ) as mock_llm:
        result = investigate_web_alert(
            alert,
            [DUMMY_HTTP_EVENTS[0]],
        )

    llm_evidence = (
        mock_llm.call_args.kwargs["analyzer_results"]["evidence"]
    )

    assert llm_evidence == result.evidence
