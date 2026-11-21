
import pytest

from app.modules.agents.web.analyzers import sqli
from app.modules.agents.web.analyzers.sqli import analyze_sqli
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS
from app.modules.agents.web.services.confidence import EvidenceStrength


@pytest.fixture(autouse=True)
def mock_ai(monkeypatch):
    """Prevent real LLM calls during tests."""
    monkeypatch.setattr(
        sqli,
        "analyze_events_with_ai",
        lambda **kwargs: {
            "status": "COMPLETED",
            "assessments": [],
            "matched_event_indices": [],
            "limitations": [],
        },
    )


def test_detects_sqli_attempt():
    result = analyze_sqli(DUMMY_HTTP_EVENTS)

    assert "SQL_INJECTION_ATTEMPT" in result["findings"]
    assert len(result["events"]) > 0
    assert result["details"]["verdict"] == "ATTEMPT_DETECTED"


def test_detects_sqlmap_activity():
    result = analyze_sqli([DUMMY_HTTP_EVENTS[3]])

    assert len(result["events"]) == 1
    assert result["details"]["event_indicators"][
        "WEB-EVENT-004"
    ]["sql_tool_detected"] is True


def test_no_sqli_indicators():
    result = analyze_sqli([DUMMY_HTTP_EVENTS[8]])

    assert result["findings"] == []
    assert result["events"] == []


def test_empty_events():
    result = analyze_sqli([])

    assert result["findings"] == []
    assert result["details"]["verdict"] == "NO_INDICATORS"


def test_invalid_input():
    with pytest.raises(ValueError):
        analyze_sqli("invalid")


def test_payload_detected_but_success_not_confirmed():
    event = {
        "event_id": "TEST-SQL-001",
        "source_ip": "192.0.2.10",
        "request": {
            "method": "GET",
            "url": "/products?id=1%27%20OR%201=1",
            "headers": {},
            "body": "",
        },
        "response": {
            "status_code": 200,
            "size": 100,
            "body_excerpt": "Products found",
        },
    }

    result = analyze_sqli([event])

    assert result["findings"] == ["SQL_INJECTION_ATTEMPT"]
    assert result["details"]["successful_exploitation_confirmed"] is False


def test_database_error_without_payload_is_not_enough():
    event = {
        "event_id": "TEST-SQL-002",
        "request": {
            "method": "GET",
            "url": "/products",
            "headers": {},
            "body": "",
        },
        "response": {
            "status_code": 500,
            "body_excerpt": "Database query error",
        },
    }

    result = analyze_sqli([event])

    assert result["findings"] == []
    assert result["events"] == []


def test_payload_with_database_error():
    event = {
        "event_id": "TEST-SQL-003",
        "request": {
            "method": "GET",
            "url": "/products?id=1%27%20UNION%20SELECT",
            "headers": {},
            "body": "",
        },
        "response": {
            "status_code": 500,
            "body_excerpt": "SQL syntax error",
        },
    }

    result = analyze_sqli([event])

    assert len(result["events"]) == 1
    assert result["details"]["event_indicators"][
        "TEST-SQL-003"
    ]["sql_error_detected"] is True
    assert result["details"]["successful_exploitation_confirmed"] is False


def test_malformed_events_are_ignored():
    result = analyze_sqli([
        None,
        "invalid",
        {"event_id": "TEST-SQL-004"},
    ])

    assert result["events"] == []
    assert result["findings"] == []


def test_ai_receives_only_events_not_detected_by_rules(monkeypatch):
    captured = {}

    def fake_ai(**kwargs):
        captured["events"] = kwargs["events"]
        return {
            "status": "COMPLETED",
            "assessments": [],
            "matched_event_indices": [],
            "limitations": [],
        }

    monkeypatch.setattr(sqli, "analyze_events_with_ai", fake_ai)

    rule_event = {
        "event_id": "RULE-001",
        "request": {
            "method": "GET",
            "url": "/products?id=1 UNION SELECT username",
            "headers": {},
            "body": "",
        },
        "response": {"status_code": 200},
    }

    unmatched_event = {
        "event_id": "UNKNOWN-001",
        "request": {
            "method": "GET",
            "url": "/products?id=unusual_sql_payload",
            "headers": {},
            "body": "",
        },
        "response": {"status_code": 200},
    }

    analyze_sqli([rule_event, unmatched_event])

    assert len(captured["events"]) == 1
    assert captured["events"][0]["event_id"] == "UNKNOWN-001"


def test_ai_can_detect_unknown_sqli_with_weak_evidence(monkeypatch):
    def fake_ai(**kwargs):
        return {
            "status": "COMPLETED",
            "assessments": [
                {
                    "event_reference": "event-0",
                    "verdict": "suspicious",
                    "indicators": ["Unusual SQL-like parameter behavior"],
                    "reasoning": "The request contains an unusual pattern.",
                }
            ],
            "matched_event_indices": [0],
            "limitations": [],
        }

    monkeypatch.setattr(sqli, "analyze_events_with_ai", fake_ai)

    event = {
        "event_id": "AI-SQL-001",
        "request": {
            "method": "GET",
            "url": "/products?id=unusual_sql_payload",
            "headers": {},
            "body": "",
        },
        "response": {"status_code": 200},
    }

    result = analyze_sqli([event])

    assert "SQL_INJECTION_ATTEMPT" in result["findings"]
    assert len(result["events"]) == 1
    assert result["details"]["verdict"] == "AI_SUSPICION"
    assert result["evidence_strengths"][0] == EvidenceStrength.WEAK


def test_ai_failure_does_not_remove_rule_detections(monkeypatch):
    def failing_ai(**kwargs):
        raise RuntimeError("AI service unavailable")

    monkeypatch.setattr(sqli, "analyze_events_with_ai", failing_ai)

    rule_event = {
        "event_id": "RULE-002",
        "request": {
            "method": "GET",
            "url": "/products?id=1 UNION SELECT username",
            "headers": {},
            "body": "",
        },
        "response": {"status_code": 200},
    }

    unmatched_event = {
        "event_id": "UNKNOWN-002",
        "request": {
            "method": "GET",
            "url": "/products?id=unusual_sql_payload",
            "headers": {},
            "body": "",
        },
        "response": {"status_code": 200},
    }

    result = analyze_sqli([rule_event, unmatched_event])

    assert "SQL_INJECTION_ATTEMPT" in result["findings"]
    assert len(result["events"]) == 1
    assert result["events"][0]["event_id"] == "RULE-002"
    assert result["details"]["ai_analysis"]["status"] == "FAILED"



def test_ai_unknown_event_reference_is_rejected(monkeypatch):
    def fake_ai(**kwargs):
        return {
            "status": "COMPLETED",
            "assessments": [
                {
                    "event_reference": "event-99",
                    "verdict": "suspicious",
                    "indicators": ["Unknown event"],
                    "reasoning": "Test",
                }
            ],
            "matched_event_indices": [99],
            "limitations": [],
        }

    monkeypatch.setattr(sqli, "analyze_events_with_ai", fake_ai)

    event = {
        "event_id": "AI-INVALID-001",
        "request": {"url": "/products?id=unusual_payload"},
        "response": {},
    }

    result = analyze_sqli([event])

    assert result["details"]["ai_analysis"]["status"] == "FAILED"
    assert result["events"] == []


def test_ai_invalid_verdict_is_rejected(monkeypatch):
    def fake_ai(**kwargs):
        return {
            "status": "COMPLETED",
            "assessments": [
                {
                    "event_reference": "event-0",
                    "verdict": "confirmed_attack",
                    "indicators": ["Test"],
                    "reasoning": "Test",
                }
            ],
            "matched_event_indices": [0],
            "limitations": [],
        }

    monkeypatch.setattr(sqli, "analyze_events_with_ai", fake_ai)

    event = {
        "event_id": "AI-INVALID-002",
        "request": {"url": "/products?id=unusual_payload"},
        "response": {},
    }

    result = analyze_sqli([event])

    assert result["details"]["ai_analysis"]["status"] == "FAILED"
    assert result["events"] == []


def test_ai_invalid_response_does_not_create_findings(monkeypatch):
    def fake_ai(**kwargs):
        return {
            "status": "COMPLETED",
            "assessments": "not-a-list",
            "matched_event_indices": [0],
            "limitations": [],
        }

    monkeypatch.setattr(sqli, "analyze_events_with_ai", fake_ai)

    event = {
        "event_id": "AI-INVALID-003",
        "request": {"url": "/products?id=unusual_payload"},
        "response": {},
    }

    result = analyze_sqli([event])

    assert result["details"]["ai_analysis"]["status"] == "FAILED"
    assert result["findings"] == []
    assert result["events"] == []
