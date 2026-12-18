from datetime import datetime, timezone

import pytest

from app.modules.agents.web import agent as web_agent
from app.modules.agents.web.agent import investigate_web_alert
from app.modules.agents.web.services.evidence import REDACTED, build_evidence
from app.schemas.alerts import AlertSchema, Source, Target


def _make_alert(**overrides) -> AlertSchema:
    base = {
        "alert_id": "WEB-ALT-1",
        "rule_id": "RULE-WEB-1",
        "rule_type": "web",
        "alert_type": "sqli_attempt",
        "severity": "high",
        "timestamp": datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
        "source": Source(ip="198.51.100.10"),
        "target": Target(ip="203.0.113.5", asset="web-01"),
        "evidence": [],
        "details": {},
    }
    base.update(overrides)
    return AlertSchema(**base)


def _make_http_event(event_id: str = "evt-1", **overrides) -> dict:
    base = {
        "event_id": event_id,
        "source_ip": "198.51.100.10",
        "target": "web-01",
        "timestamp": "2026-12-17T11:59:00+00:00",
        "request": {
            "method": "GET",
            "url": "/search?q=test",
            "headers": {"User-Agent": "pytest"},
            "body": None,
        },
        "response": {
            "status_code": 200,
            "size": 128,
            "body": "ok",
            "body_excerpt": "ok",
        },
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Test 1: investigate_web_alert()
# ---------------------------------------------------------------------------


def test_investigate_web_alert_invalid_alert():
    with pytest.raises(ValueError, match="AlertSchema"):
        investigate_web_alert("not-an-alert", [])  # type: ignore[arg-type]


def test_investigate_web_alert_invalid_events_type():
    alert = _make_alert()
    with pytest.raises(ValueError, match="events must be a list"):
        investigate_web_alert(alert, "not-a-list")  # type: ignore[arg-type]


def test_investigate_web_alert_invalid_event_item():
    alert = _make_alert()
    with pytest.raises(ValueError, match="dictionary"):
        investigate_web_alert(alert, ["not-a-dict"])  # type: ignore[list-item]


def test_investigate_web_alert_non_callable_provider():
    alert = _make_alert()
    with pytest.raises(ValueError, match="callable"):
        investigate_web_alert(alert, [], events_provider="not-callable")


def test_investigate_web_alert_provider_exception(monkeypatch):
    alert = _make_alert()

    def failing_provider(_alert):
        raise RuntimeError("es timeout")

    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [])

    result = investigate_web_alert(alert, [], events_provider=failing_provider)

    assert result.status == "FAILED"
    assert result.findings == []
    assert result.evidence == []
    assert any(
        "Elasticsearch Web log retrieval failed" in msg
        for msg in result.details["ai_investigation"]["limitations"]
    )


def test_investigate_web_alert_provider_returns_invalid_events():
    alert = _make_alert()
    with pytest.raises(ValueError, match="events must be a list"):
        investigate_web_alert(alert, [], events_provider=lambda _a: "bad-payload")


def test_investigate_web_alert_skipped_without_provider(monkeypatch):
    alert = _make_alert()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [])

    result = investigate_web_alert(alert, [])

    assert result.status == "SKIPPED"
    assert result.findings == []
    assert result.details["ai_investigation"]["limitations"] == [
        "No related events were found for this alert."
    ]


def test_investigate_web_alert_skipped_with_provider(monkeypatch):
    alert = _make_alert()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [])

    result = investigate_web_alert(alert, [], events_provider=lambda _a: [])

    assert result.status == "SKIPPED"
    assert any(
        "No Web logs were retrieved from Elasticsearch" in msg
        for msg in result.details["ai_investigation"]["limitations"]
    )


def test_investigate_web_alert_ai_exception(monkeypatch):
    alert = _make_alert()
    event = _make_http_event()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [event])

    def boom(**_kwargs):
        raise RuntimeError("llm failure")

    monkeypatch.setattr(web_agent, "analyze_events_with_ai", boom)

    result = investigate_web_alert(alert, [event])

    assert result.status == "FAILED"
    assert result.findings == []
    assert result.recommended_actions == []
    assert result.details["ai_investigation"]["limitations"] == [
        "AI investigation failed due to an internal error."
    ]


def test_investigate_web_alert_partial_without_assessments_downgraded_to_failed(monkeypatch):
    alert = _make_alert()
    event = _make_http_event()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [event])
    monkeypatch.setattr(
        web_agent,
        "analyze_events_with_ai",
        lambda **_kwargs: {
            "status": "PARTIAL",
            "assessments": [],
            "matched_event_indices": [],
            "evidence": [{"event_id": "evt-1"}],
            "summary": "Invalid JSON fallback message",
            "attack_assessment": "Error fallback",
            "attack_chain": [],
            "impact_assessment": "",
            "recommended_actions": ["Should be dropped"],
            "limitations": ["Schema validation failed."],
            "assessment_status": "PARTIAL",
            "unassessed_event_references": ["evt-1"],
            "overall_confidence": None,
        },
    )

    result = investigate_web_alert(alert, [event])

    assert result.status == "FAILED"
    assert result.findings == []
    assert len(result.evidence) == 1
    assert result.evidence[0]["event_id"] == "evt-1"
    assert result.recommended_actions == []
    assert any(
        "treated as FAILED" in msg
        for msg in result.details["ai_investigation"]["limitations"]
    )


def test_investigate_web_alert_completed(monkeypatch):
    alert = _make_alert()
    event = _make_http_event()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [event])
    monkeypatch.setattr(
        web_agent,
        "analyze_events_with_ai",
        lambda **_kwargs: {
            "status": "COMPLETED",
            "assessments": [
                {
                    "event_index": 0,
                    "event_id": "evt-1",
                    "verdict": "suspicious",
                    "confidence": "HIGH",
                    "indicators": ["sql_injection"],
                    "reasoning": "Observed UNION SELECT in query parameter.",
                }
            ],
            "matched_event_indices": [0],
            "evidence": [{"event_id": "evt-1"}],
            "summary": "SQL injection attempt detected.",
            "attack_assessment": "Targeted SQLi probe against /search.",
            "attack_chain": ["probe"],
            "impact_assessment": "No confirmed data exfiltration.",
            "recommended_actions": ["Block source IP 198.51.100.10."],
            "limitations": [],
            "assessment_status": "COMPLETED",
            "unassessed_event_references": [],
            "overall_confidence": "HIGH",
        },
    )

    result = investigate_web_alert(alert, [event])

    assert result.status == "COMPLETED"
    assert "SQL injection attempt detected." in result.findings
    assert result.evidence == [{"event_id": "evt-1"}]
    assert result.recommended_actions == ["Block source IP 198.51.100.10."]


def test_investigate_web_alert_partial_with_assessments_preserved(monkeypatch):
    alert = _make_alert()
    event = _make_http_event()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [event])
    monkeypatch.setattr(
        web_agent,
        "analyze_events_with_ai",
        lambda **_kwargs: {
            "status": "PARTIAL",
            "assessments": [
                {
                    "event_index": 0,
                    "event_id": "evt-1",
                    "verdict": "suspicious",
                    "confidence": "MEDIUM",
                    "indicators": ["xss"],
                    "reasoning": "Script tag observed.",
                }
            ],
            "matched_event_indices": [0],
            "evidence": [{"event_id": "evt-1"}],
            "summary": "Partial web analysis completed.",
            "attack_assessment": "Potential XSS.",
            "attack_chain": [],
            "impact_assessment": "",
            "recommended_actions": ["Inspect WAF logs."],
            "limitations": ["One event unassessed."],
            "assessment_status": "PARTIAL",
            "unassessed_event_references": ["evt-2"],
            "overall_confidence": "MEDIUM",
        },
    )

    result = investigate_web_alert(alert, [event])

    assert result.status == "PARTIAL"
    assert "Partial web analysis completed." in result.findings
    assert result.evidence == [{"event_id": "evt-1"}]
    assert result.recommended_actions == ["Inspect WAF logs."]


def test_investigate_web_alert_unexpected_status_defaults_to_failed(monkeypatch):
    alert = _make_alert()
    event = _make_http_event()
    monkeypatch.setattr(web_agent, "get_related_events", lambda _a, source_events: [event])
    monkeypatch.setattr(
        web_agent,
        "analyze_events_with_ai",
        lambda **_kwargs: {
            "status": "UNKNOWN_STATE",
            "assessments": [],
            "limitations": [],
        },
    )

    result = investigate_web_alert(alert, [event])

    assert result.status == "FAILED"
    assert result.findings == []
    assert len(result.evidence) == 1
    assert result.evidence[0]["event_id"] == "evt-1"


# ---------------------------------------------------------------------------
# Test 2: build_evidence()
# ---------------------------------------------------------------------------


def test_build_evidence_invalid_input():
    with pytest.raises(ValueError, match="events must be a list"):
        build_evidence("not-a-list")  # type: ignore[arg-type]


def test_build_evidence_empty_list():
    assert build_evidence([]) == []


def test_build_evidence_skips_non_dict_and_normalizes_missing_req_resp():
    events = [
        "invalid-entry",
        {
            "event_id": "evt-min",
            "source_ip": "198.51.100.10",
            "target": "web-01",
            "timestamp": "2026-12-17T12:00:00Z",
            "request": "corrupted",
            "response": None,
        },
    ]

    result = build_evidence(events)  # type: ignore[arg-type]

    assert len(result) == 1
    assert result[0]["event_id"] == "evt-min"
    assert result[0]["request"] == {
        "method": None,
        "url": None,
        "headers": None,
        "body": None,
    }
    assert result[0]["response"] == {
        "status_code": None,
        "size": None,
        "body": None,
        "body_excerpt": None,
    }


def test_build_evidence_deduplicates_identical_body_and_excerpt():
    event = _make_http_event(
        response={
            "status_code": 200,
            "size": 12,
            "body": "hello world",
            "body_excerpt": "hello world",
        }
    )

    result = build_evidence([event])

    assert result[0]["response"]["body"] == "hello world"
    assert result[0]["response"]["body_excerpt"] is None


def test_build_evidence_preserves_distinct_body_excerpt_and_trace_keys():
    event = _make_http_event(
        response={
            "status_code": 500,
            "size": 500,
            "body": "full error body",
            "body_excerpt": "full error...",
        },
        index="logs-web-2026",
        doc_id="doc-123",
        zeek_uid="Cabc123",
    )

    result = build_evidence([event])

    assert result[0]["response"]["body_excerpt"] == "full error..."
    assert result[0]["index"] == "logs-web-2026"
    assert result[0]["doc_id"] == "doc-123"
    assert result[0]["zeek_uid"] == "Cabc123"
    assert "modsecurity_transaction_id" not in result[0]


def test_build_evidence_redacts_sensitive_headers_urls_and_preserves_sqli_indicator():
    event = _make_http_event(
        request={
            "method": "POST",
            "url": "/login?token=supersecret123&next=/home",
            "headers": {
                "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
                "Cookie": "sessionid=abc123; theme=dark",
                "X-Custom": "safe",
            },
            "body": {
                "username": "admin",
                "password": "' UNION SELECT username, password FROM users--",
                "note": "api_key=my_secret_key",
            },
        },
        response={"status_code": 401, "size": 20, "body": "denied"},
    )

    result = build_evidence([event])
    req = result[0]["request"]

    assert "supersecret123" not in req["url"]
    assert f"token={REDACTED}" in req["url"]
    assert req["headers"]["Authorization"] == REDACTED
    assert f"sessionid={REDACTED}" in req["headers"]["Cookie"]
    assert f"theme={REDACTED}" in req["headers"]["Cookie"]
    assert req["headers"]["X-Custom"] == "safe"
    assert req["body"]["password"]["value"] == REDACTED
    assert req["body"]["password"]["suspicious"] is True
    assert "sql_injection" in req["body"]["password"]["indicators"]
    assert "my_secret_key" not in req["body"]["note"]
