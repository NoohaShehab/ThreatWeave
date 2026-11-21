import pytest
from app.modules.agents.web.services.confidence import EvidenceStrength
from app.modules.agents.web.analyzers.http_behavior import (
    analyze_http_behavior,
)
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS


def test_detects_trace_to_admin():
    result = analyze_http_behavior([DUMMY_HTTP_EVENTS[7]])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]
    assert result["details"]["verdict"] == "SUSPICIOUS_BEHAVIOR_DETECTED"


def test_detects_sensitive_endpoint():
    event = {
        "event_id": "HTTP-TEST-001",
        "request": {
            "method": "GET",
            "url": "/.env",
        },
        "response": {
            "status_code": 200,
        },
    }

    result = analyze_http_behavior([event])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]


def test_normal_request_has_no_indicators():
    result = analyze_http_behavior([DUMMY_HTTP_EVENTS[8]])

    assert result["findings"] == []
    assert result["events"] == []


def test_admin_get_is_weak_evidence():
    event = {
        "event_id": "HTTP-TEST-002",
        "request": {
            "method": "GET",
            "url": "/admin",
        },
        "response": {
            "status_code": 200,
        },
    }

    result = analyze_http_behavior([event])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]
    assert result["evidence_strengths"][0].value == "weak"


def test_empty_events():
    result = analyze_http_behavior([])

    assert result["findings"] == []
    assert result["details"]["verdict"] == "NO_INDICATORS"


def test_invalid_input():
    with pytest.raises(ValueError):
        analyze_http_behavior("invalid")


def test_ignores_malformed_events():
    result = analyze_http_behavior([
        None,
        "invalid",
        {"event_id": "TEST-001"},
    ])

    assert result["events"] == []
    assert result["findings"] == []

def test_detects_git_endpoint():
    event = {
        "event_id": "HTTP-GIT-001",
        "request": {"method": "GET", "url": "/.git/config"},
        "response": {"status_code": 200},
    }

    result = analyze_http_behavior([event])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]
    assert result["details"]["event_indicators"]["HTTP-GIT-001"]["suspicious_endpoints"]


def test_detects_phpinfo_endpoint():
    event = {
        "event_id": "HTTP-PHP-001",
        "request": {"method": "GET", "url": "/phpinfo.php"},
        "response": {"status_code": 200},
    }

    result = analyze_http_behavior([event])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]


def test_detects_blocked_response_indicator():
    event = {
        "event_id": "HTTP-BLOCKED-001",
        "request": {"method": "GET", "url": "/.env"},
        "response": {"status_code": 403},
    }

    result = analyze_http_behavior([event])

    indicators = result["details"]["event_indicators"]["HTTP-BLOCKED-001"]

    assert indicators["blocked_response_indicator"] is True
    assert indicators["exploitation_confirmed"] is False


def test_admin_request_with_200_is_still_weak():
    event = {
        "event_id": "HTTP-ADMIN-001",
        "request": {"method": "GET", "url": "/admin"},
        "response": {"status_code": 200},
    }

    result = analyze_http_behavior([event])

    assert result["evidence_strengths"][0] == EvidenceStrength.WEAK


def test_detects_url_encoded_env_endpoint():
    event = {
        "event_id": "HTTP-ENCODED-ENV-001",
        "request": {
            "method": "GET",
            "url": "/%2eenv",
        },
        "response": {
            "status_code": 200,
        },
    }

    result = analyze_http_behavior([event])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]
    assert result["details"]["event_indicators"][
        "HTTP-ENCODED-ENV-001"
    ]["request_path"] == "/.env"


def test_detects_url_encoded_git_endpoint():
    event = {
        "event_id": "HTTP-ENCODED-GIT-001",
        "request": {
            "method": "GET",
            "url": "/%2e%67it/HEAD",
        },
        "response": {
            "status_code": 200,
        },
    }

    result = analyze_http_behavior([event])

    assert result["findings"] == ["SUSPICIOUS_HTTP_BEHAVIOR"]
    assert result["details"]["event_indicators"][
        "HTTP-ENCODED-GIT-001"
    ]["request_path"] == "/.git/head"
