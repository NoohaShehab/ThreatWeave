
import pytest

from app.modules.agents.web.services.evidence import build_evidence


def test_redacts_sensitive_headers():
    events = [{
        "event_id": "TEST-001",
        "request": {
            "method": "GET",
            "headers": {
                "Authorization": "Bearer secret-token",
                "Cookie": "session_id=abc123; theme=dark",
                "User-Agent": "Mozilla/5.0",
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["headers"]

    assert result["Authorization"] == "[REDACTED]"
    assert result["Cookie"] == (
        "session_id=[REDACTED]; theme=[REDACTED]"
    )
    assert result["User-Agent"] == "Mozilla/5.0"


def test_redacts_sensitive_url_parameters():
    events = [{
        "request": {
            "url": (
                "/login?token=abc123&username=mariam"
                "&api_key=secret456"
            ),
        },
    }]

    result = build_evidence(events)[0]["request"]["url"]

    assert "abc123" not in result
    assert "secret456" not in result
    assert "username=mariam" in result
    assert "token=[REDACTED]" in result
    assert "api_key=[REDACTED]" in result


def test_redacts_sensitive_body_fields():
    events = [{
        "request": {
            "body": {
                "username": "mariam",
                "password": "secret123",
                "profile": {
                    "access_token": "token123",
                },
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]

    assert result["username"] == "mariam"
    assert result["password"] == "[REDACTED]"
    assert result["profile"]["access_token"] == "[REDACTED]"


def test_redacts_secrets_inside_text_body():
    events = [{
        "request": {
            "body": (
                "username=mariam&password=secret123"
            ),
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]

    assert "secret123" not in result
    assert "username=mariam" in result


def test_redacts_sensitive_response_fields():
    events = [{
        "response": {
            "status_code": 200,
            "body_excerpt": {
                "session_id": "session123",
                "message": "Login successful",
            },
        },
    }]

    result = build_evidence(events)[0]["response"]["body_excerpt"]

    assert result["session_id"] == "[REDACTED]"
    assert result["message"] == "Login successful"


def test_does_not_modify_original_event():
    events = [{
        "request": {
            "headers": {
                "Authorization": "Bearer original-token",
            },
        },
    }]

    build_evidence(events)

    assert (
        events[0]["request"]["headers"]["Authorization"]
        == "Bearer original-token"
    )


def test_invalid_input():
    with pytest.raises(ValueError):
        build_evidence("invalid")
