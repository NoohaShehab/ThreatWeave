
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
            "body": "username=mariam&password=secret123",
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


# New tests for suspicious values inside sensitive fields.


def test_preserves_sql_injection_indicator_without_exposing_password():
    payload = "' OR '1'='1' --"

    events = [{
        "request": {
            "body": {
                "password": payload,
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]["password"]

    assert result["value"] == "[REDACTED]"
    assert result["suspicious"] is True
    assert "sql_injection" in result["indicators"]
    assert result["original_length"] == len(payload)

    assert payload not in str(result)


def test_preserves_union_select_indicator_without_exposing_secret():
    payload = "' UNION SELECT username,password FROM users"

    events = [{
        "request": {
            "body": {
                "client_secret": payload,
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]["client_secret"]

    assert result["value"] == "[REDACTED]"
    assert result["suspicious"] is True
    assert "sql_injection" in result["indicators"]
    assert payload not in str(result)


def test_preserves_command_injection_indicator_without_exposing_token():
    payload = "abc123; whoami"

    events = [{
        "request": {
            "body": {
                "access_token": payload,
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]["access_token"]

    assert result["value"] == "[REDACTED]"
    assert result["suspicious"] is True
    assert "command_injection" in result["indicators"]
    assert payload not in str(result)


def test_benign_sensitive_value_is_fully_redacted():
    events = [{
        "request": {
            "body": {
                "password": "MyStrongPassword123!",
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]["password"]

    assert result == "[REDACTED]"
    assert "MyStrongPassword123!" not in str(result)


def test_normal_sql_payload_is_preserved_in_non_sensitive_body():
    payload = "SELECT * FROM users WHERE id=1"

    events = [{
        "request": {
            "body": {
                "query": payload,
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]

    assert result["query"] == payload


def test_normal_command_payload_is_preserved_in_non_sensitive_body():
    payload = "; whoami"

    events = [{
        "request": {
            "body": {
                "command": payload,
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]

    assert result["command"] == payload


def test_sensitive_suspicious_metadata_does_not_contain_original_value():
    payload = "secret-value; whoami"

    events = [{
        "request": {
            "body": {
                "session_token": payload,
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]["session_token"]

    assert payload not in str(result)
    assert "secret-value" not in str(result)
    assert result["value"] == "[REDACTED]"
    assert result["suspicious"] is True


def test_nested_sensitive_values_are_redacted():
    events = [{
        "request": {
            "body": {
                "user": {
                    "credentials": {
                        "password": "secret123",
                    },
                },
            },
        },
    }]

    result = build_evidence(events)[0]["request"]["body"]

    assert result["user"]["credentials"] == "[REDACTED]"
    assert "secret123" not in str(result)


# ---------------------------------------------------------
# Response body preservation & deduplication tests
# ---------------------------------------------------------

def test_preserves_response_body_when_body_only_provided():
    events = [{
        "response": {
            "status_code": 200,
            "body": "<html><body>Hello World</body></html>",
        },
    }]

    resp = build_evidence(events)[0]["response"]
    assert resp["body"] == "<html><body>Hello World</body></html>"
    assert resp["body_excerpt"] is None


def test_preserves_response_body_excerpt_when_excerpt_only_provided():
    events = [{
        "response": {
            "status_code": 200,
            "body_excerpt": "Hello excerpt",
        },
    }]

    resp = build_evidence(events)[0]["response"]
    assert resp["body"] is None
    assert resp["body_excerpt"] == "Hello excerpt"


def test_deduplicates_identical_response_body_and_excerpt():
    events = [{
        "response": {
            "status_code": 200,
            "body": "Identical content",
            "body_excerpt": "Identical content",
        },
    }]

    resp = build_evidence(events)[0]["response"]
    assert resp["body"] == "Identical content"
    assert resp["body_excerpt"] is None


def test_preserves_both_response_body_and_excerpt_when_different():
    events = [{
        "response": {
            "status_code": 200,
            "body": "Full body with lots of text",
            "body_excerpt": "Full body excerpt",
        },
    }]

    resp = build_evidence(events)[0]["response"]
    assert resp["body"] == "Full body with lots of text"
    assert resp["body_excerpt"] == "Full body excerpt"


def test_handles_missing_null_and_malformed_response_body():
    events = [
        {"response": None},
        {"response": {}},
        {"response": {"body": None, "body_excerpt": None}},
        {"response": {"body": 12345, "body_excerpt": ["list", "of", "items"]}},
        {"response": "not a dict"},
    ]

    result = build_evidence(events)
    assert len(result) == 5
    assert result[0]["response"]["body"] is None
    assert result[1]["response"]["body"] is None
    assert result[2]["response"]["body"] is None
    assert result[3]["response"]["body"] == 12345
    assert result[3]["response"]["body_excerpt"] == ["list", "of", "items"]
    assert result[4]["response"]["body"] is None


def test_redacts_embedded_secrets_in_response_body():
    events = [
        {
            "response": {
                "body": {
                    "token": "sensitive_token_123",
                    "password": "secret_password_456",
                    "safe_field": "visible_text",
                },
            },
        },
        {
            "response": {
                "body": "Response containing Bearer super_secret_token and password=hidden_pwd",
            },
        },
    ]

    result = build_evidence(events)

    # Dict body redaction
    body_dict = result[0]["response"]["body"]
    assert body_dict["token"] == "[REDACTED]"
    assert body_dict["password"] == "[REDACTED]"
    assert body_dict["safe_field"] == "visible_text"
    assert "sensitive_token_123" not in str(result[0])
    assert "secret_password_456" not in str(result[0])

    # Text body redaction
    body_text = result[1]["response"]["body"]
    assert "super_secret_token" not in body_text
    assert "hidden_pwd" not in body_text
    assert "Bearer [REDACTED]" in body_text
    assert "password=[REDACTED]" in body_text


def test_does_not_mutate_original_response_object():
    original_body = {
        "token": "secret_abc",
        "nested": {"key": "value"},
    }
    original_event = {
        "response": {
            "status_code": 200,
            "body": original_body,
            "body_excerpt": "snippet",
        },
    }

    build_evidence([original_event])

    assert original_event["response"]["body"]["token"] == "secret_abc"
    assert original_event["response"]["body"]["nested"]["key"] == "value"
    assert original_event["response"]["body_excerpt"] == "snippet"
