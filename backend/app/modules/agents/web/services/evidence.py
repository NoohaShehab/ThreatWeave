import re
from typing import Any
from urllib.parse import unquote

REDACTED = "[REDACTED]"
SENSITIVE_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "secret",
    "client_secret",
    "session",
    "session_id",
    "sessionid",
    "credential",
    "credentials",
}
SENSITIVE_TEXT_PATTERN = re.compile(
    r"""(?ix)
    (
        ["']?
        (?:password|passwd|pwd|access_token|refresh_token|
        api_key|apikey|client_secret|secret|session_id|sessionid|
        token)
        ["']?
        \s*[:=]\s*
    )
    (
        "[^"]*"|'[^']*'|[^&\s,;}"']+
    )
    """
)
BEARER_PATTERN = re.compile(
    r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+"
)
URL_SECRET_PATTERN = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|api_key|apikey|"
    r"password|secret|session_id|sessionid)=)[^&#\s]*"
)


def _is_sensitive_key(key: Any) -> bool:
    """Check whether a field name refers to sensitive information."""
    if not isinstance(key, str):
        return False
    normalized = key.lower().replace("-", "_").strip()
    if normalized in SENSITIVE_KEYS:
        return True
    return any(
        normalized.endswith("_" + sensitive_key)
        for sensitive_key in SENSITIVE_KEYS
    )


def _redact_cookie(value: str) -> str:
    """Hide cookie values while preserving cookie names."""
    parts = []
    for item in value.split(";"):
        name, separator, cookie_value = item.strip().partition("=")
        if not separator:
            parts.append(item.strip())
            continue
        parts.append(f"{name}={REDACTED}")
    return "; ".join(parts)


def _redact_text(value: str) -> str:
    """Redact secrets embedded in URLs or free-text values."""
    value = BEARER_PATTERN.sub(
        lambda match: match.group(1) + REDACTED,
        value,
    )
    value = URL_SECRET_PATTERN.sub(
        lambda match: match.group(1) + REDACTED,
        value,
    )
    value = SENSITIVE_TEXT_PATTERN.sub(
        lambda match: match.group(1) + REDACTED,
        value,
    )
    return value


def _redact_value(value: Any, key: Any = None) -> Any:
    """Recursively redact sensitive values in nested data."""
    if _is_sensitive_key(key):
        if isinstance(value, str) and key.lower() in {
            "cookie",
            "set-cookie",
        }:
            return _redact_cookie(value)
        return REDACTED
    if isinstance(value, dict):
        return {
            item_key: _redact_value(item_value, item_key)
            for item_key, item_value in value.items()
        }
    if isinstance(value, list):
        return [
            _redact_value(item)
            for item in value
        ]
    if isinstance(value, tuple):
        return tuple(
            _redact_value(item)
            for item in value
        )
    if isinstance(value, str):
        return _redact_text(value)

    return value


def build_evidence(events: list[dict]) -> list[dict[str, Any]]:
    """Normalize HTTP events and redact sensitive information."""
    if not isinstance(events, list):
        raise ValueError("events must be a list.")
    evidence = []
    for event in events:
        if not isinstance(event, dict):
            continue
        request = event.get("request")
        response = event.get("response")
        if not isinstance(request, dict):
            request = {}
        if not isinstance(response, dict):
            response = {}
        evidence_item = {
            "event_id": event.get("event_id"),
            "source_ip": event.get("source_ip"),
            "target": event.get("target"),
            "timestamp": event.get("timestamp"),
            "request": {
                "method": request.get("method"),
                "url": request.get("url"),
                "headers": request.get("headers"),
                "body": request.get("body"),
            },
            "response": {
                "status_code": response.get("status_code"),
                "size": response.get("size"),
                "body_excerpt": response.get("body_excerpt"),
            },
        }

        evidence.append(_redact_value(evidence_item))
    return evidence
