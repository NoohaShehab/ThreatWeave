
import re
from typing import Any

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

# These patterns are used only to describe suspicious values
# inside sensitive fields. They do NOT classify attacks.
SUSPICIOUS_VALUE_PATTERNS = {
    "sql_injection": (
        re.compile(
            r"(?i)\bunion\s+(?:all\s+)?select\b"
        ),
        re.compile(
            r"(?i)\b(?:or|and)\s+['\"]?\w+['\"]?\s*="
        ),
        re.compile(
            r"(?i)\b(?:sleep|benchmark)\s*\("
        ),
        re.compile(
            r"(?i)(?:--|#)\s*$"
        ),
        re.compile(
            r"(?i)['\"]\s*;\s*(?:select|insert|update|delete|drop)\b"
        ),
    ),
    "command_injection": (
        re.compile(
            r"(?i)(?:;|&&|\|\|)\s*(?:whoami|id|uname|cat|"
            r"curl|wget|nc|netcat|bash|sh|powershell|cmd)\b"
        ),
        re.compile(
            r"(?i)\b(?:bash|sh|powershell|cmd)\s+-c\b"
        ),
        re.compile(
            r"(?i)(?:\||;)\s*(?:whoami|id|uname|cat|curl|wget)\b"
        ),
    ),
}


def _normalize_key(key: Any) -> str:
    """Normalize field names for consistent sensitive-key matching."""
    if not isinstance(key, str):
        return ""
    return key.lower().replace("-", "_").strip()


def _is_sensitive_key(key: Any) -> bool:
    """Check whether a field name refers to sensitive information."""
    normalized = _normalize_key(key)

    if not normalized:
        return False

    if normalized in {
        item.replace("-", "_")
        for item in SENSITIVE_KEYS
    }:
        return True

    return any(
        normalized.endswith("_" + item.replace("-", "_"))
        for item in SENSITIVE_KEYS
    )


def _get_suspicious_indicators(value: str) -> list[str]:
    """
    Return conservative indicator names for suspicious sensitive values.

    The original value is never returned by this function.
    """
    indicators = []

    for category, patterns in SUSPICIOUS_VALUE_PATTERNS.items():
        if any(pattern.search(value) for pattern in patterns):
            indicators.append(category)

    return indicators


def _redact_sensitive_value(value: Any) -> Any:
    """
    Redact a sensitive value without losing safe metadata
    when it contains recognizable suspicious patterns.
    """
    if not isinstance(value, str):
        return REDACTED

    indicators = _get_suspicious_indicators(value)

    if not indicators:
        return REDACTED

    return {
        "value": REDACTED,
        "suspicious": True,
        "indicators": indicators,
        "original_length": len(value),
    }


def _redact_cookie(value: str) -> str:
    """Hide cookie values while preserving cookie names."""
    parts = []

    for item in value.split(";"):
        name, separator, _ = item.strip().partition("=")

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
        normalized_key = _normalize_key(key)

        if normalized_key in {"cookie", "set_cookie"}:
            if isinstance(value, str):
                return _redact_cookie(value)

        return _redact_sensitive_value(value)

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

        resp_body = response.get("body")
        resp_excerpt = response.get("body_excerpt")

        # Avoid duplicating identical content when both fields exist.
        if (
            resp_body is not None
            and resp_excerpt is not None
            and resp_body == resp_excerpt
        ):
            resp_excerpt = None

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
                "body": resp_body,
                "body_excerpt": resp_excerpt,
            },
        }

        evidence.append(_redact_value(evidence_item))

    return evidence
