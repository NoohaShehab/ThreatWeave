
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

SENSITIVE_KEY_NAMES = {
    item.replace("-", "_")
    for item in SENSITIVE_KEYS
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

# These patterns identify suspicious attack indicators.
# They do NOT confirm that an attack succeeded.
SUSPICIOUS_VALUE_PATTERNS = {
    "sql_injection": (
        re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b"),
        re.compile(r"(?i)\b(?:or|and)\s+['\"]?\w+['\"]?\s*="),
        re.compile(r"(?i)\b(?:sleep|benchmark)\s*\("),
        re.compile(r"(?i)(?:--|#)\s*$"),
        re.compile(
            r"(?i)['\"]\s*;\s*(?:select|insert|update|delete|drop)\b"
        ),
        re.compile(r"(?i)\b(?:information_schema|xp_cmdshell)\b"),
    ),

    "xss": (
        re.compile(r"(?i)<\s*script\b"),
        re.compile(r"(?i)javascript\s*:"),
        re.compile(r"(?i)\bon\w+\s*=\s*['\"]?"),
        re.compile(r"(?i)<\s*(?:iframe|svg|img)\b"),
        re.compile(r"(?i)document\s*\.\s*cookie"),
        re.compile(r"(?i)\b(?:alert|prompt|confirm)\s*\("),
    ),

    "path_traversal": (
        re.compile(r"(?i)(?:\.\./|\.\.\\){1,}"),
        re.compile(r"(?i)(?:%2e%2e)(?:%2f|%5c)"),
        re.compile(r"(?i)(?:%252e%252e)(?:%252f|%255c)"),
        re.compile(r"(?i)(?:\.\.%2f|\.\.%5c)"),
    ),

    "lfi": (
        re.compile(
            r"(?i)(?:/etc/passwd|/etc/shadow|/proc/self/environ)"
        ),
        re.compile(r"(?i)\bphp://(?:filter|input|expect)"),
        re.compile(r"(?i)\bfile://"),
        re.compile(r"(?i)\b(?:include|require)(?:_once)?\s*\("),
    ),

    "command_injection": (
        re.compile(
            r"(?i)(?:;|&&|\|\|)\s*(?:whoami|id|uname|cat|"
            r"curl|wget|nc|netcat|bash|sh|powershell|cmd)\b"
        ),
        re.compile(r"(?i)\b(?:bash|sh|powershell|cmd)\s+-c\b"),
        re.compile(
            r"(?i)(?:\||;)\s*(?:whoami|id|uname|cat|curl|wget)\b"
        ),
        re.compile(r"(?i)\$\([^)]*\)"),
        re.compile(r"(?i)`[^`]+`"),
    ),

    "ssti": (
        re.compile(r"\{\{.*?\}\}"),
        re.compile(r"\$\{.*?\}"),
        re.compile(r"<%.*?%>"),
        re.compile(r"(?i)\b(?:__class__|__mro__|__subclasses__)\b"),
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

    if normalized in SENSITIVE_KEY_NAMES:
        return True

    return any(
        normalized.endswith("_" + item)
        for item in SENSITIVE_KEY_NAMES
    )


def _get_suspicious_indicators(value: str) -> list[str]:
    """
    Return attack indicator names found in a value.

    This function only identifies patterns.
    It does not classify or confirm attacks.
    """
    indicators = []

    for category, patterns in SUSPICIOUS_VALUE_PATTERNS.items():
        if any(pattern.search(value) for pattern in patterns):
            indicators.append(category)

    return indicators


def _redact_sensitive_value(value: Any) -> Any:
    """
    Redact sensitive values while preserving suspicious indicators.

    Credentials are never exposed, even when their values
    contain recognizable attack patterns.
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
    """
    Redact credentials embedded in URLs or free-text values.

    Attack payloads are preserved unless they contain actual
    sensitive credentials.
    """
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

        # Avoid duplicating identical content.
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

        # Preserve Elasticsearch traceability / ECS metadata when present
        # (absent on flat dummy events, keeping their format unchanged).
        for trace_key in (
            "index",
            "doc_id",
            "destination_ip",
            "target_ip",
            "target_asset",
            "url_domain",
            "target_domain",
            "log_source",
            "event_dataset",
            "modsecurity_transaction_id",
            "zeek_uid",
        ):
            if event.get(trace_key) is not None:
                evidence_item[trace_key] = event.get(trace_key)

        evidence.append(_redact_value(evidence_item))

    return evidence
