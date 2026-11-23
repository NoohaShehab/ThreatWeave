
import re
from enum import Enum
from html import unescape
from typing import Any
from urllib.parse import unquote


class EvidenceStrength(str, Enum):
    WEAK = "weak"
    STRONG = "strong"
    CONFIRMED = "confirmed"


CONFIDENCE_SCORES = {
    EvidenceStrength.WEAK: 0.3,
    EvidenceStrength.STRONG: 0.6,
    EvidenceStrength.CONFIRMED: 0.9,
}


SQL_ERROR_PATTERNS = (
    r"database query error",
    r"database syntax error",
    r"sql syntax",
    r"sql error",
    r"mysql_fetch",
    r"mysql_num_rows",
    r"sqlite_error",
    r"postgresql.*error",
    r"ora-\d{4,}",
    r"unterminated quoted string",
    r"syntax error.*near",
    r"near.*syntax error",
)

SQLI_PAYLOAD_PATTERNS = (
    r"\bunion\s+(all\s+)?select\b",
    r"""\b(?:or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+['"]?""",
    r"\bsleep\s*\(",
    r"\bbenchmark\s*\(",
    r"\bwaitfor\s+delay\b",
)

SENSITIVE_FILE_CONTENT_PATTERNS = (
    r"root:x:0:0:",
    r"(?m)^\s*\[boot loader\]\s*$",
    r"(?m)^\s*\[operating systems\]\s*$",
    r"(?m)^\s*\[extensions\]\s*$",
)

TRAVERSAL_PATTERN = re.compile(
    r"(\.\./|\.\.\\|%2e%2e(?:%2f|%5c))",
    re.IGNORECASE,
)


def _normalize(value: Any) -> str:
    """Decode URL and HTML encoding for telemetry inspection."""
    if value is None:
        return ""

    if isinstance(value, (dict, list, tuple)):
        value = str(value)

    text = str(value)

    for _ in range(2):
        decoded = unquote(unescape(text))
        if decoded == text:
            break
        text = decoded

    return text.lower()


def _get_request_text(event: dict[str, Any]) -> str:
    request = event.get("request") or {}

    if not isinstance(request, dict):
        return ""

    return " ".join(
        _normalize(request.get(field))
        for field in ("url", "body")
    )


def _get_response_text(event: dict[str, Any]) -> str:
    response = event.get("response") or {}

    if not isinstance(response, dict):
        return ""

    body = response.get("body")
    body_excerpt = response.get("body_excerpt")

    norm_body = _normalize(body)
    norm_excerpt = _normalize(body_excerpt)

    if norm_body and norm_excerpt:
        if norm_body == norm_excerpt or norm_excerpt in norm_body:
            return norm_body
        if norm_body in norm_excerpt:
            return norm_excerpt
        return f"{norm_body} {norm_excerpt}"

    return norm_body or norm_excerpt


def _matches_any(
    text: str,
    patterns: tuple[str, ...],
) -> bool:
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in patterns
    )


def _is_suspicious_request(text: str) -> bool:
    has_sqli = _matches_any(text, SQLI_PAYLOAD_PATTERNS)

    has_xss = any(
        marker in text
        for marker in (
            "<script",
            "</script",
            "javascript:",
            "onerror=",
            "onload=",
            "onmouseover=",
        )
    )

    has_traversal = bool(TRAVERSAL_PATTERN.search(text))

    return has_sqli or has_xss or has_traversal


def _is_confirmed_file_disclosure(
    request_text: str,
    response_text: str,
) -> bool:
    sensitive_files = (
        "/etc/passwd",
        "boot.ini",
        "win.ini",
    )

    requests_sensitive_file = (
        bool(TRAVERSAL_PATTERN.search(request_text))
        and any(
            filename in request_text
            for filename in sensitive_files
        )
    )

    response_contains_file_content = _matches_any(
        response_text,
        SENSITIVE_FILE_CONTENT_PATTERNS,
    )

    return (
        requests_sensitive_file
        and response_contains_file_content
    )


def _is_strong_sql_injection(
    request_text: str,
    response_text: str,
    status_code: Any,
) -> bool:
    has_sqli_payload = _matches_any(
        request_text,
        SQLI_PAYLOAD_PATTERNS,
    )

    has_database_error = _matches_any(
        response_text,
        SQL_ERROR_PATTERNS,
    )

    # SQL payload and a database-specific error must
    # appear in the same HTTP event.
    # HTTP 500 is supporting telemetry, not a requirement.
    return has_sqli_payload and has_database_error


def _is_reflected_xss(
    request_text: str,
    response_text: str,
) -> bool:
    payload_patterns = (
        r"<script\b[^>]*>.*?</script\s*>",
        r"""on\w+\s*=\s*(?:'[^']*'|"[^"]*")""",
        r"""javascript:[^\s&"']+""",
    )

    for pattern in payload_patterns:
        payloads = re.findall(
            pattern,
            request_text,
            flags=re.IGNORECASE | re.DOTALL,
        )

        for payload in payloads:
            if payload and payload in response_text:
                return True

    return False


def _get_suspicious_events(
    ai_result: dict[str, Any],
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Match suspicious AI assessments to their original events."""

    suspicious_references = {
        assessment.get("event_reference")
        for assessment in ai_result.get("assessments", [])
        if isinstance(assessment, dict)
        and assessment.get("verdict") == "suspicious"
    }

    return [
        event
        for index, event in enumerate(events)
        if f"event-{index}" in suspicious_references
    ]


def evaluate_investigation_strength(
    ai_result: dict[str, Any],
    events: list[dict[str, Any]] | None = None,
) -> list[EvidenceStrength]:
    """
    Evaluate evidence strength using suspicious AI assessments
    and their corresponding original HTTP telemetry.

    AI reasoning is not treated as direct proof.
    """

    if not isinstance(ai_result, dict):
        raise ValueError("ai_result must be a dictionary.")

    if events is not None:
        if not isinstance(events, list):
            raise ValueError("events must be a list.")

        if not all(isinstance(event, dict) for event in events):
            raise ValueError(
                "Every event must be a dictionary."
            )

    if ai_result.get("status") != "COMPLETED":
        return []

    assessments = ai_result.get("assessments", [])

    if not isinstance(assessments, list):
        return []

    suspicious_assessments = [
        assessment
        for assessment in assessments
        if isinstance(assessment, dict)
        and assessment.get("verdict") == "suspicious"
    ]

    if not suspicious_assessments:
        return []

    if not events:
        return [EvidenceStrength.WEAK]

    suspicious_events = _get_suspicious_events(
        ai_result,
        events,
    )

    if not suspicious_events:
        return [EvidenceStrength.WEAK]

    # CONFIRMED: sensitive file requested and actual
    # file contents observed in the corresponding response.
    for event in suspicious_events:
        request_text = _get_request_text(event)
        response_text = _get_response_text(event)

        if _is_confirmed_file_disclosure(
            request_text,
            response_text,
        ):
            return [EvidenceStrength.CONFIRMED]

    # STRONG: SQL payload followed by a database error,
    # or an unescaped XSS payload reflected in the response.
    for event in suspicious_events:
        request_text = _get_request_text(event)
        response_text = _get_response_text(event)

        response = event.get("response") or {}

        status_code = (
            response.get("status_code")
            if isinstance(response, dict)
            else None
        )

        if _is_strong_sql_injection(
            request_text,
            response_text,
            status_code,
        ):
            return [EvidenceStrength.STRONG]

        if _is_reflected_xss(
            request_text,
            response_text,
        ):
            return [EvidenceStrength.STRONG]

    # Suspicious activity without direct exploitation evidence.
    return [EvidenceStrength.WEAK]


def calculate_confidence(
    strengths: list[EvidenceStrength],
) -> float:
    """Return the strongest evidence score without accumulation."""

    if not isinstance(strengths, list):
        raise ValueError("strengths must be a list.")

    if not strengths:
        return 0.0

    if not all(
        isinstance(item, EvidenceStrength)
        for item in strengths
    ):
        raise ValueError("Invalid evidence strength.")

    strongest_evidence = max(
        strengths,
        key=lambda item: CONFIDENCE_SCORES[item],
    )

    return CONFIDENCE_SCORES[strongest_evidence]
