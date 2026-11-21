
import re
from urllib.parse import unquote

from app.modules.agents.web.services.confidence import EvidenceStrength
from app.modules.agents.web.services.ai_analyzer import (
    analyze_events_with_ai,
)


SQLI_PATTERNS = {
    "UNION_SELECT": r"\bunion\s+(?:all\s+)?select\b",
    "BOOLEAN_INJECTION": r"""['"]\s*(?:or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+""",
    "NUMERIC_TAUTOLOGY": r"\b(?:or|and)\s+\d+\s*=\s*\d+",
    "TIME_BASED_INJECTION": r"\b(?:sleep|benchmark|pg_sleep)\s*\(",
    "STACKED_QUERY": r";\s*(?:drop|delete|update|insert|alter)\b",
    "SQL_ERROR_FUNCTION": r"\b(?:extractvalue|updatexml)\s*\(",}

SQL_ERROR_PATTERNS = [
    r"sql syntax",
    r"database query error",
    r"mysql.*error",
    r"sqlite.*error",
    r"postgresql.*error",
    r"unterminated quoted string",
]

SQL_TOOL_PATTERN = re.compile(r"\bsqlmap\b", re.IGNORECASE)


def _extract_text(value) -> str:
    """Convert nested request/response values into searchable text."""

    if isinstance(value, str):
        return value

    if isinstance(value, dict):
        return " ".join(
            _extract_text(item) for item in value.values()
        )

    if isinstance(value, (list, tuple)):
        return " ".join(_extract_text(item) for item in value)

    return ""


def _decode_text(value: str) -> str:
    """Decode URL-encoded text for payload inspection."""

    decoded = value

    for _ in range(2):
        new_value = unquote(decoded)

        if new_value == decoded:
            break

        decoded = new_value

    return decoded.lower()


def analyze_sqli(events: list[dict]) -> dict:
    """Detect SQL injection using rules first, then AI."""

    if not isinstance(events, list):
        raise ValueError("events must be a list.")

    rule_matched_indices = set()
    event_indicators = {}
    evidence_by_index = {}

    # Step 1: Run rule-based detection.
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            continue

        request = event.get("request")
        response = event.get("response")

        if not isinstance(request, dict):
            request = {}

        if not isinstance(response, dict):
            response = {}

        request_text = _decode_text(
            _extract_text({
                "url": request.get("url"),
                "body": request.get("body"),
                "headers": request.get("headers"),
            })
        )

        response_text = _decode_text(
            _extract_text(response.get("body_excerpt"))
        )

        matched_patterns = [
            name
            for name, pattern in SQLI_PATTERNS.items()
            if re.search(pattern, request_text, re.IGNORECASE)
        ]

        sql_tool_detected = bool(
            SQL_TOOL_PATTERN.search(request_text)
        )

        sql_error_detected = any(
            re.search(pattern, response_text, re.IGNORECASE)
            for pattern in SQL_ERROR_PATTERNS
        )

        if not matched_patterns and not sql_tool_detected:
            continue

        rule_matched_indices.add(index)

        evidence_by_index[index] = (
            EvidenceStrength.STRONG
            if matched_patterns
            else EvidenceStrength.WEAK
        )

        indicators = {
            "payload_patterns": matched_patterns,
            "sql_tool_detected": sql_tool_detected,
            "sql_error_detected": sql_error_detected,
        }

        event_id = event.get("event_id")

        if isinstance(event_id, str) and event_id:
            event_indicators[event_id] = indicators

    # Step 2: Send only unmatched events to AI.
    unmatched_events = [
        event
        for index, event in enumerate(events)
        if isinstance(event, dict)
        and index not in rule_matched_indices
    ]

    ai_result = {
        "status": "SKIPPED",
        "assessments": [],
        "matched_event_indices": [],
        "limitations": [],
    }

    if unmatched_events:
        try:
            ai_result = analyze_events_with_ai(
                attack_type="SQL_INJECTION",
                events=unmatched_events,
           )

            ai_result = _validate_ai_result(
                 ai_result,
                 len(unmatched_events),
    )
        except Exception:
            # Preserve rule-based findings if AI fails.
            ai_result = {
                "status": "FAILED",
                "assessments": [],
                "matched_event_indices": [],
                "limitations": [],
            }

    # Step 3: Map AI results back to original event indices.
    unmatched_original_indices = [
        index
        for index, event in enumerate(events)
        if isinstance(event, dict)
        and index not in rule_matched_indices
    ]

    ai_matched_original_indices = set()

    for local_index in ai_result["matched_event_indices"]:
        if (
            isinstance(local_index, int)
            and 0 <= local_index < len(unmatched_original_indices)
        ):
            original_index = unmatched_original_indices[local_index]
            ai_matched_original_indices.add(original_index)

    # Step 4: Attach AI assessments to their original events.
    for assessment in ai_result["assessments"]:
        reference = assessment["event_reference"]
        local_index = int(reference.split("-")[1])

        if not 0 <= local_index < len(unmatched_original_indices):
            continue

        original_index = unmatched_original_indices[local_index]
        event = events[original_index]
        event_id = event.get("event_id")

        if isinstance(event_id, str) and event_id:
            event_indicators[event_id] = {
                "ai_verdict": assessment["verdict"],
                "ai_indicators": assessment["indicators"],
                "ai_reasoning": assessment["reasoning"],
            }

    # AI-only detections receive weak evidence strength.
    for index in ai_matched_original_indices:
        evidence_by_index[index] = EvidenceStrength.WEAK

    # Step 5: Combine rule and AI detections.
    all_matched_indices = (
        rule_matched_indices | ai_matched_original_indices
    )

    matched_events = [
        events[index]
        for index in sorted(all_matched_indices)
    ]

    evidence_strengths = [
        evidence_by_index[index]
        for index in sorted(all_matched_indices)
    ]

    findings = []

    if rule_matched_indices or ai_matched_original_indices:
        findings.append("SQL_INJECTION_ATTEMPT")

    if not matched_events:
        verdict = "NO_INDICATORS"
    elif rule_matched_indices:
        verdict = "ATTEMPT_DETECTED"
    else:
        verdict = "AI_SUSPICION"

    return {
        "events": matched_events,
        "findings": findings,
        "evidence_strengths": evidence_strengths,
        "recommended_actions": [],
        "details": {
            "attack_type": "SQL_INJECTION",
            "verdict": verdict,
            "rule_matched_event_count": len(rule_matched_indices),
            "ai_analyzed_event_count": len(unmatched_events),
            "ai_matched_event_count": len(ai_matched_original_indices),
            "event_indicators": event_indicators,
            "ai_analysis": ai_result,
            "successful_exploitation_confirmed": False,
        },
    }



def _validate_ai_result(ai_result: dict, event_count: int) -> dict:
    """Validate AI output before using it in SQLi detection."""

    if not isinstance(ai_result, dict):
        raise ValueError("AI result must be a dictionary.")

    if ai_result.get("status") != "COMPLETED":
        raise ValueError("Invalid AI analysis status.")

    assessments = ai_result.get("assessments")
    matched_indices = ai_result.get("matched_event_indices")
    limitations = ai_result.get("limitations")

    if not isinstance(assessments, list):
        raise ValueError("AI assessments must be a list.")

    if not isinstance(matched_indices, list):
        raise ValueError("AI matched indices must be a list.")

    if not isinstance(limitations, list) or not all(
        isinstance(item, str) for item in limitations
    ):
        raise ValueError("Invalid AI limitations.")

    allowed_verdicts = {"suspicious", "benign", "inconclusive"}
    seen_references = set()
    expected_matched_indices = []

    for assessment in assessments:
        if not isinstance(assessment, dict):
            raise ValueError("Invalid AI assessment.")

        reference = assessment.get("event_reference")
        verdict = assessment.get("verdict")
        indicators = assessment.get("indicators")
        reasoning = assessment.get("reasoning")

        if not isinstance(reference, str):
            raise ValueError("Invalid event reference.")

        match = re.fullmatch(r"event-(\d+)", reference)

        if not match:
            raise ValueError("Malformed event reference.")

        local_index = int(match.group(1))

        if not 0 <= local_index < event_count:
            raise ValueError("Unknown event reference.")

        if reference in seen_references:
            raise ValueError("Duplicate event reference.")

        if verdict not in allowed_verdicts:
            raise ValueError("Invalid AI verdict.")

        if not isinstance(indicators, list) or not all(
            isinstance(item, str) for item in indicators
        ):
            raise ValueError("Invalid AI indicators.")

        if not isinstance(reasoning, str):
            raise ValueError("Invalid AI reasoning.")

        seen_references.add(reference)

        if verdict == "suspicious":
            expected_matched_indices.append(local_index)

    if not all(type(index) is int for index in matched_indices):
        raise ValueError("Invalid matched event indices.")

    if matched_indices != expected_matched_indices:
        raise ValueError("AI matched indices do not match assessments.")

    return ai_result
