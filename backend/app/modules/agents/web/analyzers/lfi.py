
import re
from urllib.parse import unquote

from app.modules.agents.web.services.confidence import EvidenceStrength
from app.modules.agents.web.services.ai_analyzer import analyze_events_with_ai


INCLUSION_PARAMETERS = [
    "file",
    "page",
    "template",
    "path",
    "document",
    "include",
    "require",
    "view",
    "module",
    "load",
]

INCLUSION_PARAMETER_PATTERN = re.compile(
    r"(?:^|[?&;\s])(?:"
    + "|".join(INCLUSION_PARAMETERS)
    + r")\s*=\s*([^&#;\"'<>]+)",
    re.IGNORECASE,
)

TRAVERSAL_PATTERN = re.compile(r"\.\.[/\\]", re.IGNORECASE)

LOCAL_FILE_PATTERN = re.compile(
    r"/(?:etc/(?:passwd|shadow|hosts)|proc/self/(?:environ|cmdline))"
    r"|(?:[a-z]:\\windows\\(?:win\.ini|system\.ini))"
    r"|(?:^|[/\\])(?:win\.ini|boot\.ini)(?:$|[?#&])",
    re.IGNORECASE,
)

WRAPPER_PATTERNS = {
    "PHP_FILTER": r"php://filter",
    "PHP_INPUT": r"php://input",
    "DATA_WRAPPER": r"data://",
    "EXPECT_WRAPPER": r"expect://",
    "FILE_WRAPPER": r"file://",
}

SENSITIVE_FILE_INDICATORS = {
    "LINUX_PASSWD": r"root:x:0:0:",
    "LINUX_DAEMON": r"daemon:x:\d+:\d+:",
    "WINDOWS_INI": r"\[extensions\]",
    "WINDOWS_BOOT": r"\[boot loader\]",
}

BLOCKED_STATUS_CODES = {403, 406, 429}


def _decode_text(text: str) -> str:
    decoded = text

    for _ in range(3):
        new_decoded = unquote(decoded)

        if new_decoded == decoded:
            break

        decoded = new_decoded

    return decoded


def _extract_text(value) -> str:
    if isinstance(value, str):
        return value

    if isinstance(value, dict):
        return " ".join(
            _extract_text(item) for item in value.values()
        )

    if isinstance(value, (list, tuple)):
        return " ".join(
            _extract_text(item) for item in value
        )

    return ""


def _find_inclusion_parameters(text: str) -> list[str]:
    return [
        match.group(1)
        for match in INCLUSION_PARAMETER_PATTERN.finditer(text)
    ]


def _find_wrapper_patterns(text: str) -> list[str]:
    return [
        name
        for name, pattern in WRAPPER_PATTERNS.items()
        if re.search(pattern, text, re.IGNORECASE)
    ]


def _find_sensitive_file_indicators(text: str) -> list[str]:
    return [
        name
        for name, pattern in SENSITIVE_FILE_INDICATORS.items()
        if re.search(pattern, text, re.IGNORECASE)
    ]


def _validate_ai_result(result: dict, event_count: int) -> None:
    if not isinstance(result, dict):
        raise ValueError("AI result must be a dictionary.")

    if result.get("status") != "COMPLETED":
        raise ValueError("AI analysis did not complete successfully.")

    assessments = result.get("assessments")
    matched_indices = result.get("matched_event_indices")
    limitations = result.get("limitations")

    if not isinstance(assessments, list):
        raise ValueError("Invalid AI assessments.")

    if not isinstance(matched_indices, list):
        raise ValueError("Invalid AI matched indices.")

    if not isinstance(limitations, list) or not all(
        isinstance(item, str) for item in limitations
    ):
        raise ValueError("Invalid AI limitations.")

    seen_references = set()
    suspicious_indices = []

    for assessment in assessments:
        if not isinstance(assessment, dict):
            raise ValueError("Invalid AI assessment.")

        reference = assessment.get("event_reference")

        if not isinstance(reference, str):
            raise ValueError("Invalid event reference.")

        match = re.fullmatch(r"event-(\d+)", reference)

        if not match:
            raise ValueError("Invalid event reference format.")

        index = int(match.group(1))

        if index < 0 or index >= event_count:
            raise ValueError("AI event reference is out of range.")

        if reference in seen_references:
            raise ValueError("Duplicate AI event reference.")

        seen_references.add(reference)

        if assessment.get("verdict") not in {
            "suspicious",
            "benign",
            "inconclusive",
        }:
            raise ValueError("Invalid AI verdict.")

        indicators = assessment.get("indicators")

        if not isinstance(indicators, list) or not all(
            isinstance(item, str) for item in indicators
        ):
            raise ValueError("Invalid AI indicators.")

        if not isinstance(assessment.get("reasoning"), str):
            raise ValueError("Invalid AI reasoning.")

        if assessment["verdict"] == "suspicious":
            suspicious_indices.append(index)

    if seen_references != {
        f"event-{index}" for index in range(event_count)
    }:
        raise ValueError("AI assessments are incomplete.")

    if not all(
        isinstance(index, int)
        and not isinstance(index, bool)
        and 0 <= index < event_count
        for index in matched_indices
    ):
        raise ValueError("Invalid AI matched event indices.")

    if len(matched_indices) != len(set(matched_indices)):
        raise ValueError("Duplicate AI matched indices.")

    if set(matched_indices) != set(suspicious_indices):
        raise ValueError("AI matched indices do not match assessments.")


def _get_indicator_key(
    event: dict,
    index: int,
    indicators: dict,
) -> str:
    event_id = event.get("event_id")

    if (
        isinstance(event_id, str)
        and event_id
        and event_id not in indicators
    ):
        return event_id

    return f"event-index-{index}"


def analyze_lfi(events: list[dict]) -> dict:
    """Run LFI rules first, then AI on unmatched events."""

    if not isinstance(events, list):
        raise ValueError("events must be a list.")

    matched_events = []
    event_indicators = {}
    evidence_strengths = []

    unmatched_events = []
    unmatched_original_indices = []

    any_success_indicator = False
    any_blocked_indicator = False
    rule_match_found = False
    ai_match_found = False

    # 1. Rule-based detection.
    for original_index, event in enumerate(events):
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

        inclusion_values = _find_inclusion_parameters(request_text)
        wrapper_patterns = _find_wrapper_patterns(request_text)

        suspicious_inclusion_values = [
            value
            for value in inclusion_values
            if (
                TRAVERSAL_PATTERN.search(value)
                or LOCAL_FILE_PATTERN.search(value)
            )
        ]

        if not suspicious_inclusion_values and not wrapper_patterns:
            unmatched_events.append(event)
            unmatched_original_indices.append(original_index)
            continue

        rule_match_found = True

        response_indicators = _find_sensitive_file_indicators(
            response_text
        )

        status_code = response.get("status_code")

        blocked_response_indicator = (
            isinstance(status_code, int)
            and not isinstance(status_code, bool)
            and status_code in BLOCKED_STATUS_CODES
        )

        success_indicator_found = bool(response_indicators)

        if success_indicator_found:
            any_success_indicator = True
        elif blocked_response_indicator:
            any_blocked_indicator = True

        matched_events.append(event)

        indicators = {
            "detection_source": "RULE",
            "inclusion_parameters": inclusion_values,
            "suspicious_inclusion_values": suspicious_inclusion_values,
            "wrapper_patterns": wrapper_patterns,
            "response_indicators": response_indicators,
            "response_status_code": status_code,
            "blocked_response_indicator": blocked_response_indicator,
            "success_indicator_found": success_indicator_found,
            "exploitation_confirmed": False,
        }

        indicator_key = _get_indicator_key(
            event, original_index, event_indicators
        )
        event_indicators[indicator_key] = indicators

        evidence_strengths.append(
            EvidenceStrength.STRONG
            if success_indicator_found
            else EvidenceStrength.WEAK
        )

    # 2. AI analyzes only events not detected by rules.
    ai_analysis = {
        "status": "SKIPPED",
        "assessments": [],
        "matched_event_indices": [],
        "limitations": [],
    }

    if unmatched_events:
        try:
            ai_result = analyze_events_with_ai(
                attack_type="LFI",
                events=unmatched_events,
            )

            _validate_ai_result(ai_result, len(unmatched_events))
            ai_analysis = ai_result

            for assessment in ai_result["assessments"]:
                if assessment["verdict"] != "suspicious":
                    continue

                local_index = int(
                    assessment["event_reference"].split("-")[1]
                )

                original_index = unmatched_original_indices[local_index]
                event = events[original_index]

                ai_match_found = True
                matched_events.append(event)

                indicators = {
                    "detection_source": "AI",
                    "ai_indicators": assessment["indicators"],
                    "ai_reasoning": assessment["reasoning"],
                    "exploitation_confirmed": False,
                }

                indicator_key = _get_indicator_key(
                    event, original_index, event_indicators
                )
                event_indicators[indicator_key] = indicators

                evidence_strengths.append(EvidenceStrength.WEAK)

        except Exception:
            ai_analysis = {
                "status": "FAILED",
                "assessments": [],
                "matched_event_indices": [],
                "limitations": [
                    "AI analysis failed. Rule-based results were preserved."
                ],
            }

    # 3. Combine rule and AI findings.
    findings = []

    if any_success_indicator:
        findings.append("LFI_SUCCESS_INDICATOR")
        verdict = "SUCCESS_INDICATOR"

    elif any_blocked_indicator:
        findings.append("LFI_BLOCKED_INDICATOR")
        verdict = "BLOCKED_RESPONSE_INDICATOR"

    elif rule_match_found:
        findings.append("LFI_ATTEMPT")
        verdict = "ATTEMPT_DETECTED"

    elif ai_match_found:
        verdict = "AI_SUSPICIOUS"

    else:
        verdict = "NO_INDICATORS"

    if ai_match_found:
        findings.append("LFI_SUSPICIOUS_PATTERN")

    return {
        "events": matched_events,
        "findings": findings,
        "evidence_strengths": evidence_strengths,
        "recommended_actions": [],
        "details": {
            "attack_type": "LFI",
            "verdict": verdict,
            "event_indicators": event_indicators,
            "exploitation_confirmed": False,
            "ai_analysis": ai_analysis,
        },
    }
