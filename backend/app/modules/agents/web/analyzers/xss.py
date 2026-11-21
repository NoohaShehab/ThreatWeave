
import re
from html import unescape
from urllib.parse import unquote

from app.modules.agents.web.services.confidence import EvidenceStrength
from app.modules.agents.web.services.ai_analyzer import analyze_events_with_ai


XSS_PATTERNS = {
    "SCRIPT_TAG": r"<\s*script\b",
    "JAVASCRIPT_PROTOCOL": r"javascript\s*:",
    "HTML_EVENT_HANDLER": (
        r"\bon(?:error|load|click|mouseover|focus|"
        r"submit|animationstart)\s*="
    ),
    "IFRAME_TAG": r"<\s*iframe\b",
    "SVG_SCRIPT": r"<\s*svg\b[^>]*\bon\w+\s*=",
    "HTML_INJECTION": r"<\s*(?:img|object|embed)\b",
}

XSS_PAYLOAD_PATTERNS = [
    r"<\s*script\b[^>]*>.*?</\s*script\s*>",
    r"<\s*svg\b[^>]*>.*?</\s*svg\s*>",
    r"<\s*(?:iframe|img|object|embed)\b[^>]*>",
    (
        r"\bon(?:error|load|click|mouseover|focus|"
        r"submit|animationstart)\s*=\s*"
        r"""(?:"[^"]*"|'[^']*'|[^\s>]+)"""
    ),
    r"""javascript\s*:[^\s"'<>]+""",
]


def _extract_text(value) -> str:
    if isinstance(value, str):
        return value

    if isinstance(value, dict):
        return " ".join(_extract_text(item) for item in value.values())

    if isinstance(value, (list, tuple)):
        return " ".join(_extract_text(item) for item in value)

    return ""



def _decode_text(value: str, decode_html_entities: bool = True) -> str:
    decoded = value

    for _ in range(3):
        previous = decoded
        decoded = unquote(decoded)

        if decode_html_entities:
            decoded = unescape(decoded)

        if decoded == previous:
            break

    return decoded



def _find_xss_patterns(text: str) -> list[str]:
    return [
        name
        for name, pattern in XSS_PATTERNS.items()
        if re.search(pattern, text, re.IGNORECASE)
    ]


def _extract_xss_payloads(text: str) -> list[str]:
    payloads = []

    for pattern in XSS_PAYLOAD_PATTERNS:
        matches = re.findall(
            pattern,
            text,
            re.IGNORECASE | re.DOTALL,
        )
        payloads.extend(matches)

    return list(dict.fromkeys(payloads))



def _check_reflection(
    request_payloads: list[str],
    response_text: str,
) -> tuple[bool, bool]:
    normalized_response = response_text.casefold()
    raw_reflected = False
    encoded_reflected = False

    for payload in request_payloads:
        if not payload.strip():
            continue

        decoded_payload = _decode_text(
            payload,
            decode_html_entities=False,
        ).casefold()

        encoded_payload = (
            decoded_payload
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

        if decoded_payload in normalized_response:
            raw_reflected = True
        elif encoded_payload in normalized_response:
            encoded_reflected = True

    return raw_reflected, encoded_reflected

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

    # Every submitted event must have exactly one assessment.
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


def analyze_xss(events: list[dict]) -> dict:
    """Run XSS rules first, then AI on unmatched events."""

    if not isinstance(events, list):
        raise ValueError("events must be a list.")

    matched_events = []
    event_indicators = {}
    evidence_strengths = []

    unmatched_events = []
    unmatched_original_indices = []

    rule_match_found = False
    reflected_match_found = False
    ai_match_found = False

    # Rule-based analysis.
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
               _extract_text(response.get("body_excerpt")),
               decode_html_entities=False,
        )
        request_patterns = _find_xss_patterns(request_text)

        if not request_patterns:
            unmatched_events.append(event)
            unmatched_original_indices.append(original_index)
            continue

        rule_match_found = True

        response_patterns = _find_xss_patterns(response_text)
        request_payloads = _extract_xss_payloads(request_text)

        reflected, encoded_reflected = _check_reflection(
               request_payloads,
               response_text,
)
        if reflected:
              reflected_match_found = True
              
              
        matched_events.append(event)

        indicators = {
           "detection_source": "RULE",
           "request_patterns": request_patterns,
           "response_patterns": response_patterns,
           "payload_reflected": reflected,
           "payload_encoded_reflection": encoded_reflected,
           "execution_confirmed": False,
      }

        event_id = event.get("event_id")
        indicator_key = (
            event_id
            if isinstance(event_id, str) and event_id
            else f"event-index-{original_index}"
        )

        event_indicators[indicator_key] = indicators

        evidence_strengths.append(
             EvidenceStrength.STRONG
             if reflected
             else EvidenceStrength.WEAK
)

    ai_analysis = {
        "status": "SKIPPED",
        "assessments": [],
        "matched_event_indices": [],
        "limitations": [],
    }

    # AI analyzes only unmatched events.
    if unmatched_events:
        try:
            ai_result = analyze_events_with_ai(
                attack_type="XSS",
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
                    "payload_reflected": False,
                    "execution_confirmed": False,
                }

                event_id = event.get("event_id")
                indicator_key = (
                    event_id
                    if isinstance(event_id, str) and event_id
                    else f"event-index-{original_index}"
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

    findings = []

    if reflected_match_found:
         findings.append("XSS_REFLECTED")
    elif rule_match_found:
         findings.append("XSS_ATTEMPT")

    if ai_match_found:
         findings.append("XSS_SUSPICIOUS_PATTERN")
    if reflected_match_found:
        verdict = "REFLECTED"
    elif rule_match_found and ai_match_found:
        verdict = "RULE_AND_AI_DETECTED"
    elif rule_match_found:
        verdict = "ATTEMPT_DETECTED"
    elif ai_match_found:
        verdict = "AI_SUSPICIOUS"
    else:
        verdict = "NO_INDICATORS"

    return {
        "events": matched_events,
        "findings": findings,
        "evidence_strengths": evidence_strengths,
        "recommended_actions": [],
        "details": {
            "attack_type": "XSS",
            "verdict": verdict,
            "event_indicators": event_indicators,
            "execution_confirmed": False,
            "ai_analysis": ai_analysis,
        },
    }
