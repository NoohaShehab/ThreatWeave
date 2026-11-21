import re
from urllib.parse import unquote, urlsplit
from app.modules.agents.web.services.confidence import EvidenceStrength
from app.modules.agents.web.services.ai_analyzer import analyze_events_with_ai


SUSPICIOUS_METHODS = {
    "TRACE",
    "TRACK",
    "DEBUG",
}

SENSITIVE_ENDPOINTS = [
    r"/admin(?:/|$)",
    r"/administrator(?:/|$)",
    r"/\.env(?:$|[/?])",
    r"/\.git(?:/|$)",
    r"/config(?:/|$)",
    r"/phpinfo(?:\.php)?(?:$|[/?])",
]

SUSPICIOUS_STATUS_CODES = {
    400,
    403,
    405,
    406,
    414,
    429,
}

BLOCKED_STATUS_CODES = {
    403,
    405,
    406,
    429,
}


def _extract_path(url: str) -> str:
    try:
        path = urlsplit(url).path
    except ValueError:
        path = url.split("?", 1)[0]

    return unquote(path).lower()


def _find_suspicious_endpoints(path: str) -> list[str]:
    return [
        pattern
        for pattern in SENSITIVE_ENDPOINTS
        if re.search(pattern, path, re.IGNORECASE)
    ]


def _validate_ai_result(result: dict, event_count: int) -> list[int]:
    if not isinstance(result, dict):
        raise ValueError("AI result must be a dictionary.")

    if result.get("status") != "COMPLETED":
        raise ValueError("AI analysis did not complete successfully.")

    assessments = result.get("assessments")
    matched_indices = result.get("matched_event_indices")
    limitations = result.get("limitations")

    if not isinstance(assessments, list):
        raise ValueError("AI assessments must be a list.")

    if not isinstance(matched_indices, list):
        raise ValueError("AI matched_event_indices must be a list.")

    if not isinstance(limitations, list) or not all(
        isinstance(item, str) for item in limitations
    ):
        raise ValueError("AI limitations must be a list of strings.")

    assessed_indices = set()

    for assessment in assessments:
        if not isinstance(assessment, dict):
            raise ValueError("Invalid AI assessment.")

        reference = assessment.get("event_reference")
        verdict = assessment.get("verdict")
        indicators = assessment.get("indicators")
        reasoning = assessment.get("reasoning")

        if not isinstance(reference, str):
            raise ValueError("Invalid AI event reference.")

        match = re.fullmatch(r"event-(\d+)", reference)

        if not match:
            raise ValueError("Invalid AI event reference.")

        index = int(match.group(1))

        if not 0 <= index < event_count:
            raise ValueError("AI event reference is out of range.")

        if index in assessed_indices:
            raise ValueError("Duplicate AI event reference.")

        if verdict not in {"suspicious", "benign", "inconclusive"}:
            raise ValueError("Invalid AI verdict.")

        if not isinstance(indicators, list) or not all(
            isinstance(item, str) for item in indicators
        ):
            raise ValueError("Invalid AI indicators.")

        if not isinstance(reasoning, str):
            raise ValueError("Invalid AI reasoning.")

        assessed_indices.add(index)

    if assessed_indices != set(range(event_count)):
        raise ValueError("AI must assess every submitted event.")

    if not all(
        type(index) is int and 0 <= index < event_count
        for index in matched_indices
    ):
        raise ValueError("Invalid AI matched event index.")

    if len(set(matched_indices)) != len(matched_indices):
        raise ValueError("Duplicate AI matched event index.")

    suspicious_indices = {
        int(assessment["event_reference"].split("-")[1])
        for assessment in assessments
        if assessment["verdict"] == "suspicious"
    }

    if set(matched_indices) != suspicious_indices:
        raise ValueError("AI matched indices do not match assessments.")

    return matched_indices


def analyze_http_behavior(events: list[dict]) -> dict:
    if not isinstance(events, list):
        raise ValueError("events must be a list.")

    matched_events = []
    event_indicators = {}
    evidence_strengths = []
    unmatched_events = []
    unmatched_positions = []

    # First layer: Rule-based detection
    for event_position, event in enumerate(events):
        if not isinstance(event, dict):
            continue

        request = event.get("request")
        response = event.get("response")

        if not isinstance(request, dict):
            request = {}

        if not isinstance(response, dict):
            response = {}

        method = request.get("method")
        if not isinstance(method, str):
            method = ""

        method = method.upper().strip()

        url = request.get("url")
        if not isinstance(url, str):
            url = ""

        path = _extract_path(url)

        suspicious_method = method in SUSPICIOUS_METHODS
        suspicious_endpoints = _find_suspicious_endpoints(path)

        status_code = response.get("status_code")

        if type(status_code) is not int:
            status_code = None

        suspicious_status = (
            status_code in SUSPICIOUS_STATUS_CODES
            if status_code is not None
            else False
        )

        blocked_response_indicator = (
            status_code in BLOCKED_STATUS_CODES
            if status_code is not None
            else False
        )

        if not suspicious_method and not suspicious_endpoints:
            unmatched_events.append(event)
            unmatched_positions.append(event_position)
            continue

        indicators = {
            "http_method": method,
            "suspicious_method": suspicious_method,
            "request_path": path,
            "suspicious_endpoints": suspicious_endpoints,
            "status_code": status_code,
            "suspicious_status": suspicious_status,
            "blocked_response_indicator": blocked_response_indicator,
            "exploitation_confirmed": False,
        }

        matched_events.append(event)

        event_id = event.get("event_id")
        if isinstance(event_id, str):
            event_indicators[event_id] = indicators

        evidence_strengths.append(EvidenceStrength.WEAK)

    rule_match_found = bool(matched_events)
    ai_match_found = False
    ai_status = "NOT_RUN"
    ai_error = None

    # Second layer: AI analyzes only events not detected by rules
    if unmatched_events:
        try:
            ai_result = analyze_events_with_ai(
                attack_type="HTTP_BEHAVIOR",
                events=unmatched_events,
            )

            matched_indices = _validate_ai_result(
                ai_result,
                len(unmatched_events),
            )

            assessments = {
                int(assessment["event_reference"].split("-")[1]): assessment
                for assessment in ai_result["assessments"]
            }

            for index in matched_indices:
                event = unmatched_events[index]
                assessment = assessments[index]

                matched_events.append(event)
                evidence_strengths.append(EvidenceStrength.WEAK)
                ai_match_found = True

                event_id = event.get("event_id")
                indicator_key = (
                    event_id
                    if isinstance(event_id, str) and event_id
                    else f"event-index-{unmatched_positions[index]}"
                )

                event_indicators[indicator_key] = {
                    "ai_detected": True,
                    "ai_indicators": assessment["indicators"],
                    "ai_reasoning": assessment["reasoning"],
                    "ai_verdict": assessment["verdict"],
                    "exploitation_confirmed": False,
                }

            ai_status = "COMPLETED"

        except Exception as exc:
            ai_status = "FAILED"
            ai_error = str(exc)

    findings = []

    if rule_match_found:
        findings.append("SUSPICIOUS_HTTP_BEHAVIOR")

    if ai_match_found:
        findings.append("HTTP_BEHAVIOR_SUSPICIOUS_PATTERN")

    if not findings:
        verdict = (
            "AI_ANALYSIS_FAILED"
            if ai_status == "FAILED"
            else "NO_INDICATORS"
        )
    elif rule_match_found and ai_match_found:
        verdict = "RULE_AND_AI_DETECTED"
    elif rule_match_found:
        verdict = "SUSPICIOUS_BEHAVIOR_DETECTED"
    else:
        verdict = "AI_SUSPICIOUS"

    return {
        "events": matched_events,
        "findings": findings,
        "evidence_strengths": evidence_strengths,
        "recommended_actions": [],
        "details": {
            "attack_type": "HTTP_BEHAVIOR",
            "verdict": verdict,
            "event_indicators": event_indicators,
            "ai_status": ai_status,
            "ai_error": ai_error,
            "exploitation_confirmed": False,
        },
    }
