from copy import deepcopy
from unittest import result
from app.modules.agents.web.analyzers.xss import analyze_xss
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS
from app.modules.agents.web.services.confidence import EvidenceStrength


def test_detects_xss_attempt():
    result = analyze_xss([DUMMY_HTTP_EVENTS[1]])

    assert result["findings"] == ["XSS_ATTEMPT"]
    assert result["details"]["verdict"] == "ATTEMPT_DETECTED"


def test_detects_reflected_xss_indicator():
    result = analyze_xss([DUMMY_HTTP_EVENTS[4]])

    assert result["findings"] == ["XSS_REFLECTED"]
    assert result["details"]["verdict"] == "REFLECTED"
    assert result["details"]["execution_confirmed"] is False


def test_normal_event_has_no_xss():
    result = analyze_xss([DUMMY_HTTP_EVENTS[8]])

    assert result["findings"] == []
    assert result["events"] == []


def test_empty_events():
    result = analyze_xss([])

    assert result["findings"] == []
    assert result["details"]["verdict"] == "NO_INDICATORS"


def test_invalid_input():
    try:
        analyze_xss("invalid")
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_ignores_malformed_events():
    result = analyze_xss([
        None,
        "invalid",
        {"event_id": "TEST-001"},
    ])

    assert result["events"] == []
    assert result["findings"] == []

def test_unrelated_script_in_response_is_not_reflection():
    event = deepcopy(DUMMY_HTTP_EVENTS[1])

    event["response"] = {
        "status_code": 200,
        "body_excerpt": '<script src="/static/app.js"></script>',
    }

    result = analyze_xss([event])

    assert result["findings"] == ["XSS_ATTEMPT"]
    assert result["details"]["verdict"] == "ATTEMPT_DETECTED"
    
    
def test_detects_html_entity_encoded_xss_reflection():
    event = deepcopy(DUMMY_HTTP_EVENTS[1])

    payload = "<script>alert(1)</script>"

    event["request"]["url"] = (
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
    )
    event["response"] = {
        "status_code": 200,
        "body_excerpt": (
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        ),
    }

    result = analyze_xss([event])

    assert result["findings"] == ["XSS_ATTEMPT"]
    assert result["evidence_strengths"] == [EvidenceStrength.WEAK]
    assert result["details"]["verdict"] == "ATTEMPT_DETECTED"


def test_detects_reflected_svg_payload():
    event = deepcopy(DUMMY_HTTP_EVENTS[1])

    event["request"]["url"] = (
        "/search?q=%3Csvg%20onload%3Dalert(1)%3E"
        "%3C/svg%3E"
    )
    event["response"] = {
        "status_code": 200,
        "body_excerpt": (
            "&lt;svg onload=alert(1)&gt;&lt;/svg&gt;"
        ),
    }

    result = analyze_xss([event])

    assert result["findings"] == ["XSS_REFLECTED"]
    assert result["details"]["event_indicators"][
        event["event_id"]
    ]["payload_reflected"] is True



def test_detects_raw_xss_reflection_as_strong():
    from app.modules.agents.web.analyzers.xss import analyze_xss
    from app.modules.agents.web.services.confidence import EvidenceStrength

    event = {
        "event_id": "XSS-RAW-001",
        "request": {
            "method": "GET",
            "url": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "body": "",
            "headers": {},
        },
        "response": {
            "body_excerpt": "<script>alert(1)</script>",
        },
    }

    result = analyze_xss([event])

    assert "XSS_REFLECTED" in result["findings"]
    assert result["evidence_strengths"] == [EvidenceStrength.STRONG]
    assert result["details"]["verdict"] == "REFLECTED"


def test_detects_encoded_xss_reflection_as_weak_attempt():
    from app.modules.agents.web.analyzers.xss import analyze_xss
    from app.modules.agents.web.services.confidence import EvidenceStrength

    event = {
        "event_id": "XSS-ENCODED-001",
        "request": {
            "method": "GET",
            "url": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "body": "",
            "headers": {},
        },
        "response": {
            "body_excerpt": "&lt;script&gt;alert(1)&lt;/script&gt;",
        },
    }

    result = analyze_xss([event])

    assert "XSS_ATTEMPT" in result["findings"]
    assert "XSS_REFLECTED" not in result["findings"]
    assert result["evidence_strengths"] == [EvidenceStrength.WEAK]
    assert result["details"]["verdict"] == "ATTEMPT_DETECTED"
