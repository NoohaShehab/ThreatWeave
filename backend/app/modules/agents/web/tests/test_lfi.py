
import pytest

from app.modules.agents.web.analyzers.lfi import analyze_lfi
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS


def test_detects_lfi_attempt():
    result = analyze_lfi([DUMMY_HTTP_EVENTS[6]])

    assert result["findings"] == ["LFI_ATTEMPT"]
    assert result["details"]["verdict"] == "ATTEMPT_DETECTED"


def test_detects_lfi_success_indicator():
    result = analyze_lfi([DUMMY_HTTP_EVENTS[11]])

    assert result["findings"] == ["LFI_SUCCESS_INDICATOR"]
    assert result["details"]["verdict"] == "SUCCESS_INDICATOR"
    assert result["details"]["exploitation_confirmed"] is False


def test_detects_php_wrapper():
    event = {
        "event_id": "LFI-TEST-001",
        "request": {
            "url": "/page?template=php://filter/resource=/etc/passwd",
        },
        "response": {},
    }

    result = analyze_lfi([event])

    assert result["findings"] == ["LFI_ATTEMPT"]
    assert "PHP_FILTER" in result["details"]["event_indicators"][
        "LFI-TEST-001"
    ]["wrapper_patterns"]


def test_normal_event_has_no_lfi():
    result = analyze_lfi([DUMMY_HTTP_EVENTS[8]])

    assert result["findings"] == []
    assert result["events"] == []


def test_empty_events():
    result = analyze_lfi([])

    assert result["findings"] == []
    assert result["details"]["verdict"] == "NO_INDICATORS"


def test_invalid_input():
    with pytest.raises(ValueError):
        analyze_lfi("invalid")


def test_ignores_malformed_events():
    result = analyze_lfi([
        None,
        "invalid",
        {"event_id": "TEST-001"},
    ])

    assert result["events"] == []
    assert result["findings"] == []

def test_detects_possible_blocked_lfi():
    event = {
        "event_id": "LFI-BLOCKED-001",
        "request": {
            "url": "/page?file=../../etc/passwd",
        },
        "response": {
            "status_code": 403,
            "size": 250,
        },
    }

    result = analyze_lfi([event])

    assert result["findings"] == ["LFI_BLOCKED_INDICATOR"]
    assert (
        result["details"]["verdict"]
        == "BLOCKED_RESPONSE_INDICATOR"
    )