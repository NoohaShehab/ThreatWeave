import pytest
from app.modules.agents.web.analyzers.path_traversal import (
    analyze_path_traversal,
)
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS

def test_detects_path_traversal_attempt():
    result = analyze_path_traversal([DUMMY_HTTP_EVENTS[2]])

    assert result["findings"] == ["PATH_TRAVERSAL_BLOCKED_INDICATOR"]
    assert result["details"]["verdict"] == "BLOCKED_RESPONSE_INDICATOR"


def test_detects_encoded_path_traversal():
    result = analyze_path_traversal([DUMMY_HTTP_EVENTS[5]])

    assert result["findings"] == ["PATH_TRAVERSAL_BLOCKED_INDICATOR"]
    assert result["details"]["verdict"] == "BLOCKED_RESPONSE_INDICATOR"

def test_detects_sensitive_file_indicator():
    result = analyze_path_traversal([DUMMY_HTTP_EVENTS[11]])

    assert result["findings"] == ["PATH_TRAVERSAL_SUCCESS_INDICATOR"]
    assert result["details"]["verdict"] == "SUCCESS_INDICATOR"
    assert result["details"]["exploitation_confirmed"] is False


def test_normal_event_has_no_path_traversal():
    result = analyze_path_traversal([DUMMY_HTTP_EVENTS[8]])

    assert result["findings"] == []
    assert result["events"] == []


def test_empty_events():
    result = analyze_path_traversal([])

    assert result["findings"] == []
    assert result["details"]["verdict"] == "NO_INDICATORS"


def test_invalid_input():
    with pytest.raises(ValueError):
        analyze_path_traversal("invalid")


def test_ignores_malformed_events():
    result = analyze_path_traversal([
        None,
        "invalid",
        {"event_id": "TEST-001"},
    ])

    assert result["events"] == []
    assert result["findings"] == []
def test_detects_possible_blocked_path_traversal():
    event = {
        "event_id": "PATH-BLOCKED-001",
        "request": {
            "url": "/download?file=../../etc/passwd",
        },
        "response": {
            "status_code": 403,
            "size": 250,
        },
    }

    result = analyze_path_traversal([event])

    assert result["findings"] == [
        "PATH_TRAVERSAL_BLOCKED_INDICATOR"
    ]
    assert (
        result["details"]["verdict"]
        == "BLOCKED_RESPONSE_INDICATOR"
    )


def test_success_indicator_has_priority_over_blocked_status():
    event = {
        "event_id": "PATH-SUCCESS-001",
        "request": {
            "url": "/download?file=../../etc/passwd",
        },
        "response": {
            "status_code": 403,
            "body_excerpt": "root:x:0:0:root:/root:/bin/bash",
        },
    }

    result = analyze_path_traversal([event])

    assert result["findings"] == [
        "PATH_TRAVERSAL_SUCCESS_INDICATOR"
    ]
    assert result["details"]["verdict"] == "SUCCESS_INDICATOR"