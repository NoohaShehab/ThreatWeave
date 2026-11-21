
from unittest import result
import pytest
from app.modules.agents.web.tools import event_tools
from app.modules.agents.web.tools.event_tools import (
    get_event_by_id,
    get_events_by_ids,
    get_events_by_source_ip,
    get_events_by_endpoint,
    get_events_by_time_range,
    get_events_by_target,
    get_related_events,
)
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS
from app.modules.agents.web.data.alerts import DUMMY_ALERTS


def test_get_event_by_id():
    assert get_event_by_id("WEB-EVENT-001") is not None
    assert get_event_by_id("UNKNOWN") is None


def test_get_events_by_ids():
    result = get_events_by_ids(["WEB-EVENT-001", "UNKNOWN"])
    assert len(result["events"]) == 1
    assert result["missing_ids"] == ["UNKNOWN"]


def test_get_events_by_source_ip():
    result = get_events_by_source_ip("192.0.2.10")
    assert len(result) == 2


def test_get_events_by_endpoint():
    result = get_events_by_endpoint("/search")
    assert len(result) == 2


def test_get_events_by_time_range():
    result = get_events_by_time_range(
        "2026-11-20T10:00:00Z",
        "2026-11-20T10:10:00Z"
    )
    assert len(result) == 5


def test_get_events_by_target():
    result = get_events_by_target("web-server-01")
    assert len(result) == 12

def test_get_events_by_time_range():
    result = get_events_by_time_range(
        "2026-11-20T10:00:00Z",
        "2026-11-20T10:10:00Z"
    )

    assert len(result) == 5

    event_ids = {event["event_id"] for event in result}

    assert "WEB-EVENT-001" in event_ids
    assert "WEB-EVENT-003" in event_ids
    
def test_get_related_events():
    for alert in DUMMY_ALERTS:
        result = get_related_events(alert)
        assert result

    result = get_related_events(DUMMY_ALERTS[0])
    event_ids = {event["event_id"] for event in result}

    assert {"WEB-EVENT-001", "WEB-EVENT-004"}.issubset(event_ids)
    
# Invalid input tests

def test_get_event_by_id_empty_input():
    with pytest.raises(ValueError):
        get_event_by_id("")


def test_get_event_by_id_whitespace():
    with pytest.raises(ValueError):
        get_event_by_id("   ")


def test_get_events_by_ids_invalid_input():
    with pytest.raises(ValueError):
        get_events_by_ids("WEB-EVENT-001")


def test_get_events_by_ids_empty_item():
    with pytest.raises(ValueError):
        get_events_by_ids(["WEB-EVENT-001", ""])


def test_get_events_by_source_ip_invalid():
    with pytest.raises(ValueError):
        get_events_by_source_ip("not-an-ip")


def test_get_events_by_endpoint_invalid():
    with pytest.raises(ValueError):
        get_events_by_endpoint("products")


def test_get_events_by_time_range_invalid_date():
    with pytest.raises(ValueError):
        get_events_by_time_range(
            "invalid-date",
            "2026-11-20T10:10:00Z"
        )


def test_get_events_by_time_range_start_after_end():
    with pytest.raises(ValueError):
        get_events_by_time_range(
            "2026-11-20T11:00:00Z",
            "2026-11-20T10:00:00Z"
        )


def test_get_events_by_time_range_without_timezone():
    with pytest.raises(ValueError):
        get_events_by_time_range(
            "2026-11-20T10:00:00",
            "2026-11-20T11:00:00"
        )


# Duplicate event ID test

def test_get_event_by_id_duplicate(monkeypatch):
    duplicate_event = {
        "event_id": "WEB-EVENT-001"
    }

    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [duplicate_event, duplicate_event.copy()]
    )

    with pytest.raises(ValueError, match="Duplicate event ID"):
        get_event_by_id("WEB-EVENT-001")


# Duplicate requested IDs should not duplicate results

def test_get_events_by_ids_duplicate_requests():
    result = get_events_by_ids([
        "WEB-EVENT-001",
        "WEB-EVENT-001"
    ])

    assert len(result["events"]) == 1


def test_get_events_by_source_ip_no_results():
    result = get_events_by_source_ip("203.0.113.99")
    assert result == []


def test_get_events_by_endpoint_no_results():
    result = get_events_by_endpoint("/unknown-page")
    assert result == []


def test_get_events_by_target_no_results():
    result = get_events_by_target("unknown-server")
    assert result == []


def test_get_events_by_time_range_no_results():
    result = get_events_by_time_range(
        "2026-11-21T10:00:00Z",
        "2026-11-21T11:00:00Z"
    )
    assert result == []


def test_get_event_by_id_ignores_malformed_events(monkeypatch):
    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [
            None,
            {"source_ip": "192.0.2.10"},
            {"event_id": "WEB-EVENT-100"}
        ]
    )

    result = get_event_by_id("WEB-EVENT-100")

    assert result is not None
    assert result["event_id"] == "WEB-EVENT-100"


def test_get_events_by_endpoint_ignores_malformed_events(monkeypatch):
    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [
            None,
            {"event_id": "BAD-001", "request": None},
            {
                "event_id": "WEB-EVENT-100",
                "request": {"url": "/search"}
            }
        ]
    )

    result = get_events_by_endpoint("/search")

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-100"


def test_get_events_by_time_range_ignores_invalid_timestamps(monkeypatch):
    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [
            {"event_id": "BAD-001", "timestamp": "invalid-date"},
            {
                "event_id": "WEB-EVENT-100",
                "timestamp": "2026-11-20T10:05:00Z"
            }
        ]
    )

    result = get_events_by_time_range(
        "2026-11-20T10:00:00Z",
        "2026-11-20T11:00:00Z"
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-100"



def test_get_related_events_invalid_alert():
    with pytest.raises(ValueError, match="AlertSchema"):
        get_related_events({"alert_id": "INVALID"})



def test_get_events_by_ids_ignores_malformed_events(monkeypatch):
    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [
            None,
            {"source_ip": "192.0.2.10"},
            {"event_id": "WEB-EVENT-100"}
        ]
    )

    result = get_events_by_ids([
        "WEB-EVENT-100",
        "WEB-EVENT-UNKNOWN"
    ])

    assert len(result["events"]) == 1
    assert result["missing_ids"] == ["WEB-EVENT-UNKNOWN"]


def test_get_events_by_target_ignores_malformed_events(monkeypatch):
    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [
            None,
            {"event_id": "BAD-001"},
            {
                "event_id": "WEB-EVENT-100",
                "target": "web-server-01"
            }
        ]
    )

    result = get_events_by_target("web-server-01")

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-100"


def test_get_related_events_ignores_malformed_events(monkeypatch):
    alert = DUMMY_ALERTS[0]

    monkeypatch.setattr(
        event_tools,
        "DUMMY_HTTP_EVENTS",
        [
            None,
            {"event_id": "BAD-001"},
            {
                "event_id": "WEB-EVENT-001",
                "source_ip": str(alert.source.ip),
                "target": alert.target.asset,
                "timestamp": "2026-11-20T10:00:00Z"
            }
        ]
    )

    result = get_related_events(alert)

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-001"
