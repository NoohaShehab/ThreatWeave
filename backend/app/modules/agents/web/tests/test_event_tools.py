
import pytest
from datetime import timedelta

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


# ---------------------------------------------------------
# Basic event retrieval tests
# ---------------------------------------------------------

def test_get_event_by_id():
    assert get_event_by_id("WEB-EVENT-001", source_events=DUMMY_HTTP_EVENTS) is not None
    assert get_event_by_id("UNKNOWN", source_events=DUMMY_HTTP_EVENTS) is None


def test_get_events_by_ids():
    result = get_events_by_ids(
        ["WEB-EVENT-001", "UNKNOWN"], source_events=DUMMY_HTTP_EVENTS
    )

    assert len(result["events"]) == 1
    assert result["missing_ids"] == ["UNKNOWN"]


def test_get_events_by_source_ip():
    result = get_events_by_source_ip(
        "192.0.2.10", source_events=DUMMY_HTTP_EVENTS
    )
    assert len(result) == 2


def test_get_events_by_endpoint():
    result = get_events_by_endpoint("/search", source_events=DUMMY_HTTP_EVENTS)
    assert len(result) == 2


def test_get_events_by_target():
    result = get_events_by_target(
        "web-server-01", source_events=DUMMY_HTTP_EVENTS
    )
    assert len(result) == 12


def test_get_events_by_time_range():
    result = get_events_by_time_range(
        "2026-11-20T10:00:00Z",
        "2026-11-20T10:10:00Z",
        source_events=DUMMY_HTTP_EVENTS,
    )

    assert len(result) == 5

    event_ids = {event["event_id"] for event in result}

    assert "WEB-EVENT-001" in event_ids
    assert "WEB-EVENT-003" in event_ids


def test_get_related_events():
    for alert in DUMMY_ALERTS:
        result = get_related_events(alert, source_events=DUMMY_HTTP_EVENTS)
        assert result

    result = get_related_events(DUMMY_ALERTS[0], source_events=DUMMY_HTTP_EVENTS)
    event_ids = {event["event_id"] for event in result}

    assert {"WEB-EVENT-001", "WEB-EVENT-004"}.issubset(event_ids)


# ---------------------------------------------------------
# Invalid input tests
# ---------------------------------------------------------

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
            "2026-11-20T10:10:00Z",
        )


def test_get_events_by_time_range_start_after_end():
    with pytest.raises(ValueError):
        get_events_by_time_range(
            "2026-11-20T11:00:00Z",
            "2026-11-20T10:00:00Z",
        )


def test_get_events_by_time_range_without_timezone():
    with pytest.raises(ValueError):
        get_events_by_time_range(
            "2026-11-20T10:00:00",
            "2026-11-20T11:00:00",
        )


# ---------------------------------------------------------
# Duplicate event ID tests
# ---------------------------------------------------------

def test_get_event_by_id_duplicate():
    duplicate_event = {
        "event_id": "WEB-EVENT-001"
    }
    duplicate_events = [duplicate_event, duplicate_event.copy()]

    with pytest.raises(ValueError, match="Duplicate event ID"):
        get_event_by_id("WEB-EVENT-001", source_events=duplicate_events)


def test_get_events_by_ids_duplicate_requests():
    result = get_events_by_ids(
        [
            "WEB-EVENT-001",
            "WEB-EVENT-001",
        ],
        source_events=DUMMY_HTTP_EVENTS,
    )

    assert len(result["events"]) == 1


# ---------------------------------------------------------
# No results tests
# ---------------------------------------------------------

def test_get_events_by_source_ip_no_results():
    result = get_events_by_source_ip(
        "203.0.113.99", source_events=DUMMY_HTTP_EVENTS
    )
    assert result == []


def test_get_events_by_endpoint_no_results():
    result = get_events_by_endpoint(
        "/unknown-page", source_events=DUMMY_HTTP_EVENTS
    )
    assert result == []


def test_get_events_by_target_no_results():
    result = get_events_by_target(
        "unknown-server", source_events=DUMMY_HTTP_EVENTS
    )
    assert result == []


def test_get_events_by_time_range_no_results():
    result = get_events_by_time_range(
        "2026-11-21T10:00:00Z",
        "2026-11-21T11:00:00Z",
        source_events=DUMMY_HTTP_EVENTS,
    )

    assert result == []


# ---------------------------------------------------------
# Malformed events tests
# ---------------------------------------------------------

def test_get_event_by_id_ignores_malformed_events():
    malformed_events = [
        None,
        {"source_ip": "192.0.2.10"},
        {"event_id": "WEB-EVENT-100"},
    ]

    result = get_event_by_id("WEB-EVENT-100", source_events=malformed_events)

    assert result is not None
    assert result["event_id"] == "WEB-EVENT-100"


def test_get_events_by_endpoint_ignores_malformed_events():
    malformed_events = [
        None,
        {"event_id": "BAD-001", "request": None},
        {
            "event_id": "WEB-EVENT-100",
            "request": {"url": "/search"},
        },
    ]

    result = get_events_by_endpoint("/search", source_events=malformed_events)

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-100"


def test_get_events_by_time_range_ignores_invalid_timestamps():
    malformed_events = [
        {"event_id": "BAD-001", "timestamp": "invalid-date"},
        {
            "event_id": "WEB-EVENT-100",
            "timestamp": "2026-11-20T10:05:00Z",
        },
    ]

    result = get_events_by_time_range(
        "2026-11-20T10:00:00Z",
        "2026-11-20T11:00:00Z",
        source_events=malformed_events,
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-100"


def test_get_related_events_invalid_alert():
    with pytest.raises(ValueError, match="AlertSchema"):
        get_related_events({"alert_id": "INVALID"})


def test_get_events_by_ids_ignores_malformed_events():
    malformed_events = [
        None,
        {"source_ip": "192.0.2.10"},
        {"event_id": "WEB-EVENT-100"},
    ]

    result = get_events_by_ids(
        [
            "WEB-EVENT-100",
            "WEB-EVENT-UNKNOWN",
        ],
        source_events=malformed_events,
    )

    assert len(result["events"]) == 1
    assert result["missing_ids"] == ["WEB-EVENT-UNKNOWN"]


def test_get_events_by_target_ignores_malformed_events():
    malformed_events = [
        None,
        {"event_id": "BAD-001"},
        {
            "event_id": "WEB-EVENT-100",
            "target": "web-server-01",
        },
    ]

    result = get_events_by_target(
        "web-server-01", source_events=malformed_events
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-100"


def test_get_related_events_ignores_malformed_events():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)

    malformed_events = [
        None,
        {"event_id": "BAD-001"},
        {
            "event_id": "WEB-EVENT-001",
            "source_ip": str(alert.source.ip),
            "target": alert.target.asset,
            "timestamp": "2026-11-20T10:00:00Z",
        },
    ]

    result = get_related_events(alert, source_events=malformed_events)

    assert len(result) == 1
    assert result[0]["event_id"] == "WEB-EVENT-001"


# ---------------------------------------------------------
# Custom source events tests
# ---------------------------------------------------------

def test_get_event_by_id_uses_source_events():
    custom_events = [
        {"event_id": "CUSTOM-001"}
    ]

    result = get_event_by_id(
        "CUSTOM-001",
        source_events=custom_events,
    )

    assert result == custom_events[0]


def test_get_event_by_id_does_not_fallback_to_dummy():
    result = get_event_by_id(
        "WEB-EVENT-001",
        source_events=[],
    )

    assert result is None


def test_get_events_by_ids_uses_source_events():
    custom_events = [
        {"event_id": "CUSTOM-001"},
        {"event_id": "CUSTOM-002"},
    ]

    result = get_events_by_ids(
        ["CUSTOM-001", "UNKNOWN"],
        source_events=custom_events,
    )

    assert len(result["events"]) == 1
    assert result["missing_ids"] == ["UNKNOWN"]


def test_get_events_by_source_ip_uses_source_events():
    custom_events = [
        {
            "event_id": "CUSTOM-001",
            "source_ip": "192.0.2.50",
            "timestamp": "2026-11-20T10:00:00Z",
        }
    ]

    result = get_events_by_source_ip(
        "192.0.2.50",
        source_events=custom_events,
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "CUSTOM-001"


def test_get_events_by_endpoint_uses_source_events():
    custom_events = [
        {
            "event_id": "CUSTOM-001",
            "request": {"url": "/custom"},
        }
    ]

    result = get_events_by_endpoint(
        "/custom",
        source_events=custom_events,
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "CUSTOM-001"


def test_get_events_by_time_range_uses_source_events():
    custom_events = [
        {
            "event_id": "CUSTOM-001",
            "timestamp": "2026-11-20T10:05:00Z",
        }
    ]

    result = get_events_by_time_range(
        "2026-11-20T10:00:00Z",
        "2026-11-20T10:10:00Z",
        source_events=custom_events,
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "CUSTOM-001"


def test_get_events_by_target_uses_source_events():
    custom_events = [
        {
            "event_id": "CUSTOM-001",
            "target": "custom-server",
        }
    ]

    result = get_events_by_target(
        "custom-server",
        source_events=custom_events,
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "CUSTOM-001"


def test_get_related_events_uses_source_events():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)

    custom_event = {
        "event_id": "CUSTOM-001",
        "source_ip": str(alert.source.ip),
        "target": alert.target.asset,
        "timestamp": "2026-11-20T10:00:00Z",
    }

    unrelated_event = {
        "event_id": "CUSTOM-002",
        "source_ip": "203.0.113.99",
        "target": "another-server",
        "timestamp": "2026-11-20T10:01:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[custom_event, unrelated_event],
    )

    assert result == [custom_event]
    assert unrelated_event not in result


def test_get_related_events_retrieves_explicit_evidence_from_source():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.evidence = ["CUSTOM-001"]

    custom_event = {
        "event_id": "CUSTOM-001",
        "source_ip": "203.0.113.99",
        "target": "another-server",
        "timestamp": "2026-11-20T10:00:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[custom_event],
    )

    assert result == [custom_event]


def test_source_events_must_be_a_list():
    with pytest.raises(ValueError, match="source_events must be a list"):
        get_related_events(
            DUMMY_ALERTS[0],
            source_events="invalid",
        )


# ---------------------------------------------------------
# Time window tests
# ---------------------------------------------------------

def test_related_events_respects_time_window():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)

    inside_window = {
        "event_id": "INSIDE",
        "source_ip": str(alert.source.ip),
        "target": alert.target.asset,
        "timestamp": "2026-11-20T10:04:00Z",
    }

    outside_window = {
        "event_id": "OUTSIDE",
        "source_ip": str(alert.source.ip),
        "target": alert.target.asset,
        "timestamp": "2026-11-20T10:10:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[inside_window, outside_window],
    )

    assert inside_window in result
    assert outside_window not in result


def test_explicit_evidence_is_preserved_outside_time_window():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.evidence = ["WEB-EVENT-001"]

    explicit_event = {
        "event_id": "WEB-EVENT-001",
        "source_ip": "203.0.113.99",
        "target": "another-server",
        "timestamp": "2026-11-20T08:00:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[explicit_event],
    )

    assert result == [explicit_event]


# ---------------------------------------------------------
# Maximum event limit tests
# ---------------------------------------------------------

def test_related_events_respects_maximum_limit():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)

    events = [
        {
            "event_id": f"EVENT-{index}",
            "source_ip": str(alert.source.ip),
            "target": alert.target.asset,
            "timestamp": (
                alert.timestamp + timedelta(seconds=index)
            ).isoformat(),
        }
        for index in range(150)
    ]

    result = get_related_events(
        alert,
        source_events=events,
    )

    assert len(result) == 100


def test_explicit_evidence_has_priority_over_correlated_events():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.evidence = ["WEB-EVENT-001"]

    explicit_event = {
        "event_id": "WEB-EVENT-001",
        "source_ip": "203.0.113.99",
        "target": "another-server",
        "timestamp": "2026-11-20T08:00:00Z",
    }

    correlated_events = [
        {
            "event_id": f"EVENT-{index}",
            "source_ip": str(alert.source.ip),
            "target": alert.target.asset,
            "timestamp": alert.timestamp.isoformat(),
        }
        for index in range(100)
    ]

    result = get_related_events(
        alert,
        source_events=[*correlated_events, explicit_event],
    )

    event_ids = {
        event["event_id"]
        for event in result
    }

    assert len(result) == 100
    assert "WEB-EVENT-001" in event_ids


# ---------------------------------------------------------
# Chronological ordering test
# ---------------------------------------------------------

def test_related_events_are_sorted_chronologically():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)

    events = [
        {
            "event_id": "LATER",
            "source_ip": str(alert.source.ip),
            "target": alert.target.asset,
            "timestamp": "2026-11-20T10:03:00Z",
        },
        {
            "event_id": "EARLIER",
            "source_ip": str(alert.source.ip),
            "target": alert.target.asset,
            "timestamp": "2026-11-20T09:58:00Z",
        },
    ]

    result = get_related_events(
        alert,
        source_events=events,
    )

    assert [
        event["event_id"] for event in result
    ] == ["EARLIER", "LATER"]


# ---------------------------------------------------------
# Target correlation tests
# ---------------------------------------------------------

from app.schemas.alerts import Target


def test_related_events_target_ip_only():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip="10.0.0.1", asset=None)

    matching_event = {
        "event_id": "MATCH-IP",
        "source_ip": str(alert.source.ip),
        "target": "10.0.0.1",
        "timestamp": "2026-11-20T10:00:00Z",
    }
    mismatched_ip_event = {
        "event_id": "MISMATCH-IP",
        "source_ip": str(alert.source.ip),
        "target": "10.0.0.2",
        "timestamp": "2026-11-20T10:01:00Z",
    }
    mismatched_asset_event = {
        "event_id": "MISMATCH-ASSET",
        "source_ip": str(alert.source.ip),
        "target": "unrelated-server",
        "timestamp": "2026-11-20T10:02:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[matching_event, mismatched_ip_event, mismatched_asset_event],
    )

    assert result == [matching_event]


def test_related_events_target_asset_only():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip=None, asset="web-server-01")

    matching_event = {
        "event_id": "MATCH-ASSET",
        "source_ip": str(alert.source.ip),
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:00:00Z",
    }
    mismatched_asset_event = {
        "event_id": "MISMATCH-ASSET",
        "source_ip": str(alert.source.ip),
        "target": "db-server-02",
        "timestamp": "2026-11-20T10:01:00Z",
    }
    unrelated_ip_event = {
        "event_id": "UNRELATED-IP",
        "source_ip": str(alert.source.ip),
        "target": "192.168.1.1",
        "timestamp": "2026-11-20T10:02:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[matching_event, mismatched_asset_event, unrelated_ip_event],
    )

    assert result == [matching_event]


def test_related_events_target_both_available():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip="10.0.0.1", asset="web-server-01")

    event_asset_only = {
        "event_id": "EVENT-ASSET-ONLY",
        "source_ip": str(alert.source.ip),
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:00:00Z",
    }
    event_ip_only = {
        "event_id": "EVENT-IP-ONLY",
        "source_ip": str(alert.source.ip),
        "target": "10.0.0.1",
        "timestamp": "2026-11-20T10:01:00Z",
    }
    event_both_matching = {
        "event_id": "EVENT-BOTH-MATCHING",
        "source_ip": str(alert.source.ip),
        "target": "web-server-01",
        "target_ip": "10.0.0.1",
        "timestamp": "2026-11-20T10:02:00Z",
    }
    event_conflicting_ip = {
        "event_id": "EVENT-CONFLICTING-IP",
        "source_ip": str(alert.source.ip),
        "target": "web-server-01",
        "target_ip": "10.0.0.99",
        "timestamp": "2026-11-20T10:03:00Z",
    }
    event_conflicting_asset = {
        "event_id": "EVENT-CONFLICTING-ASSET",
        "source_ip": str(alert.source.ip),
        "target": "other-server",
        "target_ip": "10.0.0.1",
        "timestamp": "2026-11-20T10:04:00Z",
    }
    event_unrelated = {
        "event_id": "EVENT-UNRELATED",
        "source_ip": str(alert.source.ip),
        "target": "unrelated-server",
        "timestamp": "2026-11-20T10:05:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[
            event_asset_only,
            event_ip_only,
            event_both_matching,
            event_conflicting_ip,
            event_conflicting_asset,
            event_unrelated,
        ],
    )

    result_ids = [e["event_id"] for e in result]
    assert "EVENT-ASSET-ONLY" in result_ids
    assert "EVENT-IP-ONLY" in result_ids
    assert "EVENT-BOTH-MATCHING" in result_ids
    assert "EVENT-CONFLICTING-IP" not in result_ids
    assert "EVENT-CONFLICTING-ASSET" not in result_ids
    assert "EVENT-UNRELATED" not in result_ids


def test_related_events_missing_target():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip=None, asset=None)

    event_server_a = {
        "event_id": "EVENT-A",
        "source_ip": str(alert.source.ip),
        "target": "server-a",
        "timestamp": "2026-11-20T10:00:00Z",
    }
    event_server_b = {
        "event_id": "EVENT-B",
        "source_ip": str(alert.source.ip),
        "target": "server-b",
        "timestamp": "2026-11-20T10:01:00Z",
    }
    unrelated_source = {
        "event_id": "EVENT-UNRELATED-SRC",
        "source_ip": "203.0.113.99",
        "target": "server-a",
        "timestamp": "2026-11-20T10:02:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[event_server_a, event_server_b, unrelated_source],
    )

    result_ids = [e["event_id"] for e in result]
    assert "EVENT-A" in result_ids
    assert "EVENT-B" in result_ids
    assert "EVENT-UNRELATED-SRC" not in result_ids


def test_related_events_mismatched_target():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip="10.0.0.1", asset="web-server-01")

    mismatched_event = {
        "event_id": "MISMATCHED-TARGET",
        "source_ip": str(alert.source.ip),
        "target": "payment-gateway",
        "timestamp": "2026-11-20T10:00:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[mismatched_event],
    )

    assert result == []


def test_related_events_explicit_evidence_bypasses_target_and_source_filters():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip="10.0.0.1", asset="web-server-01")
    alert.evidence = ["EXPLICIT-001"]

    explicit_event = {
        "event_id": "EXPLICIT-001",
        "source_ip": "203.0.113.99",
        "target": "external-cdn",
        "timestamp": "2026-11-20T05:00:00Z",
    }

    result = get_related_events(
        alert,
        source_events=[explicit_event],
    )

    assert result == [explicit_event]


def test_related_events_handles_malformed_target_fields():
    alert = DUMMY_ALERTS[0].model_copy(deep=True)
    alert.target = Target(ip="10.0.0.1", asset="web-server-01")

    malformed_events = [
        {
            "event_id": "MALFORMED-1",
            "source_ip": str(alert.source.ip),
            "target": None,
            "timestamp": "2026-11-20T10:00:00Z",
        },
        {
            "event_id": "MALFORMED-2",
            "source_ip": str(alert.source.ip),
            "target": 12345,
            "timestamp": "2026-11-20T10:00:00Z",
        },
        {
            "event_id": "MALFORMED-3",
            "source_ip": str(alert.source.ip),
            "target": {"unknown": "structure"},
            "timestamp": "2026-11-20T10:00:00Z",
        },
        {
            "event_id": "VALID-MATCH",
            "source_ip": str(alert.source.ip),
            "target": "web-server-01",
            "timestamp": "2026-11-20T10:00:00Z",
        },
    ]

    result = get_related_events(
        alert,
        source_events=malformed_events,
    )

    assert len(result) == 1
    assert result[0]["event_id"] == "VALID-MATCH"
