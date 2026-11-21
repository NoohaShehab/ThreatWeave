
from datetime import datetime, timezone
from pathlib import Path

from app.modules.agents.network.repository import (
    DummyNetworkRepository,
)


def test_search_connections():
    fixture_path = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "port_scan.json"
    )

    repo = DummyNetworkRepository(fixture_path)

    results = repo.search_connections(
        source_ip="192.0.2.10",
        destination_ip="192.0.2.20",
        start_time=datetime(
            2026, 11, 20, 10, 0, tzinfo=timezone.utc
        ),
        end_time=datetime(
            2026, 11, 20, 10, 1, tzinfo=timezone.utc
        ),
    )

    assert len(results) == 6

    assert all(
        log["source_ip"] == "192.0.2.10"
        for log in results
    )

    assert all(
        log["destination_ip"] == "192.0.2.20"
        for log in results
    )

    assert {
        log["destination_port"] for log in results
    } == {21, 22, 23, 80, 443, 8080}


def test_adjacent_windows_do_not_duplicate_events(tmp_path):
    import json
    from datetime import datetime, timezone

    events = [
        {
            "event_id": "before-boundary",
            "timestamp": "2026-11-20T11:54:59Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
        },
        {
            "event_id": "at-boundary",
            "timestamp": "2026-11-20T11:55:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
        },
    ]

    fixture = tmp_path / "boundary_events.json"
    fixture.write_text(json.dumps(events), encoding="utf-8")

    repository = DummyNetworkRepository(fixture)

    baseline_start = datetime(
        2026, 11, 20, 11, 50, tzinfo=timezone.utc
    )
    boundary = datetime(
        2026, 11, 20, 11, 55, tzinfo=timezone.utc
    )
    current_end = datetime(
        2026, 11, 20, 12, 0, tzinfo=timezone.utc
    )

    for search in (
        lambda start, end: repository.search_connections(
            "192.0.2.10", "192.0.2.20", start, end
        ),
        lambda start, end: repository.search_source_connections(
            "192.0.2.10", start, end
        ),
    ):
        baseline = search(baseline_start, boundary)
        current = search(boundary, current_end)

        assert [event["event_id"] for event in baseline] == [
            "before-boundary"
        ]
        assert [event["event_id"] for event in current] == [
            "at-boundary"
        ]

