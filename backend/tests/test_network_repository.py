
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.modules.agents.network.repository import (
    DummyNetworkRepository,
)
from app.modules.agents.network.exceptions import (
    NetworkRepositoryError,
)


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "network"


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
            "destination_port": 443,
        },
        {
            "event_id": "at-boundary",
            "timestamp": "2026-11-20T11:55:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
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


def test_repository_skips_malformed_and_naive_records(tmp_path):
    import json

    fixture = tmp_path / "malformed_logs.json"
    fixture.write_text(json.dumps([
        {
            "event_id": "valid-001",
            "timestamp": "2026-11-20T12:00:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
        },
        {
            "event_id": "missing-port",
            "timestamp": "2026-11-20T12:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
        },
        {
            "event_id": "naive",
            "timestamp": "2026-11-20T12:00:02",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
        },
        {
            "event_id": "bad-time",
            "timestamp": "not-a-timestamp",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
        },
    ]))

    repository = DummyNetworkRepository(fixture)
    results = repository.search_source_connections(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 11, 55, tzinfo=timezone.utc
        ),
        end_time=datetime(
            2026, 11, 20, 12, 5, tzinfo=timezone.utc
        ),
    )

    assert [event["event_id"] for event in results] == ["valid-001"]
    quality = repository.get_data_quality()
    assert quality["malformed_records"] == 3
    assert {issue["code"] for issue in quality["issues"]} == {
        "missing_required_fields",
        "naive_timestamp",
        "invalid_timestamp",
    }

    repository.search_source_connections(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 11, 55, tzinfo=timezone.utc
        ),
        end_time=datetime(
            2026, 11, 20, 12, 5, tzinfo=timezone.utc
        ),
    )
    repeated_quality = repository.get_data_quality()
    assert repeated_quality["malformed_records"] == 3
    assert len(repeated_quality["issues"]) == 3


def test_repository_duplicate_policy_keeps_first_record(tmp_path):
    import json

    duplicate = {
        "event_id": "duplicate-001",
        "timestamp": "2026-11-20T12:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }
    conflict = dict(duplicate)
    conflict["destination_port"] = 444

    fixture = tmp_path / "duplicates.json"
    fixture.write_text(json.dumps([
        duplicate,
        duplicate,
        conflict,
    ]))

    repository = DummyNetworkRepository(fixture)
    results = repository.search_source_connections(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 11, 55, tzinfo=timezone.utc
        ),
        end_time=datetime(
            2026, 11, 20, 12, 5, tzinfo=timezone.utc
        ),
    )

    assert [event["event_id"] for event in results] == ["duplicate-001"]
    quality = repository.get_data_quality()
    assert quality["duplicates_removed"] == 1
    assert quality["duplicate_id_conflicts"] == 1

    repository.search_source_connections(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 11, 55, tzinfo=timezone.utc
        ),
        end_time=datetime(
            2026, 11, 20, 12, 5, tzinfo=timezone.utc
        ),
    )
    repeated_quality = repository.get_data_quality()
    assert repeated_quality["duplicates_removed"] == 1
    assert repeated_quality["duplicate_id_conflicts"] == 1


def test_repository_rejects_invalid_json(tmp_path):
    fixture = tmp_path / "invalid.json"
    fixture.write_text("{not json", encoding="utf-8")

    repository = DummyNetworkRepository(fixture)

    with pytest.raises(
        NetworkRepositoryError,
        match="Network log JSON is invalid",
    ):
        repository.search_source_connections(
            source_ip="192.0.2.10",
            start_time=datetime(
                2026, 11, 20, 11, 55, tzinfo=timezone.utc
            ),
            end_time=datetime(
                2026, 11, 20, 12, 5, tzinfo=timezone.utc
            ),
        )


def test_repository_rejects_naive_query_times():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    with pytest.raises(
        NetworkRepositoryError,
        match="Times must include timezone",
    ):
        repository.search_connections(
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
            start_time=datetime(2026, 11, 20, 12, 0),
            end_time=datetime(
                2026, 11, 20, 12, 5,
                tzinfo=timezone.utc,
            ),
        )


def test_repository_validates_orig_bytes(tmp_path):
    import json

    base_event = {
        "event_id": "exfil-test",
        "timestamp": "2026-11-20T13:55:00Z",
        "source_ip": "192.168.1.10",
        "destination_ip": "203.0.113.50",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }

    records = []

    for index, value in enumerate([1000, 0, -100, "unknown", True]):
        records.append({
            **base_event,
            "event_id": f"exfil-{index}",
            "orig_bytes": value,
        })

    records.append({
        **base_event,
        "event_id": "exfil-missing",
    })

    file_path = tmp_path / "exfil_validation.json"
    file_path.write_text(json.dumps(records), encoding="utf-8")

    repository = DummyNetworkRepository(file_path)

    events = repository.search_source_connections(
        source_ip="192.168.1.10",
        start_time=datetime.fromisoformat("2026-11-20T13:50:00+00:00"),
        end_time=datetime.fromisoformat("2026-11-20T14:00:00+00:00"),
    )

    assert len(events) == 3
    assert [event["event_id"] for event in events] == [
        "exfil-0",
        "exfil-1",
        "exfil-missing",
    ]
    assert events[0]["orig_bytes"] == 1000
    assert events[1]["orig_bytes"] == 0
    assert "orig_bytes" not in events[2]

    quality = repository.get_data_quality()
    assert quality["malformed_records"] == 3
    assert all(
        issue["code"] == "invalid_orig_bytes"
        for issue in quality["issues"]
    )
