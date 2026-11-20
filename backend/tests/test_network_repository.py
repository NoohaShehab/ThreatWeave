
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
