
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.modules.agents.network.repository import (
    DummyNetworkRepository,
)
from app.modules.agents.network.tools import NetworkTools


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "network"

@pytest.fixture
def network_tools():
    fixture_path = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "port_scan.json"
    )

    repository = DummyNetworkRepository(fixture_path)
    return NetworkTools(repository)


def search_window():
    return {
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "start_time": datetime(
            2026, 11, 20, 10, 0, tzinfo=timezone.utc
        ),
        "end_time": datetime(
            2026, 11, 20, 10, 1, tzinfo=timezone.utc
        ),
    }


def test_search_network_connections(network_tools):
    events = network_tools.search_network_connections(
        **search_window()
    )

    assert len(events) == 6

    assert "zeek-007" not in {
        event["event_id"] for event in events
    }


def test_port_statistics(network_tools):
    stats = network_tools.get_port_statistics(
        **search_window()
    )

    assert stats["total_connections"] == 6
    assert stats["unique_port_count"] == 6
    assert stats["unique_destination_ports"] == [
        21, 22, 23, 80, 443, 8080
    ]
    assert len(stats["evidence_ids"]) == 6

def test_port_scan_timing(network_tools):
    stats = network_tools.get_port_statistics(
        **search_window()
    )

    assert stats["observed_span_seconds"] == 15.0

    assert stats["first_seen"] == (
        "2026-11-20T10:00:01+00:00"
    )

    assert stats["last_seen"] == (
        "2026-11-20T10:00:16+00:00"
    )

def test_invalid_ip_is_rejected(network_tools):
    arguments = search_window()
    arguments["source_ip"] = "invalid-ip"

    with pytest.raises(ValueError):
        network_tools.search_network_connections(
            **arguments
        )


def test_host_statistics(network_tools):
    from datetime import datetime, timezone

    stats = network_tools.get_host_statistics(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 10, 0,
            tzinfo=timezone.utc,
        ),
        end_time=datetime(
            2026, 11, 20, 10, 1,
            tzinfo=timezone.utc,
        ),
    )

    assert stats["total_connections"] == 6
    assert stats["unique_destination_count"] == 1
    assert stats["unique_destination_ips"] == [
        "192.0.2.20"
    ]
    assert len(stats["evidence_ids"]) == 6



def test_host_scan_multiple_destinations():
    from datetime import datetime, timezone
    from pathlib import Path

    from app.modules.agents.network.repository import (
        DummyNetworkRepository,
    )
    from app.modules.agents.network.tools import NetworkTools

    fixture_path = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "host_scan.json"
    )

    repository = DummyNetworkRepository(fixture_path)
    tools = NetworkTools(repository)

    stats = tools.get_host_statistics(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 11, 0,
            tzinfo=timezone.utc,
        ),
        end_time=datetime(
            2026, 11, 20, 11, 1,
            tzinfo=timezone.utc,
        ),
    )

    assert stats["total_connections"] == 5

    assert stats["unique_destination_count"] == 5

    assert stats["unique_destination_ips"] == [
        "192.0.2.21",
        "192.0.2.22",
        "192.0.2.23",
        "192.0.2.24",
        "192.0.2.25",
    ]

    assert len(stats["evidence_ids"]) == 5

    assert "host-006" not in stats["evidence_ids"]


def test_connection_statistics():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "suspicious_connections.json"
    )
    network_tools = NetworkTools(repository)

    stats = network_tools.get_connection_statistics(
        source_ip="192.0.2.10",
        destination_ip="192.0.2.20",
        start_time=datetime(
            2026, 11, 20, 11, 55,
            tzinfo=timezone.utc,
        ),
        end_time=datetime(
            2026, 11, 20, 12, 5,
            tzinfo=timezone.utc,
        ),
    )

    assert stats["total_connections"] == 3
    assert stats["port_counts"] == {4444: 3}
    assert stats["connection_state_counts"] == {"S1": 3}
    assert stats["evidence_ids"] == [
        "susp-001",
        "susp-002",
        "susp-003",
    ]



def test_traffic_rate_statistics():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "unusual_traffic.json"
    )

    network_tools = NetworkTools(repository)

    stats = network_tools.get_traffic_rate_statistics(
        source_ip="192.0.2.10",
        alert_time=datetime(
            2026, 11, 20, 12, 0,
            tzinfo=timezone.utc,
        ),
    )

    assert stats["baseline_connections"] == 2
    assert stats["current_connections"] == 4

    assert stats["baseline_rate_per_minute"] == 0.4
    assert stats["current_rate_per_minute"] == 0.8
    assert stats["rate_ratio"] == 2.0

    assert stats["baseline_evidence_ids"] == [
        "traffic-001",
        "traffic-002",
    ]

    assert stats["current_evidence_ids"] == [
        "traffic-003",
        "traffic-004",
        "traffic-005",
        "traffic-006",
    ]


def test_traffic_rate_statistics_with_zero_baseline(tmp_path):
    import json

    fixture = tmp_path / "zero_baseline.json"
    fixture.write_text(
        json.dumps([
            {
                "event_id": "traffic-zero-001",
                "timestamp": "2026-11-20T11:58:00Z",
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
                "destination_port": 443,
                "protocol": "tcp",
                "connection_state": "SF",
            }
        ]),
        encoding="utf-8",
    )

    repository = DummyNetworkRepository(fixture)
    network_tools = NetworkTools(repository)

    stats = network_tools.get_traffic_rate_statistics(
        source_ip="192.0.2.10",
        alert_time=datetime(
            2026, 11, 20, 12, 0,
            tzinfo=timezone.utc,
        ),
    )

    assert stats["baseline_connections"] == 0
    assert stats["current_connections"] == 1
    assert stats["baseline_rate_per_minute"] == 0.0
    assert stats["current_rate_per_minute"] == 0.2
    assert stats["rate_ratio"] is None


def test_tool_statistics_include_evidence_scope(network_tools):
    pair_stats = network_tools.get_port_statistics(
        **search_window()
    )
    host_stats = network_tools.get_host_statistics(
        source_ip="192.0.2.10",
        start_time=datetime(
            2026, 11, 20, 10, 0,
            tzinfo=timezone.utc,
        ),
        end_time=datetime(
            2026, 11, 20, 10, 1,
            tzinfo=timezone.utc,
        ),
    )

    assert pair_stats["evidence_scope"] == (
        "source_destination_pair"
    )
    assert host_stats["evidence_scope"] == "source_wide"



def test_outbound_byte_statistics():
    from datetime import datetime
    from pathlib import Path

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools

    fixture_path = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "possible_exfiltration.json"
    )

    repository = DummyNetworkRepository(fixture_path)
    tools = NetworkTools(repository)

    result = tools.get_outbound_byte_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime.fromisoformat(
            "2026-11-20T14:00:00+00:00"
        ),
        internal_cidr="192.168.1.0/24",
    )

    assert result["baseline_outbound_bytes"] == 250_000
    assert result["current_outbound_bytes"] == 10_000_000
    assert result["volume_ratio"] == 40.0

    assert result["baseline_connection_count"] == 2
    assert result["current_connection_count"] == 4

    assert result["complete_byte_data"] is True
    assert result["baseline_missing_bytes_count"] == 0
    assert result["current_missing_bytes_count"] == 0

    assert result["baseline_evidence_ids"] == [
        "exfil-001",
        "exfil-002",
    ]
    assert result["current_evidence_ids"] == [
        "exfil-003",
        "exfil-004",
        "exfil-005",
        "exfil-006",
    ]



def test_outbound_bytes_excludes_internal_connections(tmp_path):
    import json
    from datetime import datetime

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools

    events = [
        {
            "event_id": "internal-001",
            "timestamp": "2026-11-20T13:56:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": 445,
            "connection_state": "SF",
            "orig_bytes": 9000000,
        },
        {
            "event_id": "external-001",
            "timestamp": "2026-11-20T13:57:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": "203.0.113.50",
            "destination_port": 443,
            "connection_state": "SF",
            "orig_bytes": 1000,
        },
    ]

    path = tmp_path / "mixed_traffic.json"
    path.write_text(json.dumps(events), encoding="utf-8")

    tools = NetworkTools(DummyNetworkRepository(path))

    result = tools.get_outbound_byte_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime.fromisoformat(
            "2026-11-20T14:00:00+00:00"
        ),
    )

    assert result["current_outbound_bytes"] == 1000
    assert result["current_connection_count"] == 1
    assert result["current_evidence_ids"] == ["external-001"]

def test_outbound_bytes_does_not_assume_missing_is_zero(tmp_path):
    import json
    from datetime import datetime

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools

    events = [
        {
            "event_id": "baseline-001",
            "timestamp": "2026-11-20T13:52:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": "203.0.113.50",
            "destination_port": 443,
            "connection_state": "SF",
            "orig_bytes": 1000,
        },
        {
            "event_id": "current-known",
            "timestamp": "2026-11-20T13:56:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": "203.0.113.50",
            "destination_port": 443,
            "connection_state": "SF",
            "orig_bytes": 5000,
        },
        {
            "event_id": "current-unknown",
            "timestamp": "2026-11-20T13:58:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": "203.0.113.50",
            "destination_port": 443,
            "connection_state": "SF"
        },
    ]

    path = tmp_path / "missing_bytes.json"
    path.write_text(json.dumps(events), encoding="utf-8")

    tools = NetworkTools(DummyNetworkRepository(path))

    result = tools.get_outbound_byte_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime.fromisoformat(
            "2026-11-20T14:00:00+00:00"
        ),
    )

    assert result["current_outbound_bytes"] == 5000
    assert result["complete_byte_data"] is False
    assert result["current_missing_bytes_count"] == 1
    assert result["volume_ratio"] is None
    assert result["current_evidence_ids"] == [
        "current-known",
        "current-unknown",
    ]

def test_internal_lateral_statistics_counts_internal_smb_rdp():
    from datetime import datetime, timezone
    from pathlib import Path

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools

    fixture_path = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "network"
        / "lateral_movement.json"
    )

    repository = DummyNetworkRepository(fixture_path)
    tools = NetworkTools(repository)

    result = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime(2026, 11, 20, 16, 0, tzinfo=timezone.utc),
    )

    assert result["evidence_scope"] == "source_internal_smb_rdp"
    assert result["connection_count"] == 6
    assert result["unique_internal_destination_count"] == 6

    assert result["destination_port_counts"] == {
        "445": 4,
        "3389": 2,
    }

    assert result["connection_state_counts"] == {
        "SF": 3,
        "S0": 2,
        "REJ": 1,
    }

    assert set(result["evidence_ids"]) == {
        "lateral-001",
        "lateral-002",
        "lateral-003",
        "lateral-004",
        "lateral-005",
        "lateral-006",
    }

def test_internal_lateral_statistics_excludes_unrelated_connections(tmp_path):
    import json
    from datetime import datetime, timezone

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools

    def make_event(event_id, destination_ip, destination_port, protocol="tcp"):
        return {
            "event_id": event_id,
            "timestamp": "2026-11-20T15:58:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": destination_ip,
            "destination_port": destination_port,
            "protocol": protocol,
            "connection_state": "SF",
        }

    events = [
        make_event("valid-001", "192.168.1.20", 445),
        make_event("external-001", "203.0.113.50", 445),
        make_event("web-001", "192.168.1.30", 443),
        make_event("udp-001", "192.168.1.40", 445, "udp"),
        make_event("self-001", "192.168.1.10", 3389),
    ]

    fixture_path = tmp_path / "lateral_filter_test.json"
    fixture_path.write_text(json.dumps(events), encoding="utf-8")

    repository = DummyNetworkRepository(fixture_path)
    tools = NetworkTools(repository)

    result = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime(2026, 11, 20, 16, 0, tzinfo=timezone.utc),
    )

    assert result["connection_count"] == 1
    assert result["unique_internal_destination_count"] == 1
    assert result["unique_internal_destination_ips"] == ["192.168.1.20"]
    assert result["evidence_ids"] == ["valid-001"]
    assert result["destination_port_counts"] == {"445": 1, "3389": 0}


@pytest.fixture
def multi_network_tools(tmp_path):
    import json

    events = []
    for event_id, destination, port, size in [
        ("internal-lan", "192.168.1.20", 445, 9000),
        ("internal-vpn", "100.109.153.126", 3389, 8000),
        ("external", "203.0.113.50", 445, 1000),
    ]:
        events.append({
            "event_id": event_id,
            "timestamp": "2026-11-20T13:58:00Z",
            "source_ip": "192.168.1.10",
            "destination_ip": destination,
            "destination_port": port,
            "protocol": "tcp",
            "connection_state": "SF",
            "orig_bytes": size,
        })
    path = tmp_path / "multi_network.json"
    path.write_text(json.dumps(events), encoding="utf-8")
    return NetworkTools(DummyNetworkRepository(path))


def test_outbound_bytes_excludes_multiple_internal_networks(multi_network_tools):
    result = multi_network_tools.get_outbound_byte_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime(2026, 11, 20, 14, 0, tzinfo=timezone.utc),
        internal_cidr="192.168.1.0/24, 100.64.0.0/10",
    )
    assert result["current_outbound_bytes"] == 1000
    assert result["current_connection_count"] == 1
    assert result["current_evidence_ids"] == ["external"]


def test_lateral_statistics_includes_multiple_internal_networks(multi_network_tools):
    result = multi_network_tools.get_internal_lateral_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime(2026, 11, 20, 14, 0, tzinfo=timezone.utc),
        internal_cidr="192.168.1.0/24,100.64.0.0/10",
    )
    assert result["connection_count"] == 2
    assert result["unique_internal_destination_count"] == 2
    assert set(result["evidence_ids"]) == {"internal-lan", "internal-vpn"}


@pytest.mark.parametrize("cidr", ["", "192.168.1.0/24,", "invalid-cidr"])
def test_invalid_internal_network_configuration(multi_network_tools, cidr):
    with pytest.raises(ValueError):
        multi_network_tools.get_outbound_byte_statistics(
            source_ip="192.168.1.10",
            alert_time=datetime(2026, 11, 20, 14, 0, tzinfo=timezone.utc),
            internal_cidr=cidr,
        )


def test_external_source_rejected_with_multiple_networks(multi_network_tools):
    with pytest.raises(ValueError, match="Source IP must belong"):
        multi_network_tools.get_internal_lateral_statistics(
            source_ip="203.0.113.50",
            alert_time=datetime(2026, 11, 20, 14, 0, tzinfo=timezone.utc),
            internal_cidr="192.168.1.0/24,100.64.0.0/10",
        )
