from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from app.modules.agents.network.tools import NetworkTools


@pytest.fixture
def alert_time() -> datetime:
    return datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def mock_repo() -> Mock:
    return Mock(spec=["search_source_connections"])


@pytest.fixture
def network_tools(mock_repo: Mock) -> NetworkTools:
    return NetworkTools(mock_repo)


def _event(
    event_id: str,
    *,
    source_ip: str = "192.168.1.50",
    destination_ip: str = "8.8.8.8",
    destination_port: int = 443,
    protocol: str = "tcp",
    connection_state: str = "SF",
    orig_bytes: object = 1000,
) -> dict:
    return {
        "event_id": event_id,
        "timestamp": "2026-12-17T11:58:00+00:00",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "protocol": protocol,
        "connection_state": connection_state,
        "orig_bytes": orig_bytes,
    }


# ---------------------------------------------------------------------------
# Function 1: NetworkTools.get_outbound_byte_statistics()
# ---------------------------------------------------------------------------


def test_outbound_bytes_rejects_external_source_ip(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    external_ip = "8.8.8.8"

    # Act & Assert
    with pytest.raises(ValueError, match="internal network"):
        network_tools.get_outbound_byte_statistics(
            source_ip=external_ip,
            alert_time=alert_time,
            internal_cidr="192.168.1.0/24",
        )
    mock_repo.search_source_connections.assert_not_called()


def test_outbound_bytes_rejects_empty_internal_cidr(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    invalid_cidr = "192.168.1.0/24,"

    # Act & Assert
    with pytest.raises(ValueError, match="Internal CIDRs must be non-empty"):
        network_tools.get_outbound_byte_statistics(
            source_ip="192.168.1.50",
            alert_time=alert_time,
            internal_cidr=invalid_cidr,
        )
    mock_repo.search_source_connections.assert_not_called()


def test_outbound_bytes_rejects_naive_alert_time(
    network_tools: NetworkTools,
    mock_repo: Mock,
):
    # Arrange
    naive_time = datetime(2026, 12, 17, 12, 0)

    # Act & Assert
    with pytest.raises(ValueError, match="timezone"):
        network_tools.get_outbound_byte_statistics(
            source_ip="192.168.1.50",
            alert_time=naive_time,
            internal_cidr="192.168.1.0/24",
        )
    mock_repo.search_source_connections.assert_not_called()


def test_outbound_bytes_computes_ratio_and_excludes_internal_destinations(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    baseline_events = [
        _event("b-int", destination_ip="192.168.1.99", orig_bytes=9999),
        _event("b-ext", destination_ip="8.8.8.8", orig_bytes=1000),
    ]
    current_events = [
        _event("c-ext", destination_ip="1.1.1.1", orig_bytes=3500),
    ]
    mock_repo.search_source_connections.side_effect = [
        baseline_events,
        current_events,
    ]

    # Act
    stats = network_tools.get_outbound_byte_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    # Assert
    assert mock_repo.search_source_connections.call_count == 2
    first_call = mock_repo.search_source_connections.call_args_list[0].kwargs
    second_call = mock_repo.search_source_connections.call_args_list[1].kwargs
    assert first_call["start_time"] == alert_time - timedelta(minutes=10)
    assert first_call["end_time"] == alert_time - timedelta(minutes=5)
    assert second_call["start_time"] == alert_time - timedelta(minutes=5)
    assert second_call["end_time"] == alert_time
    assert stats["baseline_outbound_bytes"] == 1000
    assert stats["current_outbound_bytes"] == 3500
    assert stats["volume_ratio"] == 3.5
    assert stats["complete_byte_data"] is True
    assert stats["baseline_connection_count"] == 1
    assert stats["current_connection_count"] == 1
    assert stats["baseline_evidence_ids"] == ["b-ext"]
    assert stats["current_evidence_ids"] == ["c-ext"]


def test_outbound_bytes_zero_baseline_returns_none_ratio(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    mock_repo.search_source_connections.side_effect = [
        [],
        [_event("c-ext", destination_ip="8.8.4.4", orig_bytes=500)],
    ]

    # Act
    stats = network_tools.get_outbound_byte_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
    )

    # Assert
    assert stats["baseline_outbound_bytes"] == 0
    assert stats["current_outbound_bytes"] == 500
    assert stats["complete_byte_data"] is True
    assert stats["volume_ratio"] is None


def test_outbound_bytes_missing_bool_and_negative_values_mark_incomplete_data(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    baseline_events = [_event("b1", destination_ip="8.8.8.8", orig_bytes=100)]
    current_events = [
        _event("c-valid", destination_ip="1.1.1.1", orig_bytes=400),
        _event("c-none", destination_ip="1.1.1.1", orig_bytes=None),
        _event("c-bool", destination_ip="1.1.1.1", orig_bytes=True),
        _event("c-neg", destination_ip="1.1.1.1", orig_bytes=-10),
    ]
    mock_repo.search_source_connections.side_effect = [
        baseline_events,
        current_events,
    ]

    # Act
    stats = network_tools.get_outbound_byte_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
    )

    # Assert
    assert stats["current_outbound_bytes"] == 400
    assert stats["current_connection_count"] == 4
    assert stats["current_missing_bytes_count"] == 3
    assert stats["complete_byte_data"] is False
    assert stats["volume_ratio"] is None


def test_outbound_bytes_missing_baseline_bytes_returns_none_ratio(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    mock_repo.search_source_connections.side_effect = [
        [_event("b-none", destination_ip="8.8.8.8", orig_bytes=None)],
        [_event("c-ok", destination_ip="8.8.8.8", orig_bytes=1000)],
    ]

    # Act
    stats = network_tools.get_outbound_byte_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
    )

    # Assert
    assert stats["baseline_missing_bytes_count"] == 1
    assert stats["current_missing_bytes_count"] == 0
    assert stats["complete_byte_data"] is False
    assert stats["volume_ratio"] is None


def test_outbound_bytes_supports_multiple_internal_cidrs(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    mock_repo.search_source_connections.side_effect = [
        [_event("b-ok", source_ip="10.0.0.5", destination_ip="93.184.216.34", orig_bytes=500)],
        [
            _event("c-int", source_ip="10.0.0.5", destination_ip="192.168.1.20", orig_bytes=8000),
            _event("c-ext", source_ip="10.0.0.5", destination_ip="93.184.216.34", orig_bytes=2000),
        ],
    ]

    # Act
    stats = network_tools.get_outbound_byte_statistics(
        source_ip="10.0.0.5",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24, 10.0.0.0/8",
    )

    # Assert
    assert stats["internal_cidr"] == "192.168.1.0/24,10.0.0.0/8"
    assert stats["current_outbound_bytes"] == 2000
    assert stats["current_evidence_ids"] == ["c-ext"]
    assert stats["volume_ratio"] == 4.0


# ---------------------------------------------------------------------------
# Function 2: NetworkTools.get_internal_lateral_statistics()
# ---------------------------------------------------------------------------


def test_lateral_stats_rejects_external_source_ip(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    external_ip = "8.8.8.8"

    # Act & Assert
    with pytest.raises(ValueError, match="internal network"):
        network_tools.get_internal_lateral_statistics(
            source_ip=external_ip,
            alert_time=alert_time,
            internal_cidr="192.168.1.0/24",
        )
    mock_repo.search_source_connections.assert_not_called()


def test_lateral_stats_rejects_naive_alert_time(
    network_tools: NetworkTools,
    mock_repo: Mock,
):
    # Arrange
    naive_time = datetime(2026, 12, 17, 12, 0)

    # Act & Assert
    with pytest.raises(ValueError, match="timezone"):
        network_tools.get_internal_lateral_statistics(
            source_ip="192.168.1.50",
            alert_time=naive_time,
            internal_cidr="192.168.1.0/24",
        )
    mock_repo.search_source_connections.assert_not_called()


def test_lateral_stats_empty_events_returns_zero_counts(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    mock_repo.search_source_connections.return_value = []

    # Act
    stats = network_tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    # Assert
    assert stats["connection_count"] == 0
    assert stats["unique_internal_destination_count"] == 0
    assert stats["unique_internal_destination_ips"] == []
    assert stats["destination_port_counts"] == {"445": 0, "3389": 0}
    assert stats["connection_state_counts"] == {}
    assert stats["evidence_ids"] == []


def test_lateral_stats_filters_mixed_events_and_aggregates_smb_rdp(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    events = [
        _event("e-smb", destination_ip="192.168.1.10", destination_port=445, protocol="TCP", connection_state="SF"),
        _event("e-rdp", destination_ip="192.168.1.20", destination_port=3389, protocol="tcp", connection_state="REJ"),
        _event("e-ext", destination_ip="8.8.8.8", destination_port=445, protocol="tcp", connection_state="SF"),
        _event("e-self", destination_ip="192.168.1.50", destination_port=445, protocol="tcp", connection_state="SF"),
        _event("e-ssh", destination_ip="192.168.1.30", destination_port=22, protocol="tcp", connection_state="SF"),
        _event("e-udp", destination_ip="192.168.1.30", destination_port=445, protocol="udp", connection_state="S0"),
    ]
    mock_repo.search_source_connections.return_value = events

    # Act
    stats = network_tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    # Assert
    mock_repo.search_source_connections.assert_called_once_with(
        source_ip="192.168.1.50",
        start_time=alert_time - timedelta(minutes=5),
        end_time=alert_time,
    )
    assert stats["connection_count"] == 2
    assert stats["unique_internal_destination_count"] == 2
    assert stats["unique_internal_destination_ips"] == ["192.168.1.10", "192.168.1.20"]
    assert stats["destination_port_counts"] == {"445": 1, "3389": 1}
    assert stats["connection_state_counts"] == {"REJ": 1, "SF": 1}
    assert stats["evidence_ids"] == ["e-smb", "e-rdp"]


def test_lateral_stats_aggregates_repeated_ports_and_states(
    network_tools: NetworkTools,
    mock_repo: Mock,
    alert_time: datetime,
):
    # Arrange
    events = [
        _event("e1", destination_ip="192.168.1.10", destination_port=445, protocol="tcp", connection_state="SF"),
        _event("e2", destination_ip="192.168.1.11", destination_port=445, protocol="tcp", connection_state="SF"),
        _event("e3", destination_ip="192.168.1.12", destination_port=3389, protocol="tcp", connection_state="S0"),
    ]
    mock_repo.search_source_connections.return_value = events

    # Act
    stats = network_tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    # Assert
    assert stats["connection_count"] == 3
    assert stats["unique_internal_destination_count"] == 3
    assert stats["destination_port_counts"] == {"445": 2, "3389": 1}
    assert stats["connection_state_counts"] == {"S0": 1, "SF": 2}
    assert stats["evidence_ids"] == ["e1", "e2", "e3"]
