
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from langchain_core.messages import AIMessage

from app.schemas.alerts import AlertSchema, Source, Target
from app.modules.agents.network.agent import (
    investigate_network,
)
from app.modules.agents.network.repository import (
    DummyNetworkRepository,
)

from app.modules.agents.network.exceptions import (
    NetworkEvidenceError,
    NetworkLLMError,
    NetworkToolLimitError,
    NetworkToolArgumentError,
    NetworkToolExecutionError,
)

FIXTURE_DIR = (
    Path(__file__).parent / "fixtures" / "network"
)

@pytest.fixture(autouse=True)
def isolate_network_settings(monkeypatch):
    """Keep dummy investigations independent of local .env settings."""
    monkeypatch.setenv("NETWORK_INTERNAL_CIDR", "192.168.1.0/24")
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "4")
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_CALLS", "12")


def make_alert(
    alert_type="port_scan",
    target_ip="192.0.2.20",
    timestamp=None,
):
    return AlertSchema(
        alert_id="ALT-NET-001",
        rule_id="RULE-NETWORK",
        rule_type="network",
        alert_type=alert_type,
        severity="medium",
        timestamp=(
            timestamp if timestamp is not None
            else datetime(
                2026, 11, 20, 10, 0, 10,
                tzinfo=timezone.utc,
            )
        ),
        source=Source(ip="192.0.2.10"),
        target=Target(ip=target_ip),
    )

def make_mock_llm(tool_names):
    mock_llm = MagicMock()

    selected_tools = AIMessage(
        content="",
        tool_calls=[
            {
                "name": name,
                "args": {},
                "id": f"call-{i}",
            }
            for i, name in enumerate(tool_names)
        ],
    )

    finished = AIMessage(
        content="Investigation finished.",
    )

    mock_llm.bind_tools.return_value.invoke.side_effect = [
        selected_tools,
        finished,
    ]

    return mock_llm

def test_agent_executes_llm_selected_port_tools():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    mock_llm = make_mock_llm([
        "search_network_connections",
        "get_port_statistics",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-result"

        result = investigate_network(
            alert=make_alert(),
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-result"

        kwargs = mock_report.call_args.kwargs

        assert len(kwargs["events"]) == 6
        assert kwargs["stats"]["unique_port_count"] == 6
        assert kwargs["stats"]["observed_span_seconds"] == 15.0
        assert kwargs["alert_type"] == "port_scan"

        assert mock_llm.bind_tools.call_count == 2

def test_agent_executes_llm_selected_host_tools():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "host_scan.json"
    )

    mock_llm = make_mock_llm([
        "search_source_connections",
        "get_host_statistics",
    ])

    alert = make_alert(
        alert_type="host_scan",
        target_ip="192.0.2.21",
        timestamp=datetime(
            2026, 11, 20, 11, 0, 10,
            tzinfo=timezone.utc,
        ),
    )

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-host-result"

        result = investigate_network(
            alert=alert,
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-host-result"

        kwargs = mock_report.call_args.kwargs

        assert len(kwargs["events"]) == 5
        assert kwargs["stats"]["unique_destination_count"] == 5
        assert kwargs["stats"]["unique_port_count"] == 1
        assert kwargs["stats"]["observed_span_seconds"] == 12.0
        assert kwargs["alert_type"] == "host_scan"

def test_agent_rejects_missing_target_ip():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    with pytest.raises(
        ValueError,
        match="requires a target IP",
    ):
        investigate_network(
            alert=make_alert(target_ip=None),
            repository=repository,
        )

def test_agent_rejects_naive_timestamp():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    with pytest.raises(
        ValueError,
        match="must include timezone",
    ):
        investigate_network(
            alert=make_alert(
                timestamp=datetime(
                    2026, 11, 20, 10, 0, 10
                )
            ),
            repository=repository,
        )

def test_agent_rejects_unapproved_tool():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    mock_llm = make_mock_llm([
        "delete_firewall_rules"
    ])

    with pytest.raises(
        ValueError,
        match="Unapproved network tool",
    ):
        investigate_network(
            alert=make_alert(),
            repository=repository,
            llm=mock_llm,
        )


def test_agent_rejects_empty_evidence(tmp_path):
    import json

    empty_file = tmp_path / "empty_logs.json"
    empty_file.write_text(
        json.dumps([]),
        encoding="utf-8",
    )

    repository = DummyNetworkRepository(empty_file)

    mock_llm = make_mock_llm([
        "search_network_connections",
        "get_port_statistics",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:

        with pytest.raises(
            NetworkEvidenceError,
            match="No network events retrieved",
        ):
            investigate_network(
                alert=make_alert(),
                repository=repository,
                llm=mock_llm,
            )

        mock_report.assert_not_called()



def test_agent_stops_at_max_tool_rounds(monkeypatch):
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    mock_llm = MagicMock()

    # Simulate an LLM that keeps requesting a tool
    # instead of finishing the investigation.
    repeated_tool_call = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "search_network_connections",
                "args": {},
                "id": "call-repeated",
            }
        ],
    )

    mock_llm.bind_tools.return_value.invoke.return_value = (
        repeated_tool_call
    )

    monkeypatch.setenv(
        "NETWORK_LLM_MAX_TOOL_ROUNDS",
        "2",
    )

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:

        with pytest.raises(
            NetworkToolLimitError,
            match="Maximum LLM tool rounds reached",
        ):
            investigate_network(
                alert=make_alert(),
                repository=repository,
                llm=mock_llm,
            )

        assert (
            mock_llm.bind_tools.return_value.invoke.call_count
            == 3
        )

        assert mock_llm.bind_tools.call_args.kwargs["tool_choice"] == "none"

        mock_report.assert_not_called()


def test_agent_does_not_complete_when_llm_fails():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    mock_llm = MagicMock()

    # Simulate an LLM provider failure or timeout.
    mock_llm.bind_tools.return_value.invoke.side_effect = (
        TimeoutError("Groq request timed out")
    )

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:

        with pytest.raises(
            NetworkLLMError,
            match="Network investigation LLM request failed",
        )as exc_info:
            investigate_network(
                alert=make_alert(),
                repository=repository,
                llm=mock_llm,
            )
            assert isinstance(
                exc_info.value.__cause__,
                TimeoutError,
            )

        mock_report.assert_not_called()



def test_agent_reuses_repeated_tool_results():
    repository = MagicMock(
        wraps=DummyNetworkRepository(
            FIXTURE_DIR / "port_scan.json"
        )
    )

    mock_llm = MagicMock()

    first_response = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "search_network_connections",
                "args": {},
                "id": "call-1",
            }
        ],
    )

    second_response = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "search_network_connections",
                "args": {},
                "id": "call-2",
            }
        ],
    )

    final_response = AIMessage(
        content="Investigation finished.",
    )

    mock_llm.bind_tools.return_value.invoke.side_effect = [
        first_response,
        second_response,
        final_response,
    ]

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:

        mock_report.return_value = "mock-result"

        result = investigate_network(
            alert=make_alert(),
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-result"

        # Same exact search should execute only once.
        assert repository.search_connections.call_count == 1

        # But the LLM still received a response for each tool call.
        assert mock_llm.bind_tools.return_value.invoke.call_count == 3


def test_agent_investigates_suspicious_connections():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "suspicious_connections.json"
    )

    mock_llm = make_mock_llm([
        "search_network_connections",
        "get_connection_statistics",
    ])

    alert = make_alert(
        alert_type="suspicious_connection",
        timestamp=datetime(
            2026, 11, 20, 12, 0, 5,
            tzinfo=timezone.utc,
        ),
    )

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-suspicious-result"

        result = investigate_network(
            alert=alert,
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-suspicious-result"

        kwargs = mock_report.call_args.kwargs

        assert kwargs["alert_type"] == "suspicious_connection"
        assert len(kwargs["events"]) == 3
        assert kwargs["stats"]["total_connections"] == 3

        connection_stats = kwargs["stats"]["tool_statistics"][
            "get_connection_statistics"
        ]

        assert connection_stats["port_counts"] == {4444: 3}
        assert connection_stats["connection_state_counts"] == {
            "S1": 3
        }

        assert {
            event["event_id"]
            for event in kwargs["events"]
        } == {
            "susp-001",
            "susp-002",
            "susp-003",
        }


def test_agent_investigates_unusual_traffic():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "unusual_traffic.json"
    )

    mock_llm = make_mock_llm([
        "get_traffic_rate_statistics",
        "search_source_connections",
    ])

    alert = make_alert(
        alert_type="unusual_traffic",
        timestamp=datetime(
            2026, 11, 20, 12, 0,
            tzinfo=timezone.utc,
        ),
    )

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-traffic-result"

        result = investigate_network(
            alert=alert,
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-traffic-result"

        kwargs = mock_report.call_args.kwargs

        assert kwargs["alert_type"] == "unusual_traffic"

        # Only current-window events are included as raw evidence.
        assert {
            event["event_id"]
            for event in kwargs["events"]
        } == {
            "traffic-003",
            "traffic-004",
            "traffic-005",
            "traffic-006",
        }
        assert {
            event["event_id"]
            for event in kwargs["baseline_events"]
        } == {
            "traffic-001",
            "traffic-002",
        }

        stats = kwargs["stats"]

        assert stats["total_connections"] == 4

        rate_stats = stats["tool_statistics"][
            "get_traffic_rate_statistics"
        ]

        assert rate_stats["baseline_connections"] == 2
        assert rate_stats["current_connections"] == 4
        assert rate_stats["rate_ratio"] == 2.0



def test_agent_ignores_llm_supplied_tool_arguments():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )

    mock_llm = make_mock_llm([])

    mock_llm.bind_tools.return_value.invoke.side_effect = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "search_network_connections",
                    "args": {
                        "source_ip": "203.0.113.99",
                        "destination_ip": "203.0.113.88",
                    },
                    "id": "call-untrusted-args",
                }
            ],
        ),
        AIMessage(
            content="Investigation finished.",
        ),
    ]

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-result"

        result = investigate_network(
            alert=make_alert(),
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-result"

        events = mock_report.call_args.kwargs["events"]

        assert len(events) == 6
        assert all(
            event["source_ip"] == "192.0.2.10"
            and event["destination_ip"] == "192.0.2.20"
            for event in events
        )


def test_agent_converts_unexpected_tool_failure():
    repository = MagicMock()
    repository.search_connections.side_effect = (
        RuntimeError("repository unavailable")
    )

    mock_llm = make_mock_llm([
        "search_network_connections",
    ])

    with pytest.raises(
        NetworkToolExecutionError,
        match="failed unexpectedly",
    ):
        investigate_network(
            alert=make_alert(),
            repository=repository,
            llm=mock_llm,
        )


def test_agent_enforces_total_tool_call_limit(monkeypatch):
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "port_scan.json"
    )
    mock_llm = MagicMock()
    mock_llm.bind_tools.return_value.invoke.return_value = AIMessage(
        content="",
        tool_calls=[
            {
                "name": "search_network_connections",
                "args": {},
                "id": "call-1",
            },
            {
                "name": "get_port_statistics",
                "args": {},
                "id": "call-2",
            },
        ],
    )
    monkeypatch.setenv(
        "NETWORK_LLM_MAX_TOOL_CALLS",
        "1",
    )

    with pytest.raises(
        NetworkToolLimitError,
        match="Maximum network tool calls reached",
    ):
        investigate_network(
            alert=make_alert(),
            repository=repository,
            llm=mock_llm,
        )


def test_agent_investigates_possible_exfiltration():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "possible_exfiltration.json"
    )

    alert = AlertSchema(
        alert_id="ALT-EXFIL-001",
        rule_id="RULE-EXFIL",
        rule_type="network",
        alert_type="possible_exfiltration",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 14, 0, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="203.0.113.50"),
    )

    mock_llm = make_mock_llm([
        "get_outbound_byte_statistics",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-exfil-result"

        result = investigate_network(
            alert=alert,
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-exfil-result"

        kwargs = mock_report.call_args.kwargs

        assert kwargs["alert_type"] == "possible_exfiltration"

        assert [
            event["event_id"]
            for event in kwargs["events"]
        ] == [
            "exfil-003",
            "exfil-004",
            "exfil-005",
            "exfil-006",
        ]

        assert [
            event["event_id"]
            for event in kwargs["baseline_events"]
        ] == [
            "exfil-001",
            "exfil-002",
        ]

        assert all(
            event["_evidence_scope"]
            == "source_external_destinations"
            for event in kwargs["events"]
        )

        byte_stats = kwargs["stats"]["tool_statistics"][
            "get_outbound_byte_statistics"
        ]

        assert byte_stats["baseline_outbound_bytes"] == 250_000
        assert byte_stats["current_outbound_bytes"] == 10_000_000
        assert byte_stats["volume_ratio"] == 40.0


def test_exfiltration_requires_byte_statistics():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "possible_exfiltration.json"
    )

    alert = AlertSchema(
        alert_id="ALT-EXFIL-001",
        rule_id="RULE-EXFIL",
        rule_type="network",
        alert_type="possible_exfiltration",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 14, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="203.0.113.50"),
    )

    # The LLM selects a search tool, but not the byte statistics tool.
    mock_llm = make_mock_llm([
        "search_source_connections",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        with pytest.raises(
            NetworkEvidenceError,
            match="Outbound byte statistics are required",
        ):
            investigate_network(
                alert=alert,
                repository=repository,
                llm=mock_llm,
            )

        mock_report.assert_not_called()

def test_agent_investigates_lateral_movement():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "lateral_movement.json"
    )

    alert = AlertSchema(
        alert_id="ALT-LATERAL-001",
        rule_id="RULE-LATERAL",
        rule_type="network",
        alert_type="lateral_movement",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 16, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="192.168.1.20"),
    )

    mock_llm = make_mock_llm([
        "get_internal_lateral_statistics",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-lateral-result"

        result = investigate_network(
            alert=alert,
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-lateral-result"

        kwargs = mock_report.call_args.kwargs
        assert kwargs["alert_type"] == "lateral_movement"

        assert {
            event["event_id"] for event in kwargs["events"]
        } == {
            "lateral-001",
            "lateral-002",
            "lateral-003",
            "lateral-004",
            "lateral-005",
            "lateral-006",
        }

        assert all(
            event["_evidence_scope"] == "source_internal_smb_rdp"
            for event in kwargs["events"]
        )

        lateral_stats = kwargs["stats"]["tool_statistics"][
            "get_internal_lateral_statistics"
        ]

        assert lateral_stats["connection_count"] == 6
        assert lateral_stats["unique_internal_destination_count"] == 6


def test_lateral_movement_requires_internal_statistics():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "lateral_movement.json"
    )

    alert = AlertSchema(
        alert_id="ALT-LATERAL-001",
        rule_id="RULE-LATERAL",
        rule_type="network",
        alert_type="lateral_movement",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 16, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="192.168.1.20"),
    )

    mock_llm = make_mock_llm([
        "search_source_connections",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        with pytest.raises(
            NetworkEvidenceError,
            match="Internal lateral statistics are required",
        ):
            investigate_network(
                alert=alert,
                repository=repository,
                llm=mock_llm,
            )

        mock_report.assert_not_called()

def test_agent_normal_traffic_collects_all_source_connections():
    repository = DummyNetworkRepository(
        FIXTURE_DIR / "normal_traffic.json"
    )

    alert = AlertSchema(
        alert_id="ALT-NORMAL-001",
        rule_id="RULE-NORMAL",
        rule_type="network",
        alert_type="normal_traffic",
        severity="low",
        timestamp=datetime(
            2026, 11, 20, 17, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="203.0.113.10"),
    )

    # Simulate the LLM selecting a source-target-only tool.
    mock_llm = make_mock_llm([
        "search_network_connections",
    ])

    with patch(
        "app.modules.agents.network.agent.build_network_report"
    ) as mock_report:
        mock_report.return_value = "mock-normal-result"

        result = investigate_network(
            alert=alert,
            repository=repository,
            llm=mock_llm,
        )

        assert result == "mock-normal-result"

        kwargs = mock_report.call_args.kwargs

        assert kwargs["alert_type"] == "normal_traffic"

        assert {
            event["event_id"]
            for event in kwargs["events"]
        } == {
            "normal-001",
            "normal-002",
            "normal-003",
        }

        assert all(
            event["_evidence_scope"] == "source_wide"
            for event in kwargs["events"]
        )

        assert kwargs["stats"]["total_connections"] == 3
        assert kwargs["stats"]["unique_destination_count"] == 3