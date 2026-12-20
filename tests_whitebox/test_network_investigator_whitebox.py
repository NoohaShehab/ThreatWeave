from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.modules.agents.network import agent as network_agent
from app.modules.agents.network.agent import (
    NetworkEvidenceError,
    NetworkLLMError,
    NetworkToolArgumentError,
    NetworkToolExecutionError,
    NetworkToolLimitError,
    investigate_network,
)
from app.modules.agents.network.repository import NetworkRepositoryError
from app.modules.agents.network.tools import NetworkTools
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.investigations import InvestigationResultSchema


def _make_network_alert(**overrides) -> AlertSchema:
    base = {
        "alert_id": "NET-ALT-1",
        "rule_id": "RULE-NET-1",
        "rule_type": "network",
        "alert_type": "port_scan",
        "severity": "medium",
        "timestamp": datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
        "source": Source(ip="192.168.1.50"),
        "target": Target(ip="10.0.0.20", asset="srv-01"),
        "evidence": [],
        "details": {},
    }
    base.update(overrides)
    return AlertSchema(**base)


def _make_conn_event(
    event_id: str = "net-1",
    *,
    source_ip: str = "192.168.1.50",
    destination_ip: str = "10.0.0.20",
    destination_port: int = 443,
    protocol: str = "tcp",
    connection_state: str = "SF",
    orig_bytes: int | None = 1200,
    resp_bytes: int | None = 600,
    ts_offset_seconds: int = -60,
) -> dict:
    ts = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc) + timedelta(
        seconds=ts_offset_seconds
    )
    return {
        "event_id": event_id,
        "timestamp": ts.isoformat(),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "protocol": protocol,
        "connection_state": connection_state,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
    }


def _make_repository(pair_events=None, source_events=None, raise_on_search=None):
    repo = Mock(spec=[
        "search_connections", "search_source_connections",
        "reset_data_quality", "get_data_quality",
    ])
    repo.search_connections.return_value = list(pair_events or [])
    repo.search_source_connections.return_value = list(source_events or [])
    repo.get_data_quality.return_value = {"missing_bytes_count": 0}
    if raise_on_search is not None:
        repo.search_connections.side_effect = raise_on_search
        repo.search_source_connections.side_effect = raise_on_search
    return repo


def _make_llm(responses):
    llm = Mock(spec=["bind_tools"])
    llm.bind_tools.return_value.invoke.side_effect = responses
    return llm


def _ai_msg(tool_calls=None, content="done"):
    return SimpleNamespace(tool_calls=tool_calls or [], content=content)


def _patch_report(monkeypatch):
    def _fake_report(*, alert_id, alert_type, events, stats, baseline_events=None):
        return InvestigationResultSchema(
            result_id="RES-NET-1",
            alert_id=alert_id,
            agent_id="network_agent",
            status="COMPLETED",
            findings=[f"Investigated {alert_type} across {len(events)} events."],
            evidence=events,
            confidence=0.8,
            recommended_actions=[],
            details={
                "statistics": stats,
                "baseline_events": baseline_events or [],
            },
        )

    report = Mock(side_effect=_fake_report)
    monkeypatch.setattr(network_agent, "build_network_report", report)
    return report


def _tool_call(name, call_id="c1", args=None):
    return {"name": name, "args": {} if args is None else args, "id": call_id}


@pytest.fixture(autouse=True)
def network_test_env(monkeypatch):
    monkeypatch.setenv("NETWORK_INTERNAL_CIDR", "192.168.1.0/24")
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "4")
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_CALLS", "12")


# Test 3: investigate_network()


def test_investigate_network_missing_target_ip():
    # Arrange
    alert = _make_network_alert(target=Target(ip=None, asset="srv-01"))
    # Act & Assert
    with pytest.raises(ValueError, match="target IP"):
        investigate_network(alert, _make_repository(), llm=_make_llm([]))


def test_investigate_network_naive_timestamp():
    # Arrange
    alert = _make_network_alert(timestamp=datetime(2026, 12, 17, 12, 0))
    # Act & Assert
    with pytest.raises(ValueError, match="timezone"):
        investigate_network(alert, _make_repository(), llm=_make_llm([]))


def test_investigate_network_invalid_env_budgets(monkeypatch):
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository()

    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "0")
    # Act & Assert
    with pytest.raises(ValueError, match="NETWORK_LLM_MAX_TOOL_ROUNDS"):
        investigate_network(alert, repo, llm=_make_llm([]))

    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "2")
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_CALLS", "0")
    with pytest.raises(ValueError, match="NETWORK_LLM_MAX_TOOL_CALLS"):
        investigate_network(alert, repo, llm=_make_llm([]))


def test_investigate_network_llm_failure_raises_network_llm_error():
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository()
    llm = _make_llm([RuntimeError("provider timeout")])

    # Act & Assert
    with pytest.raises(NetworkLLMError, match="LLM request failed"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_unapproved_tool_raises_value_error():
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository()
    llm = _make_llm([_ai_msg([_tool_call("evil_shell_tool")])])

    # Act & Assert
    with pytest.raises(ValueError, match="Unapproved network tool"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_tool_limit_exceeded(monkeypatch):
    # Arrange
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_CALLS", "1")
    alert = _make_network_alert()
    repo = _make_repository(pair_events=[_make_conn_event()])
    llm = _make_llm([
        _ai_msg([
            _tool_call("search_network_connections"),
            _tool_call("get_port_statistics", "c2"),
        ]),
    ])

    # Act & Assert
    with pytest.raises(NetworkToolLimitError, match="Maximum network tool calls"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_invalid_tool_args_raises_argument_error():
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository()
    llm = _make_llm([_ai_msg([_tool_call("search_network_connections", args="bad")])])

    # Act & Assert
    with pytest.raises(NetworkToolArgumentError, match="Invalid arguments"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_repository_error_raises_tool_execution_error():
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository(raise_on_search=NetworkRepositoryError("es down"))
    llm = _make_llm([_ai_msg([_tool_call("search_network_connections")])])

    # Act & Assert
    with pytest.raises(NetworkToolExecutionError, match="failed safely"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_unexpected_tool_error_raises_tool_execution_error():
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository(raise_on_search=RuntimeError("boom"))
    llm = _make_llm([_ai_msg([_tool_call("search_network_connections")])])

    # Act & Assert
    with pytest.raises(NetworkToolExecutionError, match="failed unexpectedly"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_budget_exhausted_final_llm_still_calls_tools(monkeypatch):
    # Arrange
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "1")
    alert = _make_network_alert()
    repo = _make_repository(pair_events=[_make_conn_event()])
    llm = _make_llm([_ai_msg([_tool_call("search_network_connections")]),
                   _ai_msg([_tool_call("get_port_statistics", "c2")])])

    # Act & Assert
    with pytest.raises(NetworkToolLimitError, match="Maximum LLM tool rounds"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_port_scan_filters_source_wide_and_caches_tool(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="port_scan")
    t = alert.timestamp
    pair_evt = _make_conn_event("evt-pair", source_ip="192.168.1.50", destination_ip="10.0.0.20")
    other_evt = _make_conn_event("evt-other", source_ip="192.168.1.50", destination_ip="10.0.0.99")
    repo = _make_repository(
        pair_events=[pair_evt],
        source_events=[pair_evt, other_evt],
    )
    llm = _make_llm([
        _ai_msg([
            _tool_call("search_network_connections"),
            _tool_call("search_network_connections", "c2"),
            _tool_call("search_source_connections", "c3"),
        ]),
        _ai_msg([], content="Port scan summary."),
    ])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    repo.search_connections.assert_called_once()  # second call served from tool_cache
    # port_scan uses [T-5m, T+5m] window
    assert repo.search_connections.call_args.kwargs["start_time"] == t - timedelta(minutes=5)
    assert repo.search_connections.call_args.kwargs["end_time"] == t + timedelta(minutes=5)
    assert [e["event_id"] for e in result.evidence] == ["evt-pair"]
    assert result.details["statistics"]["source_wide_context_excluded_count"] == 1


def test_investigate_network_stats_only_triggers_fallback_events(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="unusual_traffic")
    t = alert.timestamp
    evt = _make_conn_event("evt-u1")
    repo = _make_repository(source_events=[evt])
    llm = _make_llm([_ai_msg([_tool_call("get_traffic_rate_statistics")]),
                   _ai_msg([], content="Rate spike observed.")])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    assert len(result.evidence) == 1
    # unusual_traffic fallback uses [T-5m, T) window
    assert repo.search_source_connections.call_args.kwargs["start_time"] == t - timedelta(minutes=5)
    assert repo.search_source_connections.call_args.kwargs["end_time"] == t


def test_investigate_network_possible_exfiltration_missing_byte_stats_raises():
    # Arrange
    alert = _make_network_alert(alert_type="possible_exfiltration")
    repo = _make_repository(source_events=[_make_conn_event("evt-e1")])
    llm = _make_llm([_ai_msg([_tool_call("search_source_connections")]),
                   _ai_msg([], content="Done")])

    # Act & Assert
    with pytest.raises(NetworkEvidenceError, match="Outbound byte statistics"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_lateral_movement_happy_path(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert(
        alert_type="lateral_movement",
        source=Source(ip="192.168.1.50"),
        target=Target(ip="192.168.1.80", asset="dc-01"),
    )
    smb_evt = _make_conn_event(
        "evt-smb",
        source_ip="192.168.1.50",
        destination_ip="192.168.1.80",
        destination_port=445,
        protocol="tcp",
        connection_state="SF",
    )
    repo = _make_repository(source_events=[smb_evt])
    llm = _make_llm([_ai_msg([_tool_call("get_internal_lateral_statistics")]),
                   _ai_msg([], content="Lateral SMB observed.")])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-smb"]
    assert "get_internal_lateral_statistics" in {tool.name for tool in llm.bind_tools.call_args_list[0].args[0]}


def test_investigate_network_external_source_excludes_internal_tools(monkeypatch):
    # Arrange
    alert = _make_network_alert(
        alert_type="port_scan",
        source=Source(ip="198.51.100.77"),
        target=Target(ip="192.168.1.10"),
    )
    repo = _make_repository(pair_events=[])
    llm = _make_llm([_ai_msg([_tool_call("search_network_connections")]),
                   _ai_msg([], content="Done")])

    # Act & Assert
    with pytest.raises(NetworkEvidenceError, match="No network events retrieved"):
        investigate_network(alert, repo, llm=llm)

    # Assert
    assert "get_internal_lateral_statistics" not in {tool.name for tool in llm.bind_tools.call_args_list[0].args[0]}
    assert "get_outbound_byte_statistics" not in {tool.name for tool in llm.bind_tools.call_args_list[0].args[0]}


def test_investigate_network_possible_exfiltration_happy_path(monkeypatch):
    # Arrange: separate baseline and current windows, plus unrelated internal traffic.
    _patch_report(monkeypatch)
    alert = _make_network_alert(
        alert_type="possible_exfiltration", target=Target(ip="8.8.8.8"),
    )
    baseline = _make_conn_event("evt-base", destination_ip="8.8.8.8",
                                orig_bytes=100, ts_offset_seconds=-420)
    current = _make_conn_event("evt-exfil", destination_ip="8.8.8.8",
                               orig_bytes=1000, ts_offset_seconds=-30)
    internal = _make_conn_event("evt-internal", destination_ip="192.168.1.80",
                                orig_bytes=500, ts_offset_seconds=-30)
    repo = _make_repository()
    repo.search_source_connections.side_effect = [
        [baseline], [current, internal], [current, internal], [current, internal]
    ]
    llm = _make_llm([_ai_msg([_tool_call("get_outbound_byte_statistics")]), _ai_msg()])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    stats = result.details["statistics"]["tool_statistics"]["get_outbound_byte_statistics"]
    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-exfil"]
    assert stats["baseline_outbound_bytes"] == 100
    assert stats["current_outbound_bytes"] == 1000
    assert stats["volume_ratio"] == 10.0
    assert result.details["baseline_events"] == [baseline]
    assert result.evidence[0]["_evidence_scope"] == "source_external_destinations"
    assert repo.search_source_connections.call_count == 4
    t = alert.timestamp
    windows = [(c.kwargs["start_time"], c.kwargs["end_time"])
               for c in repo.search_source_connections.call_args_list]
    assert windows == [
        (t - timedelta(minutes=10), t - timedelta(minutes=5)),
        (t - timedelta(minutes=5), t),
        (t - timedelta(minutes=5), t),
        (t - timedelta(minutes=5), t),
    ]
    repo.search_connections.assert_not_called()


def test_investigate_network_normal_traffic_happy_path(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="normal_traffic")
    evt = _make_conn_event("evt-norm", destination_ip="10.0.0.99")
    repo = _make_repository(source_events=[evt])
    llm = _make_llm([_ai_msg([_tool_call("search_source_connections")]),
                   _ai_msg([], content="Normal traffic observed.")])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-norm"]


def test_investigate_network_lateral_movement_missing_stats_raises():
    # Arrange
    alert = _make_network_alert(alert_type="lateral_movement")
    repo = _make_repository(source_events=[_make_conn_event("evt-1")])
    llm = _make_llm([_ai_msg([_tool_call("search_source_connections")]),
                   _ai_msg([], content="Done")])

    # Act & Assert
    with pytest.raises(NetworkEvidenceError, match="Internal lateral statistics"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_tool_value_error_raises_argument_error():
    # Arrange
    alert = _make_network_alert()
    repo = _make_repository(raise_on_search=ValueError("bad param"))
    llm = _make_llm([_ai_msg([_tool_call("search_network_connections")])])

    # Act & Assert
    with pytest.raises(NetworkToolArgumentError, match="Invalid arguments"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_budget_exhausted_final_llm_error_raises(monkeypatch):
    # Arrange
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "1")
    alert = _make_network_alert()
    repo = _make_repository(pair_events=[_make_conn_event()])
    llm = _make_llm([
        _ai_msg([_tool_call("search_network_connections")]),
        RuntimeError("final llm timeout"),
    ])

    # Act & Assert
    with pytest.raises(NetworkLLMError, match="LLM request failed"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_budget_exhausted_final_llm_clean_conclusion(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "1")
    alert = _make_network_alert(alert_type="unusual_traffic")
    repo = _make_repository(source_events=[_make_conn_event("evt-u2")])
    llm = _make_llm([_ai_msg([_tool_call("search_source_connections")]),
                   _ai_msg([], content="Concluded on final turn.")])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    assert result.details["baseline_events"] == []


def test_investigate_network_minimal_repo_without_data_quality_hooks(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="port_scan")
    evt = _make_conn_event("evt-min")

    repo = Mock(spec=["search_connections", "search_source_connections"])
    repo.search_connections.return_value = [evt]
    repo.search_source_connections.return_value = [evt]

    llm = _make_llm([_ai_msg([_tool_call("search_network_connections")]),
                   _ai_msg([], content="Done")])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    assert "data_quality" not in result.details["statistics"]


def test_investigate_network_pair_fallback(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert()
    evt = _make_conn_event("evt-pair")
    repo = _make_repository(pair_events=[evt])
    llm = _make_llm([_ai_msg([_tool_call("get_port_statistics")]), _ai_msg()])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-pair"]
    assert result.evidence[0]["_evidence_scope"] == "source_destination_pair"
    assert repo.search_connections.call_count == 2
    repo.search_source_connections.assert_not_called()
    assert "get_port_statistics" in result.details["statistics"]["tool_statistics"]


def test_investigate_network_connection_statistics(monkeypatch):
    # Arrange
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="suspicious_connections")
    events = [_make_conn_event("e1", destination_port=443),
              _make_conn_event("e2", destination_port=22, connection_state="S0")]
    repo = _make_repository(pair_events=events)
    llm = _make_llm([_ai_msg([_tool_call("get_connection_statistics")]), _ai_msg()])

    # Act
    result = investigate_network(alert, repo, llm=llm)

    # Assert
    stats = result.details["statistics"]["tool_statistics"]["get_connection_statistics"]
    assert result.status == "COMPLETED"
    assert stats["total_connections"] == 2
    assert stats["port_counts"] == {443: 1, 22: 1}
    assert stats["connection_state_counts"] == {"SF": 1, "S0": 1}
    assert [e["event_id"] for e in result.evidence] == ["e1", "e2"]
    assert repo.search_connections.call_count == 2
    repo.search_source_connections.assert_not_called()


# Test 4: NetworkTools.get_internal_lateral_statistics()


def test_lateral_stats_rejects_external_source_ip():
    # Arrange
    tools = NetworkTools(_make_repository())
    # Act & Assert
    with pytest.raises(ValueError, match="internal network"):
        tools.get_internal_lateral_statistics(
            source_ip="8.8.8.8",
            alert_time=datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
            internal_cidr="192.168.1.0/24",
        )


def test_lateral_stats_rejects_naive_alert_time():
    # Arrange
    tools = NetworkTools(_make_repository())
    # Act & Assert
    with pytest.raises(ValueError, match="timezone"):
        tools.get_internal_lateral_statistics(
            source_ip="192.168.1.50",
            alert_time=datetime(2026, 12, 17, 12, 0),
            internal_cidr="192.168.1.0/24",
        )


def test_lateral_stats_filters_external_self_ports_and_non_tcp():
    # Arrange
    alert_time = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    events = [
        # Valid internal SMB (TCP 445)
        _make_conn_event("e1", source_ip="192.168.1.50", destination_ip="192.168.1.10", destination_port=445, protocol="TCP", connection_state="SF"),
        # Valid internal RDP (TCP 3389)
        _make_conn_event("e2", source_ip="192.168.1.50", destination_ip="192.168.1.20", destination_port=3389, protocol="tcp", connection_state="REJ"),
        # Excluded: external destination
        _make_conn_event("e3", source_ip="192.168.1.50", destination_ip="8.8.8.8", destination_port=445, protocol="tcp", connection_state="SF"),
        # Excluded: self-connection
        _make_conn_event("e4", source_ip="192.168.1.50", destination_ip="192.168.1.50", destination_port=445, protocol="tcp", connection_state="SF"),
        # Excluded: non-SMB/RDP port
        _make_conn_event("e5", source_ip="192.168.1.50", destination_ip="192.168.1.30", destination_port=22, protocol="tcp", connection_state="SF"),
        # Excluded: UDP protocol on port 445
        _make_conn_event("e6", source_ip="192.168.1.50", destination_ip="192.168.1.30", destination_port=445, protocol="udp", connection_state="S0"),
    ]
    repo = _make_repository(source_events=events)
    tools = NetworkTools(repo)

    # Act
    stats = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    # Assert
    assert repo.search_source_connections.call_args_list[0].kwargs["start_time"] == alert_time - timedelta(minutes=5)
    assert repo.search_source_connections.call_args_list[0].kwargs["end_time"] == alert_time
    assert stats["connection_count"] == 2
    assert stats["unique_internal_destination_count"] == 2
    assert stats["unique_internal_destination_ips"] == ["192.168.1.10", "192.168.1.20"]
    assert stats["destination_port_counts"] == {"445": 1, "3389": 1}
    assert stats["connection_state_counts"] == {"REJ": 1, "SF": 1}
    assert stats["evidence_ids"] == ["e1", "e2"]


def test_lateral_stats_empty_events_returns_zero_counts():
    # Arrange
    alert_time = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    tools = NetworkTools(_make_repository(source_events=[]))

    # Act
    stats = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    # Assert
    assert stats["connection_count"] == 0
    assert stats["unique_internal_destination_count"] == 0
    assert stats["destination_port_counts"] == {"445": 0, "3389": 0}
    assert stats["connection_state_counts"] == {}
    assert stats["evidence_ids"] == []
