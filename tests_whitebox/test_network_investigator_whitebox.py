from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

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


class FakeNetworkRepository:
    def __init__(self, pair_events=None, source_events=None, raise_on_search=None):
        self.pair_events = pair_events if pair_events is not None else []
        self.source_events = source_events if source_events is not None else []
        self.raise_on_search = raise_on_search
        self.pair_calls = []
        self.source_calls = []
        self.reset_called = False

    def reset_data_quality(self):
        self.reset_called = True

    def get_data_quality(self):
        return {"missing_bytes_count": 0}

    def search_connections(self, *, source_ip, destination_ip, start_time, end_time):
        self.pair_calls.append((source_ip, destination_ip, start_time, end_time))
        if self.raise_on_search is not None:
            raise self.raise_on_search
        return list(self.pair_events)

    def search_source_connections(self, *, source_ip, start_time, end_time):
        self.source_calls.append((source_ip, start_time, end_time))
        if self.raise_on_search is not None:
            raise self.raise_on_search
        return list(self.source_events)


class FakeLLM:
    def __init__(self, responses):
        self._responses = list(responses)
        self.bound_tools_history = []

    def bind_tools(self, tools, tool_choice="auto"):
        self.bound_tools_history.append(([t.name for t in tools], tool_choice))
        outer = self

        class _Bound:
            def invoke(self, _messages):
                if not outer._responses:
                    raise RuntimeError("No more fake LLM responses")
                nxt = outer._responses.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                return nxt

        return _Bound()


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

    monkeypatch.setattr(network_agent, "build_network_report", _fake_report)


# ---------------------------------------------------------------------------
# Test 3: investigate_network()
# ---------------------------------------------------------------------------


def test_investigate_network_missing_target_ip():
    alert = _make_network_alert(target=Target(ip=None, asset="srv-01"))
    with pytest.raises(ValueError, match="target IP"):
        investigate_network(alert, FakeNetworkRepository(), llm=FakeLLM([]))


def test_investigate_network_naive_timestamp():
    alert = _make_network_alert(timestamp=datetime(2026, 12, 17, 12, 0))
    with pytest.raises(ValueError, match="timezone"):
        investigate_network(alert, FakeNetworkRepository(), llm=FakeLLM([]))


def test_investigate_network_invalid_env_budgets(monkeypatch):
    alert = _make_network_alert()
    repo = FakeNetworkRepository()

    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "0")
    with pytest.raises(ValueError, match="NETWORK_LLM_MAX_TOOL_ROUNDS"):
        investigate_network(alert, repo, llm=FakeLLM([]))

    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "2")
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_CALLS", "0")
    with pytest.raises(ValueError, match="NETWORK_LLM_MAX_TOOL_CALLS"):
        investigate_network(alert, repo, llm=FakeLLM([]))


def test_investigate_network_llm_failure_raises_network_llm_error():
    alert = _make_network_alert()
    repo = FakeNetworkRepository()
    llm = FakeLLM([RuntimeError("provider timeout")])

    with pytest.raises(NetworkLLMError, match="LLM request failed"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_unapproved_tool_raises_value_error():
    alert = _make_network_alert()
    repo = FakeNetworkRepository()
    llm = FakeLLM([
        _ai_msg([{"name": "evil_shell_tool", "args": {}, "id": "c1"}]),
    ])

    with pytest.raises(ValueError, match="Unapproved network tool"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_tool_limit_exceeded(monkeypatch):
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_CALLS", "1")
    alert = _make_network_alert()
    repo = FakeNetworkRepository(pair_events=[_make_conn_event()])
    llm = FakeLLM([
        _ai_msg([
            {"name": "search_network_connections", "args": {}, "id": "c1"},
            {"name": "get_port_statistics", "args": {}, "id": "c2"},
        ]),
    ])

    with pytest.raises(NetworkToolLimitError, match="Maximum network tool calls"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_invalid_tool_args_raises_argument_error():
    alert = _make_network_alert()
    repo = FakeNetworkRepository()
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": "bad", "id": "c1"}]),
    ])

    with pytest.raises(NetworkToolArgumentError, match="Invalid arguments"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_repository_error_raises_tool_execution_error():
    alert = _make_network_alert()
    repo = FakeNetworkRepository(raise_on_search=NetworkRepositoryError("es down"))
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
    ])

    with pytest.raises(NetworkToolExecutionError, match="failed safely"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_unexpected_tool_error_raises_tool_execution_error():
    alert = _make_network_alert()
    repo = FakeNetworkRepository(raise_on_search=RuntimeError("boom"))
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
    ])

    with pytest.raises(NetworkToolExecutionError, match="failed unexpectedly"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_budget_exhausted_final_llm_still_calls_tools(monkeypatch):
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "1")
    alert = _make_network_alert()
    repo = FakeNetworkRepository(pair_events=[_make_conn_event()])
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
        _ai_msg([{"name": "get_port_statistics", "args": {}, "id": "c2"}]),
    ])

    with pytest.raises(NetworkToolLimitError, match="Maximum LLM tool rounds"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_port_scan_filters_source_wide_and_caches_tool(monkeypatch):
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="port_scan")
    t = alert.timestamp
    pair_evt = _make_conn_event("evt-pair", source_ip="192.168.1.50", destination_ip="10.0.0.20")
    other_evt = _make_conn_event("evt-other", source_ip="192.168.1.50", destination_ip="10.0.0.99")
    repo = FakeNetworkRepository(
        pair_events=[pair_evt],
        source_events=[pair_evt, other_evt],
    )
    llm = FakeLLM([
        _ai_msg([
            {"name": "search_network_connections", "args": {}, "id": "c1"},
            {"name": "search_network_connections", "args": {}, "id": "c2"},
            {"name": "search_source_connections", "args": {}, "id": "c3"},
        ]),
        _ai_msg([], content="Port scan summary."),
    ])

    result = investigate_network(alert, repo, llm=llm)

    assert result.status == "COMPLETED"
    assert len(repo.pair_calls) == 1  # second call served from tool_cache
    # port_scan uses [T-5m, T+5m] window
    assert repo.pair_calls[0][2] == t - timedelta(minutes=5)
    assert repo.pair_calls[0][3] == t + timedelta(minutes=5)
    assert [e["event_id"] for e in result.evidence] == ["evt-pair"]
    assert result.details["statistics"]["source_wide_context_excluded_count"] == 1


def test_investigate_network_stats_only_triggers_fallback_events(monkeypatch):
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="unusual_traffic")
    t = alert.timestamp
    evt = _make_conn_event("evt-u1")
    repo = FakeNetworkRepository(source_events=[evt])
    llm = FakeLLM([
        _ai_msg([{"name": "get_traffic_rate_statistics", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Rate spike observed."),
    ])

    result = investigate_network(alert, repo, llm=llm)

    assert result.status == "COMPLETED"
    assert len(result.evidence) == 1
    # unusual_traffic fallback uses [T-5m, T) window
    assert repo.source_calls[-1][1] == t - timedelta(minutes=5)
    assert repo.source_calls[-1][2] == t


def test_investigate_network_possible_exfiltration_missing_byte_stats_raises():
    alert = _make_network_alert(alert_type="possible_exfiltration")
    repo = FakeNetworkRepository(source_events=[_make_conn_event("evt-e1")])
    llm = FakeLLM([
        _ai_msg([{"name": "search_source_connections", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Done"),
    ])

    with pytest.raises(NetworkEvidenceError, match="Outbound byte statistics"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_lateral_movement_happy_path(monkeypatch):
    _patch_report(monkeypatch)
    monkeypatch.setenv("NETWORK_INTERNAL_CIDR", "192.168.1.0/24")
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
    repo = FakeNetworkRepository(source_events=[smb_evt])
    llm = FakeLLM([
        _ai_msg([{"name": "get_internal_lateral_statistics", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Lateral SMB observed."),
    ])

    result = investigate_network(alert, repo, llm=llm)

    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-smb"]
    assert "get_internal_lateral_statistics" in llm.bound_tools_history[0][0]


def test_investigate_network_external_source_excludes_internal_tools(monkeypatch):
    monkeypatch.setenv("NETWORK_INTERNAL_CIDR", "192.168.1.0/24")
    alert = _make_network_alert(
        alert_type="port_scan",
        source=Source(ip="198.51.100.77"),
        target=Target(ip="192.168.1.10"),
    )
    repo = FakeNetworkRepository(pair_events=[])
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Done"),
    ])

    with pytest.raises(NetworkEvidenceError, match="No network events retrieved"):
        investigate_network(alert, repo, llm=llm)

    assert "get_internal_lateral_statistics" not in llm.bound_tools_history[0][0]
    assert "get_outbound_byte_statistics" not in llm.bound_tools_history[0][0]


# ---------------------------------------------------------------------------
# Test 4: NetworkTools.get_internal_lateral_statistics()
# ---------------------------------------------------------------------------


def test_lateral_stats_rejects_external_source_ip():
    tools = NetworkTools(FakeNetworkRepository())
    with pytest.raises(ValueError, match="internal network"):
        tools.get_internal_lateral_statistics(
            source_ip="8.8.8.8",
            alert_time=datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
            internal_cidr="192.168.1.0/24",
        )


def test_lateral_stats_rejects_naive_alert_time():
    tools = NetworkTools(FakeNetworkRepository())
    with pytest.raises(ValueError, match="timezone"):
        tools.get_internal_lateral_statistics(
            source_ip="192.168.1.50",
            alert_time=datetime(2026, 12, 17, 12, 0),
            internal_cidr="192.168.1.0/24",
        )


def test_lateral_stats_filters_external_self_ports_and_non_tcp():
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
    repo = FakeNetworkRepository(source_events=events)
    tools = NetworkTools(repo)

    stats = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    assert repo.source_calls[0][1] == alert_time - timedelta(minutes=5)
    assert repo.source_calls[0][2] == alert_time
    assert stats["connection_count"] == 2
    assert stats["unique_internal_destination_count"] == 2
    assert stats["unique_internal_destination_ips"] == ["192.168.1.10", "192.168.1.20"]
    assert stats["destination_port_counts"] == {"445": 1, "3389": 1}
    assert stats["connection_state_counts"] == {"REJ": 1, "SF": 1}
    assert stats["evidence_ids"] == ["e1", "e2"]


def test_lateral_stats_empty_events_returns_zero_counts():
    alert_time = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    tools = NetworkTools(FakeNetworkRepository(source_events=[]))

    stats = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.50",
        alert_time=alert_time,
        internal_cidr="192.168.1.0/24",
    )

    assert stats["connection_count"] == 0
    assert stats["unique_internal_destination_count"] == 0
    assert stats["destination_port_counts"] == {"445": 0, "3389": 0}
    assert stats["connection_state_counts"] == {}
    assert stats["evidence_ids"] == []


def test_investigate_network_possible_exfiltration_happy_path(monkeypatch):
    _patch_report(monkeypatch)
    monkeypatch.setenv("NETWORK_INTERNAL_CIDR", "192.168.1.0/24")
    alert = _make_network_alert(
        alert_type="possible_exfiltration",
        source=Source(ip="192.168.1.50"),
        target=Target(ip="8.8.8.8"),
    )
    ext_evt = _make_conn_event(
        "evt-exfil",
        source_ip="192.168.1.50",
        destination_ip="8.8.8.8",
        orig_bytes=500000,
        ts_offset_seconds=-30,
    )
    repo = FakeNetworkRepository(source_events=[ext_evt])
    llm = FakeLLM([
        _ai_msg([{"name": "get_outbound_byte_statistics", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Exfiltration volume spike."),
    ])

    result = investigate_network(alert, repo, llm=llm)

    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-exfil"]


def test_investigate_network_normal_traffic_happy_path(monkeypatch):
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="normal_traffic")
    evt = _make_conn_event("evt-norm", destination_ip="10.0.0.99")
    repo = FakeNetworkRepository(source_events=[evt])
    llm = FakeLLM([
        _ai_msg([{"name": "search_source_connections", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Normal traffic observed."),
    ])

    result = investigate_network(alert, repo, llm=llm)

    assert result.status == "COMPLETED"
    assert [e["event_id"] for e in result.evidence] == ["evt-norm"]


def test_investigate_network_lateral_movement_missing_stats_raises():
    alert = _make_network_alert(alert_type="lateral_movement")
    repo = FakeNetworkRepository(source_events=[_make_conn_event("evt-1")])
    llm = FakeLLM([
        _ai_msg([{"name": "search_source_connections", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Done"),
    ])

    with pytest.raises(NetworkEvidenceError, match="Internal lateral statistics"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_tool_value_error_raises_argument_error():
    alert = _make_network_alert()
    repo = FakeNetworkRepository(raise_on_search=ValueError("bad param"))
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
    ])

    with pytest.raises(NetworkToolArgumentError, match="Invalid arguments"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_budget_exhausted_final_llm_error_raises(monkeypatch):
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "1")
    alert = _make_network_alert()
    repo = FakeNetworkRepository(pair_events=[_make_conn_event()])
    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
        RuntimeError("final llm timeout"),
    ])

    with pytest.raises(NetworkLLMError, match="LLM request failed"):
        investigate_network(alert, repo, llm=llm)


def test_investigate_network_budget_exhausted_final_llm_clean_conclusion(monkeypatch):
    _patch_report(monkeypatch)
    monkeypatch.setenv("NETWORK_LLM_MAX_TOOL_ROUNDS", "1")
    alert = _make_network_alert(alert_type="unusual_traffic")
    repo = FakeNetworkRepository(source_events=[_make_conn_event("evt-u2")])
    llm = FakeLLM([
        _ai_msg([{"name": "search_source_connections", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Concluded on final turn."),
    ])

    result = investigate_network(alert, repo, llm=llm)

    assert result.status == "COMPLETED"
    assert result.details["baseline_events"] == []


def test_investigate_network_minimal_repo_without_data_quality_hooks(monkeypatch):
    _patch_report(monkeypatch)
    alert = _make_network_alert(alert_type="port_scan")
    evt = _make_conn_event("evt-min")

    class MinimalRepo:
        def search_connections(self, **_kwargs):
            return [evt]

        def search_source_connections(self, **_kwargs):
            return [evt]

    llm = FakeLLM([
        _ai_msg([{"name": "search_network_connections", "args": {}, "id": "c1"}]),
        _ai_msg([], content="Done"),
    ])

    result = investigate_network(alert, MinimalRepo(), llm=llm)

    assert result.status == "COMPLETED"
    assert "data_quality" not in result.details["statistics"]
