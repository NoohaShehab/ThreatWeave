
from unittest.mock import MagicMock, patch

import pytest

from app.modules.agents.network.report import (
    build_network_report,
    EvidenceFinding,
    NetworkDraft,
)
from app.modules.agents.network.exceptions import NetworkLLMError
from app.modules.agents.network.llm import build_network_llm


def test_network_llm_uses_groq_defaults(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.delenv("NETWORK_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("NETWORK_LLM_MODEL", raising=False)

    with patch(
        "app.modules.agents.network.llm.init_chat_model"
    ) as init_chat_model:
        build_network_llm()

    init_chat_model.assert_called_once()
    assert init_chat_model.call_args.kwargs["model_provider"] == "groq"
    assert init_chat_model.call_args.kwargs["model"] == "openai/gpt-oss-20b"


def test_network_llm_uses_configured_provider_and_model(monkeypatch):
    monkeypatch.setenv("NETWORK_LLM_PROVIDER", "openai")
    monkeypatch.setenv("NETWORK_LLM_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    with patch(
        "app.modules.agents.network.llm.init_chat_model"
    ) as init_chat_model:
        build_network_llm()

    assert init_chat_model.call_args.kwargs["model_provider"] == "openai"
    assert init_chat_model.call_args.kwargs["model"] == "gpt-4o-mini"

def test_report_rejects_unknown_evidence_id():
    events = [
        {
            "event_id": "zeek-001",
            "timestamp": "2026-11-20T10:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
            "protocol": "tcp",
            "connection_state": "S0",
        }
    ]

    stats = {
        "source_ip": "192.0.2.10",
        "total_connections": 1,
        "unique_destination_ports": [22],
        "unique_port_count": 1,
    }

    # Simulate a hallucinated evidence reference.
    fake_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Suspicious TCP activity observed.",
                evidence_ids=["zeek-999"],
            )
        ],
        confidence=0.8,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()

    mock_llm.with_structured_output.return_value.invoke.return_value = (
        fake_draft
    )

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="Unknown evidence IDs",
        ):
            build_network_report(
                alert_id="ALT-NET-001",
                alert_type="port_scan",
                events=events,
                stats=stats,
            )


def test_report_preserves_verified_statistics():
    events = [
        {
            "event_id": "zeek-001",
            "timestamp": "2026-11-20T10:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
            "protocol": "tcp",
            "connection_state": "S0",
        }
    ]

    stats = {
        "source_ip": "192.0.2.10",
        "total_connections": 1,
        "unique_destination_ports": [22],
        "unique_port_count": 1,
        "observed_span_seconds": 0.0,
    }

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Connection pattern requires further review.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="network",
            events=events,
            stats=stats,
        )

    assert result.details["total_connections"] == 1
    assert result.details["unique_port_count"] == 1
    assert result.details["observed_span_seconds"] == 0.0
    assert result.evidence[0]["event_id"] == "zeek-001"

def test_report_rejects_incorrect_duration():
    events = [
        {
            "event_id": "zeek-001",
            "timestamp": "2026-11-20T10:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
            "protocol": "tcp",
            "connection_state": "S0",
        },
        {
            "event_id": "zeek-002",
            "timestamp": "2026-11-20T10:00:16Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 80,
            "protocol": "tcp",
            "connection_state": "S0",
        },
    ]

    stats = {
        "source_ip": "192.0.2.10",
        "total_connections": 2,
        "unique_destination_ports": [22, 80],
        "unique_port_count": 2,
        "observed_span_seconds": 15.0,
    }

    fake_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The connections occurred within a 10-second window.",
                evidence_ids=["zeek-001", "zeek-002"],
            )
        ],
        confidence=0.8,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = (
        fake_draft
    )

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="incorrect duration",
        ):
            build_network_report(
                alert_id="ALT-NET-001",
                alert_type="port_scan",
                events=events,
                stats=stats,
            )


def test_report_handles_llm_timeout():
    events = [
        {
            "event_id": "zeek-001",
            "timestamp": "2026-11-20T10:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
            "protocol": "tcp",
            "connection_state": "S0",
        }
    ]

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.side_effect = (
        TimeoutError("Groq report request timed out")
    )

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            NetworkLLMError,
            match="Network report LLM request failed",
        ) as exc_info:
            build_network_report(
                alert_id="ALT-NET-001",
                alert_type="port_scan",
                events=events,
                stats={"observed_span_seconds": 0.0},
            )

    assert isinstance(exc_info.value.__cause__, TimeoutError)


def test_report_rejects_unsupported_numerical_finding():
    events = [
        {
            "event_id": "zeek-001",
            "timestamp": "2026-11-20T10:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 22,
            "protocol": "tcp",
            "connection_state": "S0",
        }
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 99 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="unsupported numerical claims",
        ):
            build_network_report(
                alert_id="ALT-NET-001",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )


def test_unusual_traffic_report_adds_verified_rate_comparison():
    baseline_events = [
        {
            "event_id": "traffic-001",
            "timestamp": "2026-11-20T11:51:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
    ]
    current_events = [
        {
            "event_id": "traffic-003",
            "timestamp": "2026-11-20T11:55:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The traffic pattern warrants further review.",
                evidence_ids=["traffic-003"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    traffic_stats = {
        "baseline_connections": 1,
        "current_connections": 2,
        "baseline_rate_per_minute": 0.2,
        "current_rate_per_minute": 0.4,
        "rate_ratio": 2.0,
        "baseline_evidence_ids": ["traffic-001"],
        "current_evidence_ids": ["traffic-003"],
    }

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-TRAFFIC-001",
            alert_type="unusual_traffic",
            events=current_events,
            baseline_events=baseline_events,
            stats={
                "total_connections": 2,
                "tool_statistics": {
                    "get_traffic_rate_statistics": traffic_stats,
                },
            },
        )

    assert any(
        "baseline 5-minute window has 1 connections" in finding
        or "preceding 5-minute window has 1 connections" in finding
        for finding in result.findings
    )
    assert any(
        "rate ratio is 2" in finding
        for finding in result.findings
    )
    assert {
        evidence["evidence_scope"]
        for evidence in result.evidence
    } == {"baseline", "current"}


@pytest.mark.parametrize(
    "alert_type",
    ["possible_exfiltration", "unusual_traffic"],
)
def test_report_excludes_relative_comparison_and_keeps_valid_findings(
    alert_type,
):
    current_events = [{
        "event_id": "current-001",
        "timestamp": "2026-11-20T11:55:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    baseline_events = [{
        "event_id": "baseline-001",
        "timestamp": "2026-11-20T11:50:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "The aggregate outbound byte count for these connections "
                    "is markedly higher than the two baseline connections "
                    "recorded earlier in the same hour."
                ),
                evidence_ids=["current-001"],
            ),
            EvidenceFinding(
                text="The outbound connection behavior warrants review.",
                evidence_ids=["current-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
                alert_id="ALT-NET-001",
                alert_type=alert_type,
                events=current_events,
                baseline_events=baseline_events,
                stats={
                    "total_connections": 1,
                    "tool_statistics": (
                        {
                            "get_outbound_byte_statistics": {
                                "baseline_outbound_bytes": 250,
                                "current_outbound_bytes": 1000,
                                "volume_ratio": 4.0,
                                "complete_byte_data": True,
                                "baseline_evidence_ids": ["baseline-001"],
                                "current_evidence_ids": ["current-001"],
                            }
                        }
                        if alert_type == "possible_exfiltration"
                        else {
                            "get_traffic_rate_statistics": {
                                "baseline_connections": 1,
                                "current_connections": 2,
                                "baseline_rate_per_minute": 0.2,
                                "current_rate_per_minute": 0.4,
                                "rate_ratio": 2.0,
                                "baseline_evidence_ids": ["baseline-001"],
                                "current_evidence_ids": ["current-001"],
                            }
                        }
                    ),
                },
            )

    assert "The outbound connection behavior warrants review." in result.findings
    assert not any(
        "elevated" in finding
        for finding in result.findings
    )
    if alert_type == "possible_exfiltration":
        comparison = next(
            finding
            for finding in result.findings
            if finding.startswith("Verified outbound traffic comparison:")
        )
        assert "250 originator bytes" in comparison
        assert "1000 originator bytes" in comparison
    else:
        comparison = next(
            finding
            for finding in result.findings
            if finding.startswith("Verified short-term traffic comparison:")
        )
        assert "rate ratio is 2" in comparison
    comparison_refs = next(
        item["evidence_ids"]
        for item in result.details["finding_evidence_refs"]
        if item["text"] == comparison
    )
    assert {"baseline-001", "current-001"} == set(comparison_refs)


@pytest.mark.parametrize(
    "alert_type",
    ["possible_exfiltration", "unusual_traffic"],
)
def test_report_rejects_unknown_id_in_filtered_finding(alert_type):
    current_events = [{
        "event_id": "current-001",
        "timestamp": "2026-11-20T11:55:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "The volume of data transferred appears elevated "
                    "compared to recent prior activity."
                ),
                evidence_ids=["unknown-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError, match="Unknown evidence IDs"):
            build_network_report(
                alert_id="ALT-NET-001",
                alert_type=alert_type,
                events=current_events,
                stats={"total_connections": 1},
            )


def test_report_rejects_baseline_claim_without_baseline_evidence():
    baseline_events = [
        {
            "event_id": "traffic-001",
            "timestamp": "2026-11-20T11:51:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
    ]
    current_events = [
        {
            "event_id": "traffic-003",
            "timestamp": "2026-11-20T11:55:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The baseline pattern appears stable.",
                evidence_ids=["traffic-003"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="Baseline finding does not cite baseline evidence",
        ):
            build_network_report(
                alert_id="ALT-TRAFFIC-001",
                alert_type="unusual_traffic",
                events=current_events,
                baseline_events=baseline_events,
                stats={
                    "tool_statistics": {
                        "get_traffic_rate_statistics": {
                            "baseline_connections": 1,
                            "current_connections": 1,
                            "baseline_rate_per_minute": 0.2,
                            "current_rate_per_minute": 0.2,
                            "rate_ratio": 1.0,
                            "baseline_evidence_ids": ["traffic-001"],
                            "current_evidence_ids": ["traffic-003"],
                        },
                    },
                },
            )


@pytest.mark.parametrize(
    "alert_type",
    [
        "port_scan",
        "host_scan",
        "suspicious_connection",
        "unusual_traffic",
    ],
)
def test_report_accepts_technical_evidence_numbers(alert_type):
    events = [
        {
            "event_id": "evidence-001",
            "timestamp": "2026-11-20T12:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "S1",
        }
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "Traffic from 192.0.2.10 reached destination "
                    "192.0.2.20 on port 443 while Zeek state S1 "
                    "was recorded."
                ),
                evidence_ids=["evidence-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type=alert_type,
            events=events,
            stats={
                "total_connections": 1,
                "unique_destination_ports": [443],
                "unique_port_count": 1,
            },
        )

    assert result.alert_id == "ALT-NET-001"
    assert result.evidence[0]["destination_port"] == 443


def test_exfiltration_report_uses_verified_byte_statistics():
    from datetime import datetime
    from pathlib import Path
    from unittest.mock import MagicMock, patch

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools
    from app.modules.agents.network.report import (
        build_network_report,
        EvidenceFinding,
        NetworkDraft,
    )

    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "possible_exfiltration.json"
    )

    tools = NetworkTools(DummyNetworkRepository(fixture))

    byte_stats = tools.get_outbound_byte_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime.fromisoformat(
            "2026-11-20T14:00:00+00:00"
        ),
    )

    current_events = byte_stats["current_events"]
    baseline_events = byte_stats["baseline_events"]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Outbound traffic volume warrants further investigation.",
                evidence_ids=["exfil-003", "exfil-004"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-EXFIL-001",
            alert_type="possible_exfiltration",
            events=current_events,
            baseline_events=baseline_events,
            stats={
                "tool_statistics": {
                    "get_outbound_byte_statistics": byte_stats
                }
            },
        )

    comparison = next(
        finding
        for finding in result.findings
        if finding.startswith("Verified outbound traffic comparison:")
    )

    assert "250000 originator bytes" in comparison
    assert "10000000 originator bytes" in comparison
    assert "40x" in comparison
    assert "not proof of data exfiltration" in comparison

    evidence_scopes = {
        item["event_id"]: item["evidence_scope"]
        for item in result.evidence
    }

    assert evidence_scopes["exfil-001"] == "baseline"
    assert evidence_scopes["exfil-002"] == "baseline"

    comparison_refs = next(
        item["evidence_ids"]
        for item in result.details["finding_evidence_refs"]
        if item["text"] == comparison
    )

    assert set(comparison_refs) == {
        "exfil-001",
        "exfil-002",
        "exfil-003",
        "exfil-004",
        "exfil-005",
        "exfil-006",
    }

def test_lateral_movement_report_uses_verified_internal_statistics():
    from datetime import datetime
    from pathlib import Path
    from unittest.mock import MagicMock, patch

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.tools import NetworkTools
    from app.modules.agents.network.report import (
        build_network_report,
        EvidenceFinding,
        NetworkDraft,
    )

    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "lateral_movement.json"
    )

    tools = NetworkTools(DummyNetworkRepository(fixture))

    lateral_stats = tools.get_internal_lateral_statistics(
        source_ip="192.168.1.10",
        alert_time=datetime.fromisoformat(
            "2026-11-20T16:00:00+00:00"
        ),
    )

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "Internal SMB/RDP connection activity warrants "
                    "further investigation."
                ),
                evidence_ids=["lateral-001", "lateral-002"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-LATERAL-001",
            alert_type="lateral_movement",
            events=[
                {
                    **event,
                    "_evidence_scope": "source_internal_smb_rdp",
                }
                for event in lateral_stats["events"]
            ],
            stats={
                "tool_statistics": {
                    "get_internal_lateral_statistics": lateral_stats,
                }
            },
        )

    finding = next(
        text for text in result.findings
        if text.startswith("Verified internal SMB/RDP activity:")
    )

    assert "6 connections" in finding
    assert "6 distinct internal destinations" in finding
    assert "TCP/445: 4" in finding
    assert "TCP/3389: 2" in finding
    assert "SF: 3" in finding
    assert "S0: 2" in finding
    assert "REJ: 1" in finding
    assert "do not establish successful authentication" in finding

    assert len(result.evidence) == 6
    assert all(
        event["evidence_scope"] == "source_internal_smb_rdp"
        for event in result.evidence
    )

    finding_refs = next(
        item["evidence_ids"]
        for item in result.details["finding_evidence_refs"]
        if item["text"] == finding
    )

    assert set(finding_refs) == {
        "lateral-001",
        "lateral-002",
        "lateral-003",
        "lateral-004",
        "lateral-005",
        "lateral-006",
    }

def test_normal_traffic_report_preserves_uncertainty_and_evidence():
    from pathlib import Path
    from unittest.mock import MagicMock, patch

    from app.modules.agents.network.repository import DummyNetworkRepository
    from app.modules.agents.network.report import (
        build_network_report,
        EvidenceFinding,
        NetworkDraft,
    )

    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "network"
        / "normal_traffic.json"
    )

    repository = DummyNetworkRepository(fixture)

    from datetime import datetime, timezone

    events = repository.search_source_connections(
        source_ip="192.168.1.10",
        start_time=datetime(2026, 11, 20, 16, 55, tzinfo=timezone.utc),
        end_time=datetime(2026, 11, 20, 17, 0, tzinfo=timezone.utc),
    )

    scoped_events = [
        {**event, "_evidence_scope": "source_wide"}
        for event in events
    ]

    cautious_finding = (
        "The observed network connections do not establish "
        "malicious activity. Connection metadata alone is "
        "insufficient to confirm that the activity is benign."
    )

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=cautious_finding,
                evidence_ids=[
                    "normal-001",
                    "normal-002",
                    "normal-003",
                ],
            )
        ],
        confidence=0.5,
        missing_evidence=[
            "Endpoint process context",
            "Destination reputation and authorization context",
        ],
        recommended_actions=[
            "Correlate network activity with endpoint logs.",
        ],
    )

    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NORMAL-001",
            alert_type="normal_traffic",
            events=scoped_events,
            stats={
                "total_connections": 3,
                "unique_destination_count": 3,
                "unique_port_count": 2,
            },
        )

    assert result.status == "completed"
    assert len(result.findings) == 1

    finding = result.findings[0]

    assert (
        "insufficient to establish malicious activity"
        in finding
    )
    assert "or confirm that the traffic is benign" in finding

    assert cautious_finding not in result.findings
    assert {
        event["event_id"] for event in result.evidence
    } == {
        "normal-001",
        "normal-002",
        "normal-003",
    }
    assert all(
        event["evidence_scope"] == "source_wide"
        for event in result.evidence
    )
    assert "Endpoint process context" in result.details["missing_evidence"]
    finding_refs = next(
        item["evidence_ids"]
        for item in result.details["finding_evidence_refs"]
        if item["text"] == finding
    )
    assert set(finding_refs) == {
        "normal-001",
        "normal-002",
        "normal-003",
    }


def test_report_uses_dynamic_safe_recommendations():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[EvidenceFinding(
            text="The source attempted a connection to the target.",
            evidence_ids=["zeek-001"],
        )],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[
            "Correlate the S0 connection attempts with firewall logs.",
            "Review authorization context for the source host.",
            "Correlate the S0 connection attempts with firewall logs.",
        ],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.recommended_actions


def test_report_bounds_large_payload_and_preserves_complete_evidence():
    import json

    current_events = [
        {
            "event_id": f"curr-{i:04d}",
            "timestamp": f"2026-11-20T12:00:{i % 60:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 1000 + (i % 100),
            "protocol": "tcp",
            "connection_state": "SF",
        }
        for i in range(500)
    ]
    baseline_events = [
        {
            "event_id": f"base-{i:04d}",
            "timestamp": f"2026-11-20T11:50:{i % 60:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
        for i in range(200)
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed repeated outbound TCP connections to the target.",
                evidence_ids=["curr-0000"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=["Review whether the observed activity is authorized."],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    stats = {
        "total_connections": 500,
        "unique_destination_ports": list(range(1000, 1100)),
        "unique_port_count": 100,
        "evidence_ids": [e["event_id"] for e in current_events],
        "observed_span_seconds": 59.0,
        "tool_statistics": {
            "get_outbound_byte_statistics": {
                "baseline_outbound_bytes": 1000,
                "current_outbound_bytes": 5000,
                "volume_ratio": 5.0,
                "complete_byte_data": True,
                "baseline_evidence_ids": [e["event_id"] for e in baseline_events],
                "current_evidence_ids": [e["event_id"] for e in current_events],
                "baseline_events": baseline_events,
                "current_events": current_events,
            }
        },
    }

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-BULK-001",
            alert_type="possible_exfiltration",
            events=current_events,
            baseline_events=baseline_events,
            stats=stats,
        )

    # Prompt payload must be bounded and stripped of duplicate raw arrays.
    prompt_messages = (
        mock_llm.with_structured_output.return_value.invoke.call_args.args[0]
    )
    prompt_payload = json.loads(prompt_messages[1].content)
    assert len(prompt_payload["events"]) == 40
    assert len(prompt_payload["baseline_events"]) == 20
    assert "evidence_ids" not in prompt_payload["statistics"]
    tool_stat_prompt = prompt_payload["statistics"]["tool_statistics"][
        "get_outbound_byte_statistics"
    ]
    assert "baseline_events" not in tool_stat_prompt
    assert "current_events" not in tool_stat_prompt
    assert "baseline_evidence_ids" not in tool_stat_prompt
    assert "current_evidence_ids" not in tool_stat_prompt

    # Final InvestigationResultSchema must retain 100% of evidence.
    assert len(result.evidence) == 700
    assert result.details["total_connections"] == 500


def test_report_allows_missing_baseline_statement_without_baseline_evidence():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "No historical baseline is available to determine "
                    "whether these connection attempts are expected."
                ),
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    assert "No historical baseline is available" in result.findings[0]


def test_report_still_rejects_unsupported_baseline_comparison_when_empty():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Traffic is elevated compared with the baseline.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="Baseline finding does not cite baseline evidence",
        ):
            build_network_report(
                alert_id="ALT-NET-002",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )


def test_normal_traffic_skips_discarded_finding_validation_and_keeps_uncertainty():
    events = [{
        "event_id": "norm-001",
        "timestamp": "2026-11-20T16:56:01Z",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.0.2.50",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    # Even if the LLM draft contains numerical claims or empty findings,
    # normal_traffic replaces findings deterministically without failing.
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 1 connections over 5 seconds.",
                evidence_ids=[],
            )
        ],
        confidence=0.4,
        missing_evidence=["Endpoint process context"],
        recommended_actions=["Correlate network activity with endpoint logs."],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NORM-002",
            alert_type="normal_traffic",
            events=events,
            stats={"total_connections": 1, "observed_span_seconds": 0.0},
        )

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert "insufficient to establish malicious activity" in result.findings[0]
    assert "confirm that the traffic is benign" in result.findings[0]
    assert result.confidence == 0.4
    assert "Endpoint process context" in result.details["missing_evidence"]


@pytest.mark.parametrize(
    "text",
    [
        "Connection counts on port 443 were reviewed.",
        "Connection counts for 192.0.2.10 require additional context.",
        "Event counts in zeek-001 were examined.",
        "Traffic rates for TCP/443 cannot confirm application protocol.",
    ],
)
def test_numerical_validator_accepts_ports_ips_and_identifiers_near_count_words(
    text,
):
    from app.modules.agents.network.report import (
        contains_unsupported_numerical_claim,
    )

    assert not contains_unsupported_numerical_claim(text)


@pytest.mark.parametrize(
    ("text", "expected_rule", "expected_value"),
    [
        (
            "The source made 1,055 connections to the target.",
            "count_with_unit",
            "1,055 connections",
        ),
        (
            "Connection count of 50 was observed.",
            "metric_count_rate_ratio",
            "Connection count of 50",
        ),
        (
            "Observed connection counts of 1,055 during the scan.",
            "count_rate_ratio_proximity",
            "1,055",
        ),
    ],
)
def test_numerical_validator_rejects_claims_with_sanitized_diagnostics(
    text, expected_rule, expected_value
):
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=text,
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(
                alert_id="ALT-NET-NUM",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )

    message = str(exc_info.value)
    assert f"rule={expected_rule}" in message
    assert f"value={expected_value}" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message


def test_report_accepts_verified_stats_and_equivalent_wording():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "REJ",
    }]
    stats = {
        "total_connections": 1055,
        "unique_port_count": 1001,
        "observed_span_seconds": 123.49,
        "tool_statistics": {
            "get_connection_statistics": {
                "total_connections": 1055,
                "connection_state_counts": {"REJ": 1000, "SF": 55},
            }
        },
    }
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "The source initiated 1,055 connections across 1001 unique ports "
                    "with 1000 REJ connections over 123.5 seconds."
                ),
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-VERIFIED-001",
            alert_type="port_scan",
            events=events,
            stats=stats,
        )

    assert result.status == "completed"
    assert "1,055 connections" in result.findings[0]


def test_report_rejects_misattributed_or_wrong_scope_numerical_claim():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "REJ",
    }]
    # 1001 is unique_port_count, NOT total_connections (1055).
    stats = {
        "total_connections": 1055,
        "unique_port_count": 1001,
        "observed_span_seconds": 10.0,
    }
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1001 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError, match="unsupported numerical claims"):
            build_network_report(
                alert_id="ALT-SCOPE-001",
                alert_type="port_scan",
                events=events,
                stats=stats,
            )


def test_report_allows_currently_wording_and_retains_valid_findings_only():
    baseline_events = [{
        "event_id": "base-001",
        "timestamp": "2026-11-20T11:50:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    events = [{
        "event_id": "curr-001",
        "timestamp": "2026-11-20T11:56:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The baseline activity is currently insufficient to confirm intent.",
                evidence_ids=["base-001"],
            ),
            EvidenceFinding(
                text="The source made 999 connections to the target.",
                evidence_ids=["curr-001"],
            ),
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-PARTIAL-001",
            alert_type="port_scan",
            events=events,
            baseline_events=baseline_events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert "currently insufficient" in result.findings[0]


@pytest.mark.parametrize("provider", ["groq", "openai"])
def test_report_supports_both_provider_configurations(monkeypatch, provider):
    monkeypatch.setenv("NETWORK_LLM_PROVIDER", provider)
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed unanswered connection attempt to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-PROV-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    if provider == "groq":
        mock_llm.with_structured_output.assert_called_once_with(
            NetworkDraft, method="json_schema", strict=True
        )
    else:
        mock_llm.with_structured_output.assert_called_once_with(NetworkDraft) == [
        "Correlate the S0 connection attempts with firewall logs.",
        "Review authorization context for the source host.",
    ]


def test_report_rejects_unsafe_dynamic_recommendations():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[EvidenceFinding(
            text="The source attempted a connection to the target.",
            evidence_ids=["zeek-001"],
        )],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[
            "Automatically block the source host.",
            "Shutdown the destination service.",
        ],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.recommended_actions


def test_report_bounds_large_payload_and_preserves_complete_evidence():
    import json

    current_events = [
        {
            "event_id": f"curr-{i:04d}",
            "timestamp": f"2026-11-20T12:00:{i % 60:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 1000 + (i % 100),
            "protocol": "tcp",
            "connection_state": "SF",
        }
        for i in range(500)
    ]
    baseline_events = [
        {
            "event_id": f"base-{i:04d}",
            "timestamp": f"2026-11-20T11:50:{i % 60:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
        for i in range(200)
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed repeated outbound TCP connections to the target.",
                evidence_ids=["curr-0000"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=["Review whether the observed activity is authorized."],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    stats = {
        "total_connections": 500,
        "unique_destination_ports": list(range(1000, 1100)),
        "unique_port_count": 100,
        "evidence_ids": [e["event_id"] for e in current_events],
        "observed_span_seconds": 59.0,
        "tool_statistics": {
            "get_outbound_byte_statistics": {
                "baseline_outbound_bytes": 1000,
                "current_outbound_bytes": 5000,
                "volume_ratio": 5.0,
                "complete_byte_data": True,
                "baseline_evidence_ids": [e["event_id"] for e in baseline_events],
                "current_evidence_ids": [e["event_id"] for e in current_events],
                "baseline_events": baseline_events,
                "current_events": current_events,
            }
        },
    }

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-BULK-001",
            alert_type="possible_exfiltration",
            events=current_events,
            baseline_events=baseline_events,
            stats=stats,
        )

    # Prompt payload must be bounded and stripped of duplicate raw arrays.
    prompt_messages = (
        mock_llm.with_structured_output.return_value.invoke.call_args.args[0]
    )
    prompt_payload = json.loads(prompt_messages[1].content)
    assert len(prompt_payload["events"]) == 40
    assert len(prompt_payload["baseline_events"]) == 20
    assert "evidence_ids" not in prompt_payload["statistics"]
    tool_stat_prompt = prompt_payload["statistics"]["tool_statistics"][
        "get_outbound_byte_statistics"
    ]
    assert "baseline_events" not in tool_stat_prompt
    assert "current_events" not in tool_stat_prompt
    assert "baseline_evidence_ids" not in tool_stat_prompt
    assert "current_evidence_ids" not in tool_stat_prompt

    # Final InvestigationResultSchema must retain 100% of evidence.
    assert len(result.evidence) == 700
    assert result.details["total_connections"] == 500


def test_report_allows_missing_baseline_statement_without_baseline_evidence():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "No historical baseline is available to determine "
                    "whether these connection attempts are expected."
                ),
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    assert "No historical baseline is available" in result.findings[0]


def test_report_still_rejects_unsupported_baseline_comparison_when_empty():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Traffic is elevated compared with the baseline.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="Baseline finding does not cite baseline evidence",
        ):
            build_network_report(
                alert_id="ALT-NET-002",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )


def test_normal_traffic_skips_discarded_finding_validation_and_keeps_uncertainty():
    events = [{
        "event_id": "norm-001",
        "timestamp": "2026-11-20T16:56:01Z",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.0.2.50",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    # Even if the LLM draft contains numerical claims or empty findings,
    # normal_traffic replaces findings deterministically without failing.
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 1 connections over 5 seconds.",
                evidence_ids=[],
            )
        ],
        confidence=0.4,
        missing_evidence=["Endpoint process context"],
        recommended_actions=["Correlate network activity with endpoint logs."],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NORM-002",
            alert_type="normal_traffic",
            events=events,
            stats={"total_connections": 1, "observed_span_seconds": 0.0},
        )

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert "insufficient to establish malicious activity" in result.findings[0]
    assert "confirm that the traffic is benign" in result.findings[0]
    assert result.confidence == 0.4
    assert "Endpoint process context" in result.details["missing_evidence"]


@pytest.mark.parametrize(
    "text",
    [
        "Connection counts on port 443 were reviewed.",
        "Connection counts for 192.0.2.10 require additional context.",
        "Event counts in zeek-001 were examined.",
        "Traffic rates for TCP/443 cannot confirm application protocol.",
    ],
)
def test_numerical_validator_accepts_ports_ips_and_identifiers_near_count_words(
    text,
):
    from app.modules.agents.network.report import (
        contains_unsupported_numerical_claim,
    )

    assert not contains_unsupported_numerical_claim(text)


@pytest.mark.parametrize(
    ("text", "expected_rule", "expected_value"),
    [
        (
            "The source made 1,055 connections to the target.",
            "count_with_unit",
            "1,055 connections",
        ),
        (
            "Connection count of 50 was observed.",
            "metric_count_rate_ratio",
            "Connection count of 50",
        ),
        (
            "Observed connection counts of 1,055 during the scan.",
            "count_rate_ratio_proximity",
            "1,055",
        ),
    ],
)
def test_numerical_validator_rejects_claims_with_sanitized_diagnostics(
    text, expected_rule, expected_value
):
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=text,
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(
                alert_id="ALT-NET-NUM",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )

    message = str(exc_info.value)
    assert f"rule={expected_rule}" in message
    assert f"value={expected_value}" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message


def test_report_accepts_verified_stats_and_equivalent_wording():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "REJ",
    }]
    stats = {
        "total_connections": 1055,
        "unique_port_count": 1001,
        "observed_span_seconds": 123.49,
        "tool_statistics": {
            "get_connection_statistics": {
                "total_connections": 1055,
                "connection_state_counts": {"REJ": 1000, "SF": 55},
            }
        },
    }
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "The source initiated 1,055 connections across 1001 unique ports "
                    "with 1000 REJ connections over 123.5 seconds."
                ),
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-VERIFIED-001",
            alert_type="port_scan",
            events=events,
            stats=stats,
        )

    assert result.status == "completed"
    assert "1,055 connections" in result.findings[0]


def test_report_rejects_misattributed_or_wrong_scope_numerical_claim():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "REJ",
    }]
    # 1001 is unique_port_count, NOT total_connections (1055).
    stats = {
        "total_connections": 1055,
        "unique_port_count": 1001,
        "observed_span_seconds": 10.0,
    }
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1001 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError, match="unsupported numerical claims"):
            build_network_report(
                alert_id="ALT-SCOPE-001",
                alert_type="port_scan",
                events=events,
                stats=stats,
            )


def test_report_allows_currently_wording_and_retains_valid_findings_only():
    baseline_events = [{
        "event_id": "base-001",
        "timestamp": "2026-11-20T11:50:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    events = [{
        "event_id": "curr-001",
        "timestamp": "2026-11-20T11:56:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The baseline activity is currently insufficient to confirm intent.",
                evidence_ids=["base-001"],
            ),
            EvidenceFinding(
                text="The source made 999 connections to the target.",
                evidence_ids=["curr-001"],
            ),
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-PARTIAL-001",
            alert_type="port_scan",
            events=events,
            baseline_events=baseline_events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert "currently insufficient" in result.findings[0]


@pytest.mark.parametrize("provider", ["groq", "openai"])
def test_report_supports_both_provider_configurations(monkeypatch, provider):
    monkeypatch.setenv("NETWORK_LLM_PROVIDER", provider)
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed unanswered connection attempt to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-PROV-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    if provider == "groq":
        mock_llm.with_structured_output.assert_called_once_with(
            NetworkDraft, method="json_schema", strict=True
        )
    else:
        mock_llm.with_structured_output.assert_called_once_with(NetworkDraft) == [
        "Review whether the observed activity is authorized.",
        "Correlate the network findings with other security logs.",
        "Review related events before proposing a response action.",
    ]


def test_report_falls_back_for_empty_dynamic_recommendations():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[EvidenceFinding(
            text="The source attempted a connection to the target.",
            evidence_ids=["zeek-001"],
        )],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.recommended_actions


def test_report_bounds_large_payload_and_preserves_complete_evidence():
    import json

    current_events = [
        {
            "event_id": f"curr-{i:04d}",
            "timestamp": f"2026-11-20T12:00:{i % 60:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 1000 + (i % 100),
            "protocol": "tcp",
            "connection_state": "SF",
        }
        for i in range(500)
    ]
    baseline_events = [
        {
            "event_id": f"base-{i:04d}",
            "timestamp": f"2026-11-20T11:50:{i % 60:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
        for i in range(200)
    ]

    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed repeated outbound TCP connections to the target.",
                evidence_ids=["curr-0000"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=["Review whether the observed activity is authorized."],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    stats = {
        "total_connections": 500,
        "unique_destination_ports": list(range(1000, 1100)),
        "unique_port_count": 100,
        "evidence_ids": [e["event_id"] for e in current_events],
        "observed_span_seconds": 59.0,
        "tool_statistics": {
            "get_outbound_byte_statistics": {
                "baseline_outbound_bytes": 1000,
                "current_outbound_bytes": 5000,
                "volume_ratio": 5.0,
                "complete_byte_data": True,
                "baseline_evidence_ids": [e["event_id"] for e in baseline_events],
                "current_evidence_ids": [e["event_id"] for e in current_events],
                "baseline_events": baseline_events,
                "current_events": current_events,
            }
        },
    }

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-BULK-001",
            alert_type="possible_exfiltration",
            events=current_events,
            baseline_events=baseline_events,
            stats=stats,
        )

    # Prompt payload must be bounded and stripped of duplicate raw arrays.
    prompt_messages = (
        mock_llm.with_structured_output.return_value.invoke.call_args.args[0]
    )
    prompt_payload = json.loads(prompt_messages[1].content)
    assert len(prompt_payload["events"]) == 40
    assert len(prompt_payload["baseline_events"]) == 20
    assert "evidence_ids" not in prompt_payload["statistics"]
    tool_stat_prompt = prompt_payload["statistics"]["tool_statistics"][
        "get_outbound_byte_statistics"
    ]
    assert "baseline_events" not in tool_stat_prompt
    assert "current_events" not in tool_stat_prompt
    assert "baseline_evidence_ids" not in tool_stat_prompt
    assert "current_evidence_ids" not in tool_stat_prompt

    # Final InvestigationResultSchema must retain 100% of evidence.
    assert len(result.evidence) == 700
    assert result.details["total_connections"] == 500


def test_report_allows_missing_baseline_statement_without_baseline_evidence():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "No historical baseline is available to determine "
                    "whether these connection attempts are expected."
                ),
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NET-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    assert "No historical baseline is available" in result.findings[0]


def test_report_still_rejects_unsupported_baseline_comparison_when_empty():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Traffic is elevated compared with the baseline.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(
            ValueError,
            match="Baseline finding does not cite baseline evidence",
        ):
            build_network_report(
                alert_id="ALT-NET-002",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )


def test_normal_traffic_skips_discarded_finding_validation_and_keeps_uncertainty():
    events = [{
        "event_id": "norm-001",
        "timestamp": "2026-11-20T16:56:01Z",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.0.2.50",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    # Even if the LLM draft contains numerical claims or empty findings,
    # normal_traffic replaces findings deterministically without failing.
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 1 connections over 5 seconds.",
                evidence_ids=[],
            )
        ],
        confidence=0.4,
        missing_evidence=["Endpoint process context"],
        recommended_actions=["Correlate network activity with endpoint logs."],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-NORM-002",
            alert_type="normal_traffic",
            events=events,
            stats={"total_connections": 1, "observed_span_seconds": 0.0},
        )

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert "insufficient to establish malicious activity" in result.findings[0]
    assert "confirm that the traffic is benign" in result.findings[0]
    assert result.confidence == 0.4
    assert "Endpoint process context" in result.details["missing_evidence"]


@pytest.mark.parametrize(
    "text",
    [
        "Connection counts on port 443 were reviewed.",
        "Connection counts for 192.0.2.10 require additional context.",
        "Event counts in zeek-001 were examined.",
        "Traffic rates for TCP/443 cannot confirm application protocol.",
    ],
)
def test_numerical_validator_accepts_ports_ips_and_identifiers_near_count_words(
    text,
):
    from app.modules.agents.network.report import (
        contains_unsupported_numerical_claim,
    )

    assert not contains_unsupported_numerical_claim(text)


@pytest.mark.parametrize(
    ("text", "expected_rule", "expected_value"),
    [
        (
            "The source made 1,055 connections to the target.",
            "count_with_unit",
            "1,055 connections",
        ),
        (
            "Connection count of 50 was observed.",
            "metric_count_rate_ratio",
            "Connection count of 50",
        ),
        (
            "Observed connection counts of 1,055 during the scan.",
            "count_rate_ratio_proximity",
            "1,055",
        ),
    ],
)
def test_numerical_validator_rejects_claims_with_sanitized_diagnostics(
    text, expected_rule, expected_value
):
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=text,
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(
                alert_id="ALT-NET-NUM",
                alert_type="port_scan",
                events=events,
                stats={"total_connections": 1},
            )

    message = str(exc_info.value)
    assert f"rule={expected_rule}" in message
    assert f"value={expected_value}" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message


def test_report_accepts_verified_stats_and_equivalent_wording():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "REJ",
    }]
    stats = {
        "total_connections": 1055,
        "unique_port_count": 1001,
        "observed_span_seconds": 123.49,
        "tool_statistics": {
            "get_connection_statistics": {
                "total_connections": 1055,
                "connection_state_counts": {"REJ": 1000, "SF": 55},
            }
        },
    }
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text=(
                    "The source initiated 1,055 connections across 1001 unique ports "
                    "with 1000 REJ connections over 123.5 seconds."
                ),
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-VERIFIED-001",
            alert_type="port_scan",
            events=events,
            stats=stats,
        )

    assert result.status == "completed"
    assert "1,055 connections" in result.findings[0]


def test_report_rejects_misattributed_or_wrong_scope_numerical_claim():
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "REJ",
    }]
    # 1001 is unique_port_count, NOT total_connections (1055).
    stats = {
        "total_connections": 1055,
        "unique_port_count": 1001,
        "observed_span_seconds": 10.0,
    }
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1001 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.7,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        with pytest.raises(ValueError, match="unsupported numerical claims"):
            build_network_report(
                alert_id="ALT-SCOPE-001",
                alert_type="port_scan",
                events=events,
                stats=stats,
            )


def test_report_allows_currently_wording_and_retains_valid_findings_only():
    baseline_events = [{
        "event_id": "base-001",
        "timestamp": "2026-11-20T11:50:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    events = [{
        "event_id": "curr-001",
        "timestamp": "2026-11-20T11:56:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
        "connection_state": "SF",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The baseline activity is currently insufficient to confirm intent.",
                evidence_ids=["base-001"],
            ),
            EvidenceFinding(
                text="The source made 999 connections to the target.",
                evidence_ids=["curr-001"],
            ),
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-PARTIAL-001",
            alert_type="port_scan",
            events=events,
            baseline_events=baseline_events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert "currently insufficient" in result.findings[0]


@pytest.mark.parametrize("provider", ["groq", "openai"])
def test_report_supports_both_provider_configurations(monkeypatch, provider):
    monkeypatch.setenv("NETWORK_LLM_PROVIDER", provider)
    events = [{
        "event_id": "zeek-001",
        "timestamp": "2026-11-20T10:00:01Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "tcp",
        "connection_state": "S0",
    }]
    draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed unanswered connection attempt to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    mock_llm = MagicMock()
    mock_llm.with_structured_output.return_value.invoke.return_value = draft

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=mock_llm,
    ):
        result = build_network_report(
            alert_id="ALT-PROV-001",
            alert_type="port_scan",
            events=events,
            stats={"total_connections": 1},
        )

    assert result.status == "completed"
    if provider == "groq":
        mock_llm.with_structured_output.assert_called_once_with(
            NetworkDraft, method="json_schema", strict=True
        )
    else:
        mock_llm.with_structured_output.assert_called_once_with(NetworkDraft)
