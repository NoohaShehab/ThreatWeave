
from unittest.mock import MagicMock, patch

import pytest

from app.modules.agents.network.report import (
    build_network_report,
    EvidenceFinding,
    NetworkDraft,
)
from app.modules.agents.network.exceptions import NetworkLLMError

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

    # The LLM's narrative must not replace the verified conclusion.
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
