"""Focused tests for report JSON-validation retries; no real Groq calls."""

from unittest.mock import MagicMock, patch

import pytest

from app.modules.agents.network.exceptions import NetworkLLMError
from app.modules.agents.network.report import (
    EvidenceFinding,
    NetworkDraft,
    build_network_report,
)


class FakeBadRequestError(Exception):
    """Stand-in for Groq's BadRequestError in the retry unit tests."""


@pytest.fixture
def report_inputs():
    events = [
        {
            "event_id": "zeek-001",
            "timestamp": "2026-11-20T10:00:01Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "destination_port": 443,
            "protocol": "tcp",
            "connection_state": "SF",
        }
    ]
    return {
        "alert_id": "ALT-NET-001",
        "alert_type": "port_scan",
        "events": events,
        "stats": {"total_connections": 1, "observed_span_seconds": 0.0},
    }


@pytest.fixture
def valid_draft():
    return NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The observed TCP activity requires further review.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )


def test_report_retries_json_validation_once_then_succeeds(
    report_inputs, valid_draft
):
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [
        FakeBadRequestError("json_validate_failed"),
        valid_draft,
    ]

    with (
        patch("app.modules.agents.network.report.build_network_llm", return_value=model),
        patch("app.modules.agents.network.report.BadRequestError", FakeBadRequestError),
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert result.evidence[0]["event_id"] == "zeek-001"
    assert invoke.call_count == 2


def test_report_stops_after_two_json_validation_failures(report_inputs):
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = FakeBadRequestError("json_validate_failed")

    with (
        patch("app.modules.agents.network.report.build_network_llm", return_value=model),
        patch("app.modules.agents.network.report.BadRequestError", FakeBadRequestError),
    ):
        with pytest.raises(NetworkLLMError) as exc_info:
            build_network_report(**report_inputs)

    assert isinstance(exc_info.value.__cause__, FakeBadRequestError)
    assert invoke.call_count == 2


def test_report_does_not_retry_other_bad_requests(report_inputs):
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = FakeBadRequestError("invalid_api_key")

    with (
        patch("app.modules.agents.network.report.build_network_llm", return_value=model),
        patch("app.modules.agents.network.report.BadRequestError", FakeBadRequestError),
    ):
        with pytest.raises(NetworkLLMError) as exc_info:
            build_network_report(**report_inputs)

    assert isinstance(exc_info.value.__cause__, FakeBadRequestError)
    assert invoke.call_count == 1
