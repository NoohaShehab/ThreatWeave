"""Focused tests for report JSON-validation retries; no real Groq calls."""

from unittest.mock import MagicMock, patch

import pytest

from app.modules.agents.network.exceptions import NetworkLLMError
from app.modules.agents.network.report import (
    EvidenceFinding,
    NetworkDraft,
    build_network_report,
)


class FakeProviderError(Exception):
    """Stand-in for a provider-specific validation or API error."""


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
        FakeProviderError("json_validate_failed"),
        valid_draft,
    ]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert result.evidence[0]["event_id"] == "zeek-001"
    assert invoke.call_count == 2


def test_report_retry_prompt_includes_sanitized_numerical_rule_and_value(
    report_inputs, valid_draft
):
    invalid_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1,055 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [invalid_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "rule=count_with_unit" in retry_feedback
    assert "value=1,055 connections" in retry_feedback


def test_report_retries_empty_findings_with_explicit_instruction(
    report_inputs, valid_draft
):
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [empty_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    initial_system_prompt = invoke.call_args_list[0].args[0][0].content
    assert "MUST return at least one non-empty finding" in initial_system_prompt
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "empty_llm_findings" in retry_feedback
    assert "MUST return at least one non-empty finding" in retry_feedback


def test_report_includes_sanitized_attempt1_diagnostics_when_retry_returns_empty(
    report_inputs,
):
    numerical_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 5 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [numerical_draft, empty_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(**report_inputs)

    message = str(exc_info.value)
    assert "LLM returned no investigation findings" in message
    assert "attempt1_findings=1" in message
    assert "attempt1_reason=unsupported_numerical_claim" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message


def test_report_stops_after_two_json_validation_failures(report_inputs):
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = FakeProviderError("json_validate_failed")

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(NetworkLLMError) as exc_info:
            build_network_report(**report_inputs)

    assert isinstance(exc_info.value.__cause__, FakeProviderError)
    assert invoke.call_count == 2


def test_report_retry_prompt_includes_sanitized_numerical_rule_and_value(
    report_inputs, valid_draft
):
    invalid_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1,055 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [invalid_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "rule=count_with_unit" in retry_feedback
    assert "value=1,055 connections" in retry_feedback


def test_report_retries_empty_findings_with_explicit_instruction(
    report_inputs, valid_draft
):
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [empty_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    initial_system_prompt = invoke.call_args_list[0].args[0][0].content
    assert "MUST return at least one non-empty finding" in initial_system_prompt
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "empty_llm_findings" in retry_feedback
    assert "MUST return at least one non-empty finding" in retry_feedback


def test_report_includes_sanitized_attempt1_diagnostics_when_retry_returns_empty(
    report_inputs,
):
    numerical_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 5 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [numerical_draft, empty_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(**report_inputs)

    message = str(exc_info.value)
    assert "LLM returned no investigation findings" in message
    assert "attempt1_findings=1" in message
    assert "attempt1_reason=unsupported_numerical_claim" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message


def test_report_does_not_retry_other_bad_requests(report_inputs):
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = FakeProviderError("invalid_api_key")

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(NetworkLLMError) as exc_info:
            build_network_report(**report_inputs)

    assert isinstance(exc_info.value.__cause__, FakeProviderError)
    assert invoke.call_count == 1


def test_report_retries_once_on_post_generation_validation_value_error(
    report_inputs, valid_draft
):
    invalid_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 5 connections to the target host.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [invalid_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2


def test_report_retry_prompt_includes_sanitized_numerical_rule_and_value(
    report_inputs, valid_draft
):
    invalid_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1,055 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [invalid_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "rule=count_with_unit" in retry_feedback
    assert "value=1,055 connections" in retry_feedback


def test_report_retries_empty_findings_with_explicit_instruction(
    report_inputs, valid_draft
):
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [empty_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    initial_system_prompt = invoke.call_args_list[0].args[0][0].content
    assert "MUST return at least one non-empty finding" in initial_system_prompt
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "empty_llm_findings" in retry_feedback
    assert "MUST return at least one non-empty finding" in retry_feedback


def test_report_includes_sanitized_attempt1_diagnostics_when_retry_returns_empty(
    report_inputs,
):
    numerical_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 5 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [numerical_draft, empty_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(**report_inputs)

    message = str(exc_info.value)
    assert "LLM returned no investigation findings" in message
    assert "attempt1_findings=1" in message
    assert "attempt1_reason=unsupported_numerical_claim" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message


def test_report_fails_explicitly_after_two_validation_value_errors(
    report_inputs,
):
    invalid_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 5 connections to the target host.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [invalid_draft, invalid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(
            ValueError,
            match="unsupported numerical claims",
        ):
            build_network_report(**report_inputs)

    assert invoke.call_count == 2


def test_report_retry_prompt_includes_sanitized_numerical_rule_and_value(
    report_inputs, valid_draft
):
    invalid_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="The source made 1,055 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [invalid_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "rule=count_with_unit" in retry_feedback
    assert "value=1,055 connections" in retry_feedback


def test_report_retries_empty_findings_with_explicit_instruction(
    report_inputs, valid_draft
):
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [empty_draft, valid_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        result = build_network_report(**report_inputs)

    assert result.status == "completed"
    assert invoke.call_count == 2
    initial_system_prompt = invoke.call_args_list[0].args[0][0].content
    assert "MUST return at least one non-empty finding" in initial_system_prompt
    retry_feedback = invoke.call_args_list[1].args[0][-1].content
    assert "empty_llm_findings" in retry_feedback
    assert "MUST return at least one non-empty finding" in retry_feedback


def test_report_includes_sanitized_attempt1_diagnostics_when_retry_returns_empty(
    report_inputs,
):
    numerical_draft = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed 5 connections to the target.",
                evidence_ids=["zeek-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    empty_draft = NetworkDraft(
        findings=[],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[],
    )
    model = MagicMock()
    invoke = model.with_structured_output.return_value.invoke
    invoke.side_effect = [numerical_draft, empty_draft]

    with patch(
        "app.modules.agents.network.report.build_network_llm",
        return_value=model,
    ):
        with pytest.raises(ValueError) as exc_info:
            build_network_report(**report_inputs)

    message = str(exc_info.value)
    assert "LLM returned no investigation findings" in message
    assert "attempt1_findings=1" in message
    assert "attempt1_reason=unsupported_numerical_claim" in message
    assert "192.0.2.10" not in message
    assert "zeek-001" not in message
