"""Regression tests: os_agent must never persist placeholder "..." output."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.modules.agents.os_agent import agent as agent_module
from app.modules.agents.os_agent.agent import OSDraft, OSFinding
from app.schemas.alerts import AlertSchema, Source, Target


def _alert() -> AlertSchema:
    return AlertSchema(
        alert_id="ALT-PLACEHOLDER-1",
        rule_id="SSH-BRUTE-001",
        rule_type="sigma",
        alert_type="ssh_brute_force",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 5, tzinfo=timezone.utc),
        source=Source(ip="203.0.113.50"),
        target=Target(ip="192.0.2.20", asset="linux-server-01"),
        details={},
    )


def test_is_placeholder_text_detects_ellipsis_and_tokens() -> None:
    for placeholder in (
        "",
        "   ",
        "...",
        " . . . ",
        "\u2026",
        "N/A",
        "none",
        "TODO",
        "[event_ids: OS-BF-001]",
        " [event_ids: OS-BF-001] ... ",
    ):
        assert agent_module._is_placeholder_text(placeholder), placeholder

    for real in (
        "Failed password for invalid user admin from 203.0.113.50 at "
        "2026-11-20T10:00:14Z.",
        "No auditd execve records for linux-server-01 between 10:00Z and "
        "10:30Z.",
    ):
        assert not agent_module._is_placeholder_text(real), real


def test_placeholder_finding_is_rejected() -> None:
    draft = OSDraft(
        assessment="attempted_attack",
        findings=[OSFinding(text="...", event_ids=["OS-BF-001"])],
        confidence=0.8,
        missing_evidence=[],
        recommended_actions=[],
    )

    with pytest.raises(ValueError, match="placeholder"):
        agent_module._validate_findings(draft, [], "attempted_attack")


def test_placeholder_missing_evidence_and_recommendations_are_filtered() -> None:
    concrete_missing = (
        "No auditd execve records for linux-server-01 between 10:00Z and "
        "10:30Z."
    )
    concrete_action = "Review and rotate SSH credentials for targeted accounts."

    draft = OSDraft(
        assessment="inconclusive",
        findings=[],
        confidence=0.3,
        missing_evidence=["...", "  ", concrete_missing],
        recommended_actions=["...", "\u2026", concrete_action],
    )

    result = agent_module._build_result(
        alert=_alert(),
        source_ip="203.0.113.50",
        host="linux-server-01",
        evidence=[],
        draft=draft,
    )

    assert result.details["missing_evidence"] == [concrete_missing]
    assert result.recommended_actions == [concrete_action]


def test_recommendation_sanitizer_filters_placeholders_and_raw_commands() -> None:
    draft = OSDraft(
        assessment="attempted_attack",
        findings=[
            OSFinding(
                text="Failed logins observed for admin.",
                event_ids=["OS-BF-001"],
            )
        ],
        confidence=0.6,
        missing_evidence=[],
        recommended_actions=[
            "...",
            "Run `iptables -A INPUT -s 203.0.113.50 -j DROP`",
            "Correlate with network telemetry for 203.0.113.50.",
        ],
    )

    recommendations, sanitized = agent_module._sanitize_recommendations(draft)

    assert recommendations == ["Correlate with network telemetry for 203.0.113.50."]
    assert sanitized is True