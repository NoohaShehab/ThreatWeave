"""Regression tests for Web result-ID canonicalization of unordered inputs."""
from __future__ import annotations

from app.modules.agents.web.services.investigation import (
    build_investigation_result,
)
from app.modules.agents.web.tests.test_web_agent import create_alert, create_event


def _build(
    *,
    findings: list[str],
    events: list[dict],
    recommended_actions: list[str],
    details: dict,
):
    return build_investigation_result(
        create_alert(),
        findings,
        events,
        0.4,
        recommended_actions=recommended_actions,
        details=details,
        status="COMPLETED",
    )


def test_stable_result_id_canonicalizes_unordered_collections() -> None:
    events = [
        create_event(event_id="EVENT-001"),
        create_event(event_id="EVENT-002"),
    ]
    base_details = {
        "ai_investigation": {
            "limitations": ["limitation A", "limitation B"],
            "unassessed_event_references": ["event-1", "event-0"],
            "assessments": [
                {"event_reference": "event-0", "verdict": "suspicious"},
                {"event_reference": "event-1", "verdict": "benign"},
            ],
            "attack_chain": ["Step 1", "Step 2"],
        }
    }
    reordered_details = {
        "ai_investigation": {
            "limitations": ["limitation B", "limitation A"],
            "unassessed_event_references": ["event-0", "event-1"],
            "assessments": [
                {"event_reference": "event-1", "verdict": "benign"},
                {"event_reference": "event-0", "verdict": "suspicious"},
            ],
            "attack_chain": ["Step 1", "Step 2"],
        }
    }

    base = _build(
        findings=["SQL injection detected", "Second finding"],
        events=events,
        recommended_actions=["Review logs", "Block source IP"],
        details=base_details,
    )
    reordered = _build(
        findings=["Second finding", "SQL injection detected"],
        events=list(reversed(events)),
        recommended_actions=["Block source IP", "Review logs"],
        details=reordered_details,
    )

    assert reordered.result_id == base.result_id
    # The result payload itself preserves original presentation order.
    assert base.recommended_actions == ["Review logs", "Block source IP"]


def test_stable_result_id_preserves_ordered_attack_chain_semantics() -> None:
    events = [create_event(event_id="EVENT-001")]
    base = _build(
        findings=["SQL injection detected"],
        events=events,
        recommended_actions=["Review logs"],
        details={"ai_investigation": {"attack_chain": ["Step 1", "Step 2"]}},
    )
    chain_reversed = _build(
        findings=["SQL injection detected"],
        events=events,
        recommended_actions=["Review logs"],
        details={"ai_investigation": {"attack_chain": ["Step 2", "Step 1"]}},
    )

    assert chain_reversed.result_id != base.result_id


def test_stable_result_id_still_distinguishes_meaningful_content_changes() -> None:
    events = [create_event(event_id="EVENT-001")]
    base = _build(
        findings=["SQL injection detected"],
        events=events,
        recommended_actions=["Review logs"],
        details={"ai_investigation": {"limitations": ["limitation A"]}},
    )
    different_finding = _build(
        findings=["SQL injection detected", "Additional finding"],
        events=events,
        recommended_actions=["Review logs"],
        details={"ai_investigation": {"limitations": ["limitation A"]}},
    )
    different_actions = _build(
        findings=["SQL injection detected"],
        events=events,
        recommended_actions=["Block source IP"],
        details={"ai_investigation": {"limitations": ["limitation A"]}},
    )

    assert different_finding.result_id != base.result_id
    assert different_actions.result_id != base.result_id
