"""Regression tests for Web Agent integration fixes (Fix 7).

Covers: deterministic result identity across retries/follow-ups, invalid
LLM output never becoming findings, LLM/provider failures, timeouts surfaced
as retrieval failures, malformed events, missing evidence without fabricated
references, and correct InvestigationResultSchema output through the
Orchestrator adapter boundary.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from app.modules.agents.web.agent import investigate_web_alert
from app.modules.agents.web.tests.test_web_agent import (
    create_ai_result,
    create_alert,
    create_event,
)


def _invalid_llm_fallback_result() -> dict:
    """Shape returned by ai_analyzer._build_partial_fallback after retry."""
    return {
        "status": "PARTIAL",
        "assessment_status": "PARTIAL",
        "assessments": [],
        "overall_confidence": 0.0,
        "summary": "AI response could not be validated after retry.",
        "attack_assessment": "Investigation result is incomplete.",
        "attack_chain": [],
        "impact_assessment": "Unknown.",
        "recommended_actions": ["This must not surface as a recommendation."],
        "limitations": [
            "AI response failed parsing or validation after retry.",
            "AI returned an invalid response object.",
        ],
        "unassessed_event_references": ["event-0"],
        "evidence": [{"event_id": "EVENT-001", "request": {"method": "GET", "url": "/x"}}],
        "matched_event_indices": [],
    }


def test_normal_web_investigation_schema_output() -> None:
    alert = create_alert()
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ):
        result = investigate_web_alert(alert, [create_event()])

    assert result.agent_id == "WEB"
    assert result.alert_id == alert.alert_id
    assert result.status == "COMPLETED"
    assert result.result_id.startswith("web-result-")
    assert "SQL injection attempt detected." in result.findings
    assert result.evidence[0]["event_id"] == "EVENT-001"
    assert result.recommended_actions == ["Review database logs.", "Validate user input."]


def test_empty_related_events_is_skipped_without_findings() -> None:
    result = investigate_web_alert(create_alert(), [])

    assert result.status == "SKIPPED"
    assert result.findings == []
    assert result.evidence == []
    assert result.confidence == 0.0
    assert result.details["ai_investigation"]["limitations"]


def test_invalid_llm_output_becomes_failed_not_findings() -> None:
    alert = create_alert()
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=_invalid_llm_fallback_result(),
    ):
        result = investigate_web_alert(alert, [create_event()])

    assert result.status == "FAILED"
    assert result.findings == []
    assert result.recommended_actions == []
    assert result.confidence == 0.0
    limitations = result.details["ai_investigation"]["limitations"]
    assert any("treated as FAILED" in item for item in limitations)
    # Real sanitized evidence references are preserved (evidence-first), but
    # no finding text is taken from the invalid AI response.
    assert [item["event_id"] for item in result.evidence] == ["EVENT-001"]


def test_genuine_partial_result_still_preserves_findings() -> None:
    partial = create_ai_result(status="PARTIAL")
    partial["assessment_status"] = "PARTIAL"
    partial["unassessed_event_references"] = ["event-1"]
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=partial,
    ):
        result = investigate_web_alert(create_alert(), [create_event()])

    assert result.status == "PARTIAL"
    assert "SQL injection attempt detected." in result.findings
    assert result.recommended_actions == partial["recommended_actions"]


def test_llm_provider_failure_is_failed_without_findings() -> None:
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        side_effect=RuntimeError("provider unavailable"),
    ):
        result = investigate_web_alert(create_alert(), [create_event()])

    assert result.status == "FAILED"
    assert result.findings == []
    assert result.recommended_actions == []
    assert result.confidence == 0.0


def test_llm_timeout_is_failed_without_findings() -> None:
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        side_effect=TimeoutError("LLM timed out"),
    ):
        result = investigate_web_alert(create_alert(), [create_event()])

    assert result.status == "FAILED"
    assert result.findings == []


def test_events_provider_failure_is_explicit_failed_result() -> None:
    def _boom(_alert):
        raise RuntimeError("elasticsearch unreachable")

    result = investigate_web_alert(
        create_alert(), [], events_provider=_boom
    )

    assert result.status == "FAILED"
    assert result.findings == []
    assert result.evidence == []
    limitations = result.details["ai_investigation"]["limitations"]
    assert any("retrieval failed" in item for item in limitations)


def test_events_provider_timeout_is_explicit_failed_result() -> None:
    def _slow(_alert):
        raise TimeoutError("elasticsearch query timed out")

    result = investigate_web_alert(
        create_alert(), [], events_provider=_slow
    )

    assert result.status == "FAILED"
    assert result.findings == []


def test_malformed_events_raise_value_error() -> None:
    with pytest.raises(ValueError):
        investigate_web_alert(create_alert(), ["not-a-dict"])  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        investigate_web_alert(
            create_alert(), [], events_provider=lambda _a: ["nope"]  # type: ignore[return-value]
        )


def test_missing_evidence_is_not_fabricated() -> None:
    ai_result = create_ai_result(evidence=[])
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=ai_result,
    ):
        result = investigate_web_alert(create_alert(), [create_event()])

    assert result.status == "COMPLETED"
    assert result.evidence == []


def test_result_id_is_stable_for_same_alert_and_evidence() -> None:
    alert = create_alert()
    event = create_event()
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ):
        first = investigate_web_alert(alert, [event])
        second = investigate_web_alert(alert, [create_event()])

    # Retry/follow-up re-run of the same investigation: identical identity,
    # so downstream deduplication applies instead of double-counting.
    assert first.result_id == second.result_id


def test_result_id_differs_for_different_followup_target() -> None:
    alert = create_alert()
    followup = alert.model_copy(
        update={
            "target": {"ip": "10.0.0.99", "asset": None},
            "details": {"parent_alert_id": alert.alert_id, "followup_round": 1},
        }
    )
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ):
        first = investigate_web_alert(alert, [create_event()])
        second = investigate_web_alert(followup, [create_event(event_id="EVENT-999")])

    assert first.result_id != second.result_id
    assert second.agent_id == "WEB"
    assert second.alert_id == alert.alert_id


def test_result_id_distinguishes_interpretations_for_same_alert_and_evidence() -> None:
    """Same alert/evidence with a different interpretation must not collide:
    result_id encodes findings/status/confidence/actions/details."""
    from app.modules.agents.web.services.investigation import (
        build_investigation_result,
    )

    alert = create_alert()
    evidence = [create_event()]
    baseline = build_investigation_result(
        alert, ["SQLi detected"], evidence, 0.4,
        recommended_actions=["Review logs"], details={"note": "a"},
        status="COMPLETED",
    )
    # Identical retry (same evidence identity) stays stable.
    retry = build_investigation_result(
        alert, ["SQLi detected"], [create_event()], 0.4,
        recommended_actions=["Review logs"], details={"note": "a"},
        status="COMPLETED",
    )
    assert retry.result_id == baseline.result_id

    variants = [
        build_investigation_result(
            alert, ["SQLi detected", "Second finding"], evidence, 0.4,
            recommended_actions=["Review logs"], details={"note": "a"},
            status="COMPLETED",
        ),
        build_investigation_result(
            alert, ["SQLi detected"], evidence, 0.4,
            recommended_actions=["Review logs"], details={"note": "a"},
            status="PARTIAL",
        ),
        build_investigation_result(
            alert, ["SQLi detected"], evidence, 0.9,
            recommended_actions=["Review logs"], details={"note": "a"},
            status="COMPLETED",
        ),
        build_investigation_result(
            alert, ["SQLi detected"], evidence, 0.4,
            recommended_actions=["Different action"], details={"note": "a"},
            status="COMPLETED",
        ),
        build_investigation_result(
            alert, ["SQLi detected"], evidence, 0.4,
            recommended_actions=["Review logs"], details={"note": "b"},
            status="COMPLETED",
        ),
    ]
    ids = {baseline.result_id, *(v.result_id for v in variants)}
    assert len(ids) == len(variants) + 1


def test_followup_provenance_is_copied_into_web_result_details() -> None:
    alert = create_alert()
    followup = alert.model_copy(
        update={
            "details": {
                "parent_alert_id": alert.alert_id,
                "followup_round": 2,
                "followup_from_result_id": "web-result-source",
                "source_result_id": "web-result-source",
            }
        }
    )
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=create_ai_result(),
    ):
        result = investigate_web_alert(followup, [create_event()])

    assert result.details["parent_alert_id"] == alert.alert_id
    assert result.details["followup_round"] == 2
    assert result.details["followup_from_result_id"] == "web-result-source"
    assert result.details["source_result_id"] == "web-result-source"
