import asyncio
from datetime import datetime, timezone

import pytest

from app.modules.orchestration.models import (
    AGENT_KEYS,
    AgentExecutionRecord,
    FollowUpPlanDraft,
    FollowUpRequestDraft,
    LLMProviderEvent,
    OrchestratorDependencies,
    RoutingPlanDraft,
)
from app.modules.orchestration.routing import (
    plan_followup_tasks,
    plan_initial_tasks,
)
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.investigations import InvestigationResultSchema


def _make_alert(**overrides) -> AlertSchema:
    base = {
        "alert_id": "ORCH-ALT-1",
        "rule_id": "RULE-ORCH-1",
        "rule_type": "web",
        "alert_type": "sqli_attempt",
        "severity": "high",
        "timestamp": datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
        "source": Source(ip="198.51.100.10"),
        "target": Target(ip="203.0.113.5", asset="web-01"),
        "evidence": [],
        "details": {"uri": "/login"},
    }
    base.update(overrides)
    return AlertSchema(**base)


def _make_result(
    *,
    result_id: str = "res-1",
    agent_id: str = "WEB",
    status: str = "COMPLETED",
    evidence: list | None = None,
    details: dict | None = None,
) -> InvestigationResultSchema:
    return InvestigationResultSchema(
        result_id=result_id,
        alert_id="ORCH-ALT-1",
        agent_id=agent_id,
        status=status,
        findings=["Suspicious SQLi request observed."],
        evidence=evidence if evidence is not None else [],
        confidence=0.85,
        recommended_actions=[],
        details=details if details is not None else {},
    )


class FakeLLMRouter:
    def __init__(self, draft=None, source=None, events=None):
        self._draft = draft
        self._source = source
        self._events = events or []
        self.calls = []

    async def ainvoke_structured(self, **kwargs):
        self.calls.append(kwargs)
        return self._draft, self._source, self._events


# ---------------------------------------------------------------------------
# Test 7: plan_initial_tasks()
# ---------------------------------------------------------------------------


def test_plan_initial_tasks_none_router_returns_retry():
    alert = _make_alert()
    deps = OrchestratorDependencies()

    res = asyncio.run(plan_initial_tasks(alert, deps, None))

    assert res.retry_required is True
    assert res.tasks == []
    assert "unavailable" in (res.stop_reason or "")


def test_plan_initial_tasks_llm_failure_returns_retry():
    alert = _make_alert()
    deps = OrchestratorDependencies()
    events = [
        LLMProviderEvent(
            stage="triage",
            round_number=0,
            provider="groq",
            outcome="failed",
            error_category="llm_error",
            error_message="429",
        ),
        LLMProviderEvent(
            stage="triage",
            round_number=0,
            provider="gemini",
            outcome="failed",
            error_category="llm_error",
            error_message="timeout",
        ),
    ]
    router = FakeLLMRouter(draft=None, source=None, events=events)

    res = asyncio.run(plan_initial_tasks(alert, deps, router))

    assert res.retry_required is True
    assert res.tasks == []
    assert "groq, gemini" in (res.stop_reason or "")


def test_plan_initial_tasks_ambiguous_dispatches_all_agents():
    alert = _make_alert(alert_type="unknown_alert")
    deps = OrchestratorDependencies()
    router = FakeLLMRouter(
        draft=RoutingPlanDraft(
            selected_agents=["web"],
            is_ambiguous=True,
            reasoning="",
        ),
        source="groq",
    )

    res = asyncio.run(plan_initial_tasks(alert, deps, router))

    assert res.retry_required is False
    assert res.decision_source == "groq"
    assert [t.agent_key for t in res.tasks] == list(AGENT_KEYS)
    assert "ambiguous" in res.tasks[0].reason


def test_plan_initial_tasks_empty_selected_agents_non_ambiguous_returns_retry():
    alert = _make_alert()
    deps = OrchestratorDependencies()
    router = FakeLLMRouter(
        draft=RoutingPlanDraft(
            selected_agents=[],
            is_ambiguous=False,
            reasoning="Unsure",
        ),
        source="gemini",
    )

    res = asyncio.run(plan_initial_tasks(alert, deps, router))

    assert res.retry_required is True
    assert res.tasks == []
    assert "empty agent list" in (res.stop_reason or "")


def test_plan_initial_tasks_deduplicates_selected_agents():
    alert = _make_alert()
    deps = OrchestratorDependencies()
    router = FakeLLMRouter(
        draft=RoutingPlanDraft(
            selected_agents=["web", "web", "os_agent"],
            is_ambiguous=False,
            reasoning="Web RCE indicators require web and OS correlation.",
        ),
        source="groq",
    )

    res = asyncio.run(plan_initial_tasks(alert, deps, router))

    assert res.retry_required is False
    assert [t.agent_key for t in res.tasks] == ["web", "os_agent"]
    assert all(t.round_number == 0 for t in res.tasks)


# ---------------------------------------------------------------------------
# Test 8: plan_followup_tasks()
# ---------------------------------------------------------------------------


def test_plan_followup_tasks_max_rounds_reached_stops():
    res = asyncio.run(
        plan_followup_tasks(
            root_alert=_make_alert(),
            current_round=2,
            max_followup_rounds=2,
            current_results=[_make_result()],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(),
            llm_router=FakeLLMRouter(),
        )
    )

    assert res.tasks == []
    assert res.decision.action == "stop"
    assert "Maximum configured follow-up rounds" in res.decision.reason


def test_plan_followup_tasks_no_usable_results_stops():
    failed_res = _make_result(status="FAILED")
    res = asyncio.run(
        plan_followup_tasks(
            root_alert=_make_alert(),
            current_round=0,
            max_followup_rounds=3,
            current_results=[failed_res],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(),
            llm_router=FakeLLMRouter(),
        )
    )

    assert res.tasks == []
    assert res.decision.action == "stop"
    assert "No completed, partial, or inconclusive" in res.decision.reason


def test_plan_followup_tasks_none_router_returns_retry():
    res = asyncio.run(
        plan_followup_tasks(
            root_alert=_make_alert(),
            current_round=0,
            max_followup_rounds=3,
            current_results=[_make_result()],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(),
            llm_router=None,
        )
    )

    assert res.tasks == []
    assert res.retry_required is True
    assert res.decision.action == "stop"


def test_plan_followup_tasks_llm_failure_returns_retry():
    events = [
        LLMProviderEvent(
            stage="review",
            round_number=0,
            provider="groq",
            outcome="failed",
            error_category="llm_error",
            error_message="err",
        )
    ]
    router = FakeLLMRouter(draft=None, source=None, events=events)

    res = asyncio.run(
        plan_followup_tasks(
            root_alert=_make_alert(),
            current_round=0,
            max_followup_rounds=3,
            current_results=[_make_result()],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(),
            llm_router=router,
        )
    )

    assert res.tasks == []
    assert res.retry_required is True
    assert "groq" in (res.stop_reason or "")


def test_plan_followup_tasks_should_followup_false_stops():
    router = FakeLLMRouter(
        draft=FollowUpPlanDraft(
            should_followup=False,
            requests=[],
            reasoning="Evidence is complete.",
        ),
        source="groq",
    )

    res = asyncio.run(
        plan_followup_tasks(
            root_alert=_make_alert(),
            current_round=0,
            max_followup_rounds=3,
            current_results=[_make_result()],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(),
            llm_router=router,
        )
    )

    assert res.tasks == []
    assert res.retry_required is False
    assert res.decision.action == "stop"
    assert res.decision.decision_source == "groq"


def test_plan_followup_tasks_valid_grounded_request_continues():
    root_alert = _make_alert()
    web_result = _make_result(
        result_id="res-web-1",
        agent_id="WEB",
        status="COMPLETED",
        evidence=[
            {
                "event_id": "web-evt-1",
                "source_ip": "198.51.100.10",
                "target_ip": "203.0.113.5",
                "target": "web-01",
                "timestamp": "2026-12-17T12:00:00+00:00",
            }
        ],
    )
    router = FakeLLMRouter(
        draft=FollowUpPlanDraft(
            should_followup=True,
            requests=[
                FollowUpRequestDraft(
                    agent_key="os_agent",
                    reason="Check host for RCE impact.",
                    source_ip="198.51.100.10",
                    target_ip="203.0.113.5",
                    target_asset="web-01",
                    alert_type_hint="web_rce",
                    evidence_ids=["web-evt-1"],
                )
            ],
            reasoning="Need OS telemetry for web RCE.",
        ),
        source="groq",
    )

    res = asyncio.run(
        plan_followup_tasks(
            root_alert=root_alert,
            current_round=0,
            max_followup_rounds=3,
            current_results=[web_result],
            current_outcomes=[
                AgentExecutionRecord(
                    task_key="k0",
                    agent_id="WEB",
                    agent_key="web",
                    round_number=0,
                    execution_status="COMPLETED",
                    result_id="res-web-1",
                )
            ],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(os_runner=lambda _a, _r: None),
            llm_router=router,
        )
    )

    assert res.decision.action == "continue"
    assert res.decision.scheduled_agents == ["os_agent"]
    assert len(res.tasks) == 1
    assert res.tasks[0].round_number == 1


def test_plan_followup_tasks_ungrounded_request_blocked_by_guardrails():
    root_alert = _make_alert()
    web_result = _make_result(
        evidence=[{"event_id": "web-evt-1", "source_ip": "198.51.100.10"}],
    )
    router = FakeLLMRouter(
        draft=FollowUpPlanDraft(
            should_followup=True,
            requests=[
                FollowUpRequestDraft(
                    agent_key="os_agent",
                    reason="Pivot to fabricated IP.",
                    source_ip="192.0.2.254",
                    evidence_ids=["fabricated-id"],
                )
            ],
            reasoning="Pivot",
        ),
        source="gemini",
    )

    res = asyncio.run(
        plan_followup_tasks(
            root_alert=root_alert,
            current_round=0,
            max_followup_rounds=3,
            current_results=[web_result],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(os_runner=lambda _a, _r: None),
            llm_router=router,
        )
    )

    assert res.tasks == []
    assert res.decision.action == "stop"
    assert "guardrails" in res.decision.reason


def test_plan_followup_tasks_empty_results_stops():
    res = asyncio.run(
        plan_followup_tasks(
            root_alert=_make_alert(),
            current_round=0,
            max_followup_rounds=3,
            current_results=[],
            current_outcomes=[],
            dispatched_keys=set(),
            deps=OrchestratorDependencies(),
            llm_router=FakeLLMRouter(),
        )
    )

    assert res.tasks == []
    assert res.decision.action == "stop"
    assert "No completed, partial, or inconclusive" in res.decision.reason
