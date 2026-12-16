"""Tests for the ThreatWeave LangGraph Orchestrator."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from unittest.mock import MagicMock, patch
from uuid import uuid4

from langchain_core.messages import AIMessage
import pytest

from app.modules.agents.network.exceptions import NetworkLLMError
from app.modules.agents.network.repository import DummyNetworkRepository
from app.modules.agents.os_agent.agent import OSDraft, OSFinding
from app.modules.agents.os_agent.mock_logs import MOCK_OS_LOGS
from app.modules.agents.os_agent.repository import MockOSLogRepository
from app.modules.orchestration import (
    OrchestratorDependencies,
    OrchestratorLLMConfig,
    OrchestratorLLMRouter,
    OrchestratorResult,
    ainvestigate_alert,
    build_orchestrator_graph,
    investigate_alert,
    run_orchestrator,
)
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.investigations import InvestigationResultSchema

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "network"


def make_alert(
    *,
    alert_id: str = "ALT-ORCH-001",
    rule_id: str = "RULE-001",
    rule_type: str = "web_attack",
    alert_type: str = "SQLI_ATTEMPT",
    severity: str = "high",
    timestamp: datetime | None = None,
    source_ip: str = "192.0.2.10",
    target_ip: str | None = "192.0.2.20",
    target_asset: str | None = "web-server-01",
    evidence: list | None = None,
    details: dict | None = None,
) -> AlertSchema:
    return AlertSchema(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_type=rule_type,
        alert_type=alert_type,
        severity=severity,
        timestamp=timestamp
        if timestamp is not None
        else datetime(2026, 11, 20, 10, 0, 10, tzinfo=timezone.utc),
        source=Source(ip=source_ip),
        target=Target(ip=target_ip, asset=target_asset),
        evidence=evidence or [],
        details=details or {},
    )


def make_result(
    *,
    agent_id: str,
    alert_id: str = "ALT-ORCH-001",
    status: str = "COMPLETED",
    findings: list[str] | None = None,
    evidence: list[dict] | None = None,
    confidence: float = 0.8,
    missing_evidence: list[str] | None = None,
    limitations: list[str] | None = None,
    extra_details: dict | None = None,
) -> InvestigationResultSchema:
    details: dict = dict(extra_details or {})
    if missing_evidence is not None:
        details["missing_evidence"] = missing_evidence
    if limitations is not None:
        details["ai_investigation"] = {
            "status": status,
            "assessments": [
                {
                    "event_reference": "event-0",
                    "verdict": "suspicious",
                    "confidence": confidence,
                    "indicators": ["lfi"],
                    "reasoning": "Suspicious activity observed.",
                }
            ]
            if evidence
            else [],
            "limitations": limitations,
        }

    return InvestigationResultSchema(
        result_id=f"RES-{agent_id}-{uuid4().hex[:8]}",
        alert_id=alert_id,
        agent_id=agent_id,
        status=status,
        findings=findings if findings is not None else [f"{agent_id} finding"],
        evidence=evidence or [],
        confidence=confidence,
        recommended_actions=["Review telemetry before acting."],
        details=details,
    )


def _no_llm_config() -> OrchestratorLLMConfig:
    return OrchestratorLLMConfig(
        groq_api_key=None,
        groq_model=None,
        gemini_api_key=None,
        gemini_model=None,
        timeout_seconds=5.0,
        max_retries=1,
    )


def _triage_client(
    selected_agents: list[str] | None = None,
    *,
    is_ambiguous: bool = False,
    should_followup: bool = False,
    followup_requests: list[dict] | None = None,
    reasoning: str = "Mock Orchestrator decision.",
) -> MagicMock:
    agents = (
        ["web", "network", "os_agent"]
        if selected_agents is None
        else selected_agents
    )
    client = MagicMock()

    def _side_effect(messages):
        sys_text = messages[0].content
        if "Alert Triage Router" in sys_text:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": agents,
                        "is_ambiguous": is_ambiguous,
                        "reasoning": reasoning,
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": should_followup,
                    "requests": followup_requests or [],
                    "reasoning": reasoning,
                }
            )
        )

    client.invoke.side_effect = _side_effect
    return client


def _explicit_web_events_provider(alert: AlertSchema) -> list[dict]:
    """Test-local provider supplying explicit events (real-data-only policy).

    Production code must never fall back to dummy events; tests that run the
    real Web agent entrypoint inject events explicitly through this provider,
    shaped from the alert's own source/target/timestamp/evidence.
    """
    evidence_ids = [e for e in (alert.evidence or []) if isinstance(e, str) and e]
    ids = evidence_ids or ["WEB-EVENT-001"]
    endpoint = (alert.details or {}).get("endpoint", "/products")

    def _event(event_id: str, when) -> dict:
        return {
            "event_id": event_id,
            "source_ip": str(alert.source.ip),
            "target": alert.target.asset,
            "timestamp": when.isoformat(),
            "request": {
                "method": "GET",
                "url": endpoint,
                "headers": {"User-Agent": "Mozilla/5.0"},
                "body": None,
            },
            "response": {"status_code": 200},
        }

    events = [_event(event_id, alert.timestamp) for event_id in ids]
    if len(ids) == 1:
        # One correlated companion (same source/target, within the window),
        # mirroring the explicit+correlated pair these tests' LLM fakes assess.
        events.append(
            _event(f"{ids[0]}-CORR", alert.timestamp + timedelta(seconds=30))
        )
    return events


def _simple_deps(**overrides) -> OrchestratorDependencies:
    defaults = {
        "llm_config": _no_llm_config(),
        "web_events_provider": lambda _alert: [],
        "network_repository_factory": lambda _alert: DummyNetworkRepository(
            FIXTURES_DIR / "port_scan.json"
        ),
        "os_repository_factory": lambda _alert: MockOSLogRepository(MOCK_OS_LOGS),
    }
    defaults.update(overrides)
    return OrchestratorDependencies(**defaults)


def test_graph_contains_expected_nodes():
    graph = build_orchestrator_graph(_simple_deps())
    node_names = set(graph.get_graph().nodes.keys())
    assert {
        "alert_dispatcher",
        "web_agent",
        "network_agent",
        "os_agent",
        "collect_responses",
        "review_followup",
    }.issubset(node_names)


def test_unknown_alert_with_llm_ambiguity_dispatches_all_three_agents():
    seen: list[str] = []

    def web_runner(alert, _events):
        seen.append("web")
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    def net_runner(alert, _repo):
        seen.append("network")
        return make_result(
            agent_id="network_agent",
            alert_id=alert.alert_id,
            status="completed",
            missing_evidence=[],
        )

    async def os_runner(alert, _repo):
        seen.append("os_agent")
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
            missing_evidence=[],
        )

    # Even if selected_agents is partial/empty, is_ambiguous=True triggers all 3 agents.
    groq_client = _triage_client(["web"], is_ambiguous=True)
    alert = make_alert(rule_type="unknown", alert_type="UNKNOWN")
    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=groq_client,
            web_runner=web_runner,
            network_runner=net_runner,
            os_runner=os_runner,
            max_followup_rounds=0,
        ),
    )

    assert set(seen) == {"web", "network", "os_agent"}
    assert res.status == "COMPLETED"
    assert res.retry_required is False
    assert res.stopped_at_stage == "completed"
    assert len(res.results) == 3
    assert res.followup_rounds_executed == 0
    assert all(ev.provider != "deterministic" for ev in res.llm_events)


def test_total_llm_outage_on_triage_returns_pending_retry_without_dispatching_agents():
    called = {"web": 0, "network": 0, "os_agent": 0}

    alert = make_alert(rule_type="unknown", alert_type="UNKNOWN")
    res = investigate_alert(
        alert,
        _simple_deps(
            web_runner=lambda a, _ev: called.__setitem__("web", called["web"] + 1)
            or make_result(agent_id="WEB", alert_id=a.alert_id),
            network_runner=lambda a, _r: called.__setitem__("network", called["network"] + 1)
            or make_result(agent_id="network_agent", alert_id=a.alert_id, status="completed"),
            os_runner=lambda a, _r: called.__setitem__("os_agent", called["os_agent"] + 1)
            or make_result(agent_id="os_agent", alert_id=a.alert_id, status="completed"),
        ),
    )

    assert called == {"web": 0, "network": 0, "os_agent": 0}
    assert res.status == "PENDING_RETRY"
    assert res.retry_required is True
    assert res.stopped_at_stage == "triage"
    assert res.stop_reason is not None
    assert res.results == []
    assert res.outcomes == []
    assert res.rounds_executed == 0
    assert {ev.provider for ev in res.llm_events} == {"groq", "gemini"}
    assert all(ev.outcome == "skipped" for ev in res.llm_events)


def test_parallel_execution_across_independent_agents():
    intervals: list[tuple[str, float, float]] = []

    def web_runner(alert, _events):
        start = time.perf_counter()
        time.sleep(0.15)
        intervals.append(("web", start, time.perf_counter()))
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    def net_runner(alert, _repo):
        start = time.perf_counter()
        time.sleep(0.15)
        intervals.append(("network", start, time.perf_counter()))
        return make_result(
            agent_id="network_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    async def os_runner(alert, _repo):
        start = time.perf_counter()
        await asyncio.sleep(0.15)
        intervals.append(("os_agent", start, time.perf_counter()))
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    wall_start = time.perf_counter()
    res = asyncio.run(
        ainvestigate_alert(
            make_alert(rule_type="unknown", alert_type="UNKNOWN"),
            _simple_deps(
                groq_client=_triage_client(is_ambiguous=True),
                web_runner=web_runner,
                network_runner=net_runner,
                os_runner=os_runner,
                max_followup_rounds=0,
            ),
        )
    )
    elapsed = time.perf_counter() - wall_start

    assert res.status == "COMPLETED"
    assert len(intervals) == 3
    # Serial execution would take >= 0.45s; parallel execution finishes well under 0.38s.
    assert elapsed < 0.38
    latest_start = max(start for _, start, _ in intervals)
    earliest_end = min(end for _, _, end in intervals)
    assert latest_start < earliest_end


def test_missing_network_target_ip_skips_network_without_stopping_others():
    net_called = False

    def web_runner(alert, _events):
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    def net_runner(alert, _repo):
        nonlocal net_called
        net_called = True
        return make_result(agent_id="network_agent", alert_id=alert.alert_id)

    async def os_runner(alert, _repo):
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    alert = make_alert(
        rule_type="unknown",
        alert_type="UNKNOWN",
        target_ip=None,
        target_asset="web-server-01",
    )
    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            web_runner=web_runner,
            network_runner=net_runner,
            os_runner=os_runner,
            max_followup_rounds=0,
        ),
    )

    assert net_called is False
    assert res.status == "PARTIAL"
    assert len(res.results) == 2
    net_outcomes = [o for o in res.outcomes if o.agent_key == "network"]
    assert len(net_outcomes) == 1
    assert net_outcomes[0].execution_status == "SKIPPED"
    assert net_outcomes[0].error_category == "missing_input"
    assert "target.ip" in (net_outcomes[0].error_message or "")


def test_naive_timestamp_skips_web_and_network_while_invalid_timestamp_skips_all():
    naive_alert = make_alert(
        rule_type="unknown",
        alert_type="UNKNOWN",
        timestamp=datetime(2026, 11, 20, 10, 0, 10),
    )
    res_naive = investigate_alert(
        naive_alert,
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            os_runner=lambda alert, _repo: make_result(
                agent_id="os_agent",
                alert_id=alert.alert_id,
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )

    assert res_naive.status == "PARTIAL"
    by_key = {o.agent_key: o for o in res_naive.outcomes}
    assert by_key["web"].execution_status == "SKIPPED"
    assert by_key["web"].error_category == "validation_error"
    assert by_key["network"].execution_status == "SKIPPED"
    assert by_key["network"].error_category == "validation_error"
    assert by_key["os_agent"].execution_status == "COMPLETED"

    invalid_ts_alert = AlertSchema.model_construct(
        alert_id="ALT-BAD-TS",
        rule_id="RULE-1",
        rule_type="unknown",
        alert_type="UNKNOWN",
        severity="low",
        timestamp="not-a-datetime",
        source=Source(ip="192.0.2.10"),
        target=Target(ip="192.0.2.20", asset="linux-server-01"),
        evidence=[],
        details={},
    )
    res_invalid = investigate_alert(
        invalid_ts_alert,
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            max_followup_rounds=0,
        ),
    )
    assert res_invalid.status == "FAILED"
    assert len(res_invalid.outcomes) == 3
    assert all(o.execution_status == "SKIPPED" for o in res_invalid.outcomes)
    assert all(o.error_category == "validation_error" for o in res_invalid.outcomes)


def test_web_agent_runs_without_source_ip_while_network_and_os_skip():
    alert_without_source = AlertSchema.model_construct(
        alert_id="WEB-NO-SRC-001",
        rule_id="WEB-RULE-001",
        rule_type="unknown",
        alert_type="UNKNOWN",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 0, 10, tzinfo=timezone.utc),
        source=None,
        target=Target(ip="192.0.2.20", asset="web-server-01"),
        evidence=["WEB-EVENT-001"],
        details={},
    )

    res = investigate_alert(
        alert_without_source,
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            web_runner=lambda alert, _ev: make_result(
                agent_id="WEB",
                alert_id=alert.alert_id,
                status="COMPLETED",
            ),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "PARTIAL"
    assert [r.agent_id for r in res.results] == ["WEB"]
    by_key = {o.agent_key: o for o in res.outcomes}
    assert by_key["web"].execution_status == "COMPLETED"
    assert by_key["network"].execution_status == "SKIPPED"
    assert by_key["network"].error_category == "missing_input"
    assert by_key["os_agent"].execution_status == "SKIPPED"
    assert by_key["os_agent"].error_category == "missing_input"


def test_one_agent_failure_preserves_other_agent_results():
    def web_runner(alert, _events):
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    def net_runner(_alert, _repo):
        raise NetworkLLMError("Groq network request failed")

    async def os_runner(alert, _repo):
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    res = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            web_runner=web_runner,
            network_runner=net_runner,
            os_runner=os_runner,
            max_followup_rounds=0,
        ),
    )

    assert res.status == "PARTIAL"
    assert {r.agent_id for r in res.results} == {"WEB", "os_agent"}
    net_outcome = next(o for o in res.outcomes if o.agent_key == "network")
    assert net_outcome.execution_status == "FAILED"
    assert net_outcome.error_category == "llm_error"


def test_all_agents_failing_returns_structured_failed_result():
    def web_runner(alert, _events):
        return make_result(
            agent_id="WEB",
            alert_id=alert.alert_id,
            status="FAILED",
            limitations=["Web AI failed."],
        )

    def net_runner(_alert, _repo):
        raise NetworkLLMError("Network LLM unavailable")

    async def os_runner(_alert, _repo):
        raise RuntimeError("OS repository offline")

    res = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            web_runner=web_runner,
            network_runner=net_runner,
            os_runner=os_runner,
        ),
    )

    assert res.status == "FAILED"
    # Web returned a FAILED InvestigationResultSchema which is preserved; Network/OS raised so none fabricated.
    assert len(res.results) == 1
    assert res.results[0].status == "FAILED"
    assert len(res.outcomes) == 3
    assert all(o.execution_status == "FAILED" for o in res.outcomes)


def test_sync_agent_timeout_does_not_block_or_emit_late_result():
    import threading

    web_finished = threading.Event()

    def slow_web_runner(alert, _events):
        try:
            time.sleep(0.8)
            return make_result(agent_id="WEB", alert_id=alert.alert_id)
        finally:
            web_finished.set()

    async def fast_os_runner(alert, _repo):
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    async def _run():
        started = time.perf_counter()
        res = await ainvestigate_alert(
            make_alert(rule_type="web_attack", alert_type="web_rce"),
            _simple_deps(
                groq_client=_triage_client(["web", "os_agent"]),
                agent_timeout_seconds=0.05,
                web_runner=slow_web_runner,
                os_runner=fast_os_runner,
                max_followup_rounds=0,
            ),
        )
        elapsed = time.perf_counter() - started
        finished_before_return = web_finished.is_set()
        await asyncio.to_thread(web_finished.wait, 2.0)
        return res, elapsed, finished_before_return

    res, elapsed, finished_before_return = asyncio.run(_run())

    assert finished_before_return is False
    assert elapsed < 0.65
    assert web_finished.is_set()
    assert res.status == "PARTIAL"
    assert [r.agent_id for r in res.results] == ["os_agent"]
    web_outcome = next(o for o in res.outcomes if o.agent_key == "web")
    assert web_outcome.execution_status == "TIMED_OUT"
    assert web_outcome.error_category == "timeout"


def test_groq_succeeds_and_gemini_is_not_called():
    groq_client = _triage_client(["web"], reasoning="SQL injection alert.")
    gemini_client = MagicMock()

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=groq_client,
            gemini_client=gemini_client,
            web_runner=lambda alert, _ev: make_result(
                agent_id="WEB",
                alert_id=alert.alert_id,
            ),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert groq_client.invoke.call_count == 1
    assert gemini_client.invoke.call_count == 0
    assert any(ev.provider == "groq" and ev.outcome == "succeeded" for ev in res.llm_events)
    assert all(ev.provider != "deterministic" for ev in res.llm_events)


def test_groq_fails_triggers_gemini_and_continues():
    groq_client = MagicMock()
    groq_client.invoke.side_effect = RuntimeError("Groq 503 service unavailable")

    gemini_client = _triage_client(["network"], reasoning="Port scan alert.")

    res = investigate_alert(
        make_alert(rule_type="network", alert_type="port_scan"),
        _simple_deps(
            groq_client=groq_client,
            gemini_client=gemini_client,
            network_runner=lambda alert, _repo: make_result(
                agent_id="network_agent",
                alert_id=alert.alert_id,
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert groq_client.invoke.call_count == 2  # 1 initial + 1 retry
    assert gemini_client.invoke.call_count == 1
    assert any(ev.provider == "groq" and ev.outcome == "failed" for ev in res.llm_events)
    assert any(ev.provider == "gemini" and ev.outcome == "succeeded" for ev in res.llm_events)


def test_permanent_auth_error_on_groq_does_not_retry_repeatedly():
    class AuthenticationError(Exception):
        pass

    groq_client = MagicMock()
    groq_client.invoke.side_effect = AuthenticationError("401 invalid_api_key")

    gemini_client = _triage_client(["os_agent"], reasoning="SSH brute force.")

    res = investigate_alert(
        make_alert(rule_type="sigma", alert_type="ssh_brute_force"),
        _simple_deps(
            groq_client=groq_client,
            gemini_client=gemini_client,
            os_runner=lambda alert, _repo: make_result(
                agent_id="os_agent",
                alert_id=alert.alert_id,
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert groq_client.invoke.call_count == 1  # No retry on permanent auth error
    assert gemini_client.invoke.call_count == 1


def test_groq_invalid_output_attempts_gemini():
    groq_client = MagicMock()
    groq_client.invoke.return_value = AIMessage(content="not valid json at all")

    gemini_client = _triage_client(["web"], reasoning="Recovered via Gemini.")

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="XSS_ATTEMPT"),
        _simple_deps(
            groq_client=groq_client,
            gemini_client=gemini_client,
            web_runner=lambda alert, _ev: make_result(
                agent_id="WEB",
                alert_id=alert.alert_id,
            ),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert gemini_client.invoke.call_count == 1
    assert any(
        ev.provider == "groq"
        and ev.outcome == "failed"
        and ev.error_category == "invalid_output"
        for ev in res.llm_events
    )


def test_groq_invalid_agent_key_triggers_failover_to_gemini():
    groq_client = MagicMock()
    groq_client.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "selected_agents": ["imaginary_agent"],
                "is_ambiguous": False,
                "reasoning": "Invalid agent name.",
            }
        )
    )
    gemini_client = _triage_client(["web"], reasoning="Valid web selection.")

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=groq_client,
            gemini_client=gemini_client,
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert gemini_client.invoke.call_count == 1
    assert any(
        ev.provider == "groq"
        and ev.outcome == "failed"
        and ev.error_category == "invalid_output"
        for ev in res.llm_events
    )
    assert any(ev.provider == "gemini" and ev.outcome == "succeeded" for ev in res.llm_events)


def test_async_groq_ainvoke_client_supported():
    class _AsyncGroq:
        def __init__(self) -> None:
            self.calls = 0

        async def ainvoke(self, messages):
            self.calls += 1
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Async triage succeeded.",
                    }
                )
            )

    groq_client = _AsyncGroq()
    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=groq_client,
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert groq_client.calls == 1
    assert res.results[0].agent_id == "WEB"


def test_both_providers_fail_initial_triage_halts_with_pending_retry():
    groq_client = MagicMock()
    groq_client.invoke.side_effect = RuntimeError("Groq down")

    gemini_client = MagicMock()
    gemini_client.invoke.return_value = AIMessage(content="{broken json")

    dispatched: list[str] = []

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="LFI_ATTEMPT"),
        _simple_deps(
            groq_client=groq_client,
            gemini_client=gemini_client,
            web_runner=lambda a, _ev: dispatched.append("web")
            or make_result(agent_id="WEB", alert_id=a.alert_id),
            network_runner=lambda a, _r: dispatched.append("network")
            or make_result(agent_id="network_agent", alert_id=a.alert_id, status="completed"),
            os_runner=lambda a, _r: dispatched.append("os_agent")
            or make_result(agent_id="os_agent", alert_id=a.alert_id, status="completed"),
        ),
    )

    assert dispatched == []
    assert res.status == "PENDING_RETRY"
    assert res.retry_required is True
    assert res.stopped_at_stage == "triage"
    assert res.stop_reason is not None
    assert res.results == []
    assert res.outcomes == []
    assert res.followup_rounds_executed == 0
    assert {ev.provider for ev in res.llm_events} == {"groq", "gemini"}
    assert all(ev.outcome == "failed" for ev in res.llm_events)


def test_empty_non_ambiguous_triage_plan_returns_pending_retry():
    groq_client = _triage_client([], is_ambiguous=False, reasoning="Empty plan.")
    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(groq_client=groq_client),
    )
    assert res.status == "PENDING_RETRY"
    assert res.retry_required is True
    assert res.stopped_at_stage == "triage"
    assert res.results == []


def test_both_providers_fail_during_review_halts_with_pending_retry_preserving_results():
    groq_client = MagicMock()
    gemini_client = MagicMock()

    def groq_side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Run web and network first.",
                    }
                )
            )
        raise RuntimeError("Groq 503 during review")

    groq_client.invoke.side_effect = groq_side_effect
    gemini_client.invoke.return_value = AIMessage(content="{broken gemini review json")

    def slow_network_runner(_alert, _repo):
        time.sleep(0.3)
        return make_result(agent_id="network_agent", alert_id=_alert.alert_id, status="completed")

    res = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        _simple_deps(
            agent_timeout_seconds=0.05,
            groq_client=groq_client,
            gemini_client=gemini_client,
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                status="PARTIAL",
                evidence=[{"event_id": "WEB-E-1", "source_ip": "192.0.2.10"}],
                limitations=["Host logs needed."],
            ),
            network_runner=slow_network_runner,
            max_followup_rounds=2,
        ),
    )

    assert res.status == "PENDING_RETRY"
    assert res.retry_required is True
    assert res.stopped_at_stage == "review"
    assert res.stop_reason is not None
    assert res.followup_rounds_executed == 0
    assert len(res.results) == 1
    assert res.results[0].agent_id == "WEB"
    assert res.results[0].status == "PARTIAL"
    net_outcome = next(o for o in res.outcomes if o.agent_key == "network")
    assert net_outcome.execution_status == "TIMED_OUT"
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"
    assert all(ev.provider != "deterministic" for ev in res.llm_events)


def test_llm_guardrails_reject_unsupported_agents_and_hallucinated_targets():
    review_calls = 0

    groq_client = MagicMock()

    def groq_side_effect(messages):
        nonlocal review_calls
        sys_text = messages[0].content
        if "Alert Triage Router" in sys_text:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Web alert.",
                    }
                )
            )
        review_calls += 1
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": True,
                    "requests": [
                        {
                            "agent_key": "network",
                            "reason": "Hallucinated IP & evidence",
                            "target_ip": "198.51.100.250",
                            "evidence_ids": ["FAKE-EVIDENCE-999"],
                        },
                        {
                            "agent_key": "os_agent",
                            "reason": "Hallucinated username & asset",
                            "target_asset": "invented-host-99",
                            "username": "ghost_admin",
                        },
                    ],
                    "reasoning": "Attempted invalid followups.",
                }
            )
        )

    groq_client.invoke.side_effect = groq_side_effect

    res = investigate_alert(
        make_alert(
            rule_type="web_attack",
            alert_type="SQLI_ATTEMPT",
            target_ip=None,
            target_asset="web-server-01",
        ),
        _simple_deps(
            groq_client=groq_client,
            web_runner=lambda alert, _ev: make_result(
                agent_id="WEB",
                alert_id=alert.alert_id,
                evidence=[{"event_id": "WEB-1", "source_ip": "192.0.2.10"}],
                extra_details={
                    "ai_investigation": {
                        "status": "COMPLETED",
                        "assessments": [
                            {
                                "event_reference": "event-0",
                                "verdict": "benign",
                                "confidence": 0.9,
                                "indicators": [],
                                "reasoning": "Normal traffic.",
                            }
                        ],
                        "limitations": [],
                    }
                },
            ),
        ),
    )

    assert res.status == "COMPLETED"
    assert review_calls == 1
    assert res.followup_rounds_executed == 0
    assert all(o.agent_key == "web" for o in res.outcomes)
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"


def test_dynamic_multi_round_followup_and_current_round_review_isolation():
    reviewed_round_ids: list[tuple[int, list[str]]] = []

    gemini_client = MagicMock()

    def gemini_side_effect(messages):
        sys_text = messages[0].content
        payload = json.loads(messages[1].content)
        if "Alert Triage Router" in sys_text:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Start with web.",
                    }
                )
            )
        cur_round = payload["current_round"]
        reviewed_round_ids.append(
            (cur_round, [r["result_id"] for r in payload["untrusted_results"]])
        )
        if cur_round == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "os_agent",
                                "reason": "Verify LFI host impact.",
                                "target_asset": "web-prod-02",
                                "evidence_ids": ["WEB-E-1"],
                                "alert_type_hint": "web_rce",
                            }
                        ],
                        "reasoning": "Pivot Web -> OS.",
                    }
                )
            )
        if cur_round == 1:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "network",
                                "reason": "Inspect outbound SSH destination.",
                                "target_ip": "198.51.100.44",
                                "evidence_ids": ["OS-E-1"],
                                "alert_type_hint": "lateral_movement",
                            }
                        ],
                        "reasoning": "Pivot OS -> Network.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "All leads verified.",
                }
            )
        )

    gemini_client.invoke.side_effect = gemini_side_effect

    def web_runner(alert, _events):
        return make_result(
            agent_id="WEB",
            alert_id=alert.alert_id,
            evidence=[
                {
                    "event_id": "WEB-E-1",
                    "source_ip": str(alert.source.ip),
                    "target": "web-prod-02",
                    "request": {"url": "/page?template=../../../../etc/passwd"},
                }
            ],
            limitations=["Host impact unverified."],
        )

    async def os_runner(alert, _repo):
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
            evidence=[
                {
                    "event_id": "OS-E-1",
                    "timestamp": "2026-11-20T10:02:00Z",
                    "event_type": "outbound_ssh",
                    "source_ip": "192.0.2.20",
                    "dest_ip": "198.51.100.44",
                    "host": "web-prod-02",
                    "username": "www-data",
                }
            ],
            missing_evidence=[],
        )

    def net_runner(alert, _repo):
        return make_result(
            agent_id="network_agent",
            alert_id=alert.alert_id,
            status="completed",
            evidence=[],
            missing_evidence=[],
        )

    original_alert = make_alert(
        rule_type="web_attack",
        alert_type="LFI_ATTEMPT",
        target_ip=None,
        target_asset="web-prod-02",
    )
    res = investigate_alert(
        original_alert,
        _simple_deps(
            gemini_client=gemini_client,
            web_runner=web_runner,
            os_runner=os_runner,
            network_runner=net_runner,
            max_followup_rounds=3,
        ),
    )

    assert res.status == "COMPLETED"
    assert res.followup_rounds_executed == 2  # Round 0 (web) -> Round 1 (os) -> Round 2 (network) -> stop
    assert res.rounds_executed == 3
    assert res.current_round == 2
    assert res.followup_decisions[0].decision_source == "gemini"
    # Verify each review round saw ONLY its own round's result_id, never prior rounds.
    reviewed_by_round: dict[int, set[str]] = {}
    for round_idx, result_ids in reviewed_round_ids:
        expected_ids = {
            o.result_id
            for o in res.outcomes
            if o.round_number == round_idx and o.result_id is not None
        }
        assert set(result_ids) == expected_ids
        reviewed_by_round[round_idx] = set(result_ids)
    assert set(reviewed_by_round.keys()) == {0, 1, 2}
    # Original alert was never mutated.
    assert original_alert.target.ip is None
    assert original_alert.alert_type == "LFI_ATTEMPT"


@pytest.mark.parametrize(
    ("source_agent", "target_agent"),
    [
        ("web", "network"),
        ("web", "os_agent"),
        ("network", "web"),
        ("network", "os_agent"),
        ("os_agent", "web"),
        ("os_agent", "network"),
    ],
)
def test_all_six_cross_agent_followup_directions(source_agent: str, target_agent: str):
    groq_client = MagicMock()

    def _side_effect(messages):
        sys_text = messages[0].content
        payload = json.loads(messages[1].content)
        if "Alert Triage Router" in sys_text:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": [source_agent],
                        "is_ambiguous": False,
                        "reasoning": "Initial dispatch.",
                    }
                )
            )
        if payload["current_round"] == 0:
            req: dict = {
                "agent_key": target_agent,
                "reason": f"Pivot {source_agent} -> {target_agent}",
                "evidence_ids": ["EV-PIVOT-1"],
            }
            if target_agent == "network":
                req["target_ip"] = "198.51.100.77"
                req["alert_type_hint"] = "lateral_movement"
            elif target_agent == "os_agent":
                req["target_asset"] = "app-host-02"
                req["alert_type_hint"] = "ssh_brute_force"
            else:
                req["alert_type_hint"] = "SUSPICIOUS_HTTP_BEHAVIOR"
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [req],
                        "reasoning": "Verified evidence pivot.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "Done.",
                }
            )
        )

    groq_client.invoke.side_effect = _side_effect

    seen: list[tuple[str, dict]] = []
    source_evidence = [
        {
            "event_id": "EV-PIVOT-1",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.77",
            "host": "app-host-02",
        }
    ]
    agent_id_map = {
        "web": "WEB",
        "network": "network_agent",
        "os_agent": "os_agent",
    }

    def make_runner(key: str):
        def _run(alert, _arg):
            seen.append((key, dict(alert.details)))
            return make_result(
                agent_id=agent_id_map[key],
                alert_id=alert.alert_id,
                status="COMPLETED" if key == "web" else "completed",
                evidence=source_evidence if key == source_agent else [],
            )

        return _run

    res = investigate_alert(
        make_alert(alert_id="ALT-PIVOT-6", target_ip="192.0.2.20", target_asset="web-01"),
        _simple_deps(
            groq_client=groq_client,
            web_runner=make_runner("web"),
            network_runner=make_runner("network"),
            os_runner=make_runner("os_agent"),
            max_followup_rounds=2,
        ),
    )

    assert res.status == "COMPLETED"
    assert [agent for agent, _ in seen] == [source_agent, target_agent]
    followup_details = seen[1][1]
    assert followup_details["parent_alert_id"] == "ALT-PIVOT-6"
    assert followup_details["followup_round"] == 1
    assert followup_details["followup_from_result_id"] == res.results[0].result_id


def test_multiple_tasks_for_same_agent_in_single_followup_round():
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["os_agent"],
                        "is_ambiguous": False,
                        "reasoning": "Initial OS check.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        if payload["current_round"] == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "network",
                                "reason": "Check first outbound destination.",
                                "target_ip": "198.51.100.11",
                                "evidence_ids": ["OS-1"],
                                "alert_type_hint": "lateral_movement",
                            },
                            {
                                "agent_key": "network",
                                "reason": "Check second outbound destination.",
                                "target_ip": "198.51.100.22",
                                "evidence_ids": ["OS-2"],
                                "alert_type_hint": "lateral_movement",
                            },
                        ],
                        "reasoning": "Inspect both outbound targets.",
                    }
                )
            )
        return AIMessage(content=json.dumps({"should_followup": False, "requests": [], "reasoning": "Done."}))

    groq_client.invoke.side_effect = _side_effect
    observed_ips: list[str] = []

    def net_runner(alert, _repo):
        observed_ips.append(str(alert.target.ip))
        return make_result(
            agent_id="network_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    res = investigate_alert(
        make_alert(rule_type="sigma", alert_type="ssh_brute_force"),
        _simple_deps(
            groq_client=groq_client,
            os_runner=lambda a, _r: make_result(
                agent_id="os_agent",
                alert_id=a.alert_id,
                status="completed",
                evidence=[
                    {"event_id": "OS-1", "dest_ip": "198.51.100.11"},
                    {"event_id": "OS-2", "dest_ip": "198.51.100.22"},
                ],
            ),
            network_runner=net_runner,
            max_followup_rounds=2,
        ),
    )

    assert res.status == "COMPLETED"
    assert set(observed_ips) == {"198.51.100.11", "198.51.100.22"}
    assert len([r for r in res.results if r.agent_id == "network_agent"]) == 2
    assert len([o for o in res.outcomes if o.round_number == 1 and o.agent_key == "network"]) == 2


def test_max_followup_rounds_hard_bound_enforced():
    # LLM proposes a fresh verified username pivot in every round; Orchestrator stops strictly at max_followup_rounds=3.
    round_counter = {"count": 0}
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["os_agent"],
                        "is_ambiguous": False,
                        "reasoning": "Initial OS check.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        ev_preview = payload["untrusted_results"][0]["evidence_preview"][0]
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": True,
                    "requests": [
                        {
                            "agent_key": "os_agent",
                            "reason": "Inspect newly discovered user.",
                            "username": ev_preview["username"],
                            "evidence_ids": [ev_preview["event_id"]],
                        }
                    ],
                    "reasoning": "Continue user pivot.",
                }
            )
        )

    groq_client.invoke.side_effect = _side_effect

    async def os_runner(alert, _repo):
        idx = round_counter["count"]
        round_counter["count"] += 1
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="inconclusive",
            evidence=[
                {
                    "event_id": f"OS-LOOP-{idx}",
                    "timestamp": "2026-11-20T10:00:00Z",
                    "username": f"user_{idx}",
                    "host": "linux-server-01",
                }
            ],
            missing_evidence=["Need deeper user session logs."],
        )

    alert = make_alert(
        rule_type="sigma",
        alert_type="ssh_brute_force",
        target_ip=None,
        target_asset="linux-server-01",
    )

    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=groq_client,
            os_runner=os_runner,
            max_followup_rounds=3,
        ),
    )

    # Round 0 + 3 follow-up rounds = 4 total executions max.
    assert res.status == "COMPLETED"
    assert res.followup_rounds_executed == 3
    assert res.rounds_executed == 4
    assert len(res.outcomes) == 4
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"
    assert "Maximum" in res.followup_decisions[-1].reason


def test_independent_orchestrator_env_configuration(monkeypatch):
    from app.modules.orchestration.llm import _normalize_gemini_model

    # Shared/global keys must be ignored under strict per-agent isolation.
    monkeypatch.setenv("GROQ_API_KEY", "web-only-key")
    monkeypatch.setenv("GEMINI_API_KEY", "shared-gemini-key")
    monkeypatch.delenv("ORCHESTRATOR_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("ORCHESTRATOR_LLM_MODEL", raising=False)
    monkeypatch.delenv("ORCHESTRATOR_LLM_API_KEY", raising=False)
    monkeypatch.setenv("ORCHESTRATOR_FALLBACK_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("ORCHESTRATOR_FALLBACK_LLM_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("ORCHESTRATOR_FALLBACK_LLM_API_KEY", "orch-gemini-key")
    monkeypatch.setenv("ORCHESTRATOR_LLM_TIMEOUT", "22.5")
    monkeypatch.setenv("ORCHESTRATOR_LLM_MAX_RETRIES", "2")

    cfg = OrchestratorLLMConfig.from_env()
    assert cfg.groq_api_key is None
    assert cfg.groq_model is None
    assert cfg.gemini_api_key == "orch-gemini-key"
    assert cfg.gemini_model == "gemini-2.5-flash"
    assert cfg.litellm_api_key == "orch-gemini-key"
    assert cfg.litellm_model == "gemini-2.5-flash"
    assert cfg.timeout_seconds == 22.5
    assert cfg.max_retries == 2
    assert _normalize_gemini_model(cfg.gemini_model) == "gemini/gemini-2.5-flash"

    monkeypatch.setenv("ORCHESTRATOR_LLM_PROVIDER", "groq")
    monkeypatch.setenv("ORCHESTRATOR_LLM_API_KEY", "orch-groq-key")
    monkeypatch.setenv("ORCHESTRATOR_LLM_MODEL", "openai/gpt-oss-20b")
    cfg_both = OrchestratorLLMConfig.from_env()
    assert cfg_both.groq_api_key == "orch-groq-key"
    assert cfg_both.groq_model == "openai/gpt-oss-20b"


def test_end_to_end_with_real_agent_entrypoints_mocked_agent_llms():
    """Exercise real Web, Network, and OS agents via Orchestrator without live APIs."""
    # Mock Web LLM response
    fake_web_llm = MagicMock()
    fake_web_llm.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "assessments": [
                    {
                        "event_reference": "event-0",
                        "verdict": "suspicious",
                        "confidence": 0.85,
                        "indicators": ["SQL injection tautology"],
                        "reasoning": "Observed SQLi payload in query string.",
                    },
                    {
                        "event_reference": "event-1",
                        "verdict": "suspicious",
                        "confidence": 0.9,
                        "indicators": ["UNION SELECT with 500 error"],
                        "reasoning": "Database error returned after UNION SELECT.",
                    },
                ],
                "overall_confidence": 0.88,
                "summary": "SQL injection attempts detected against /products.",
                "attack_assessment": "Active SQLi probing observed.",
                "attack_chain": ["GET /products with SQL payloads"],
                "impact_assessment": "Potential database query error exposure.",
                "recommended_actions": ["Inspect database logs."],
                "limitations": ["Database server telemetry not available."],
            }
        )
    )

    # Mock Network LLM (tool selection + structured report)
    fake_net_llm = MagicMock()
    fake_net_llm.bind_tools.return_value.invoke.side_effect = [
        AIMessage(
            content="",
            tool_calls=[
                {"name": "search_network_connections", "args": {}, "id": "call-0"}
            ],
        ),
        AIMessage(content="Done"),
    ]
    from app.modules.agents.network.report import EvidenceFinding, NetworkDraft

    fake_net_llm.with_structured_output.return_value.invoke.return_value = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Observed sequential TCP connection attempts across ports.",
                evidence_ids=["zeek-001", "zeek-002"],
            )
        ],
        confidence=0.75,
        missing_evidence=[],
        recommended_actions=["Review firewall logs for source IP."],
    )

    # Mock OS LLM (tool call + structured draft; plain object without ainvoke so
    # os_agent/llm.py invokes sync .invoke cleanly in a worker thread).
    class _FakeStructuredOS:
        def invoke(self, _messages):
            return OSDraft(
                assessment="attempted_attack",
                findings=[
                    OSFinding(
                        text="Multiple failed SSH password logins observed.",
                        event_ids=["OS-BF-001", "OS-BF-002"],
                    )
                ],
                confidence=0.85,
                missing_evidence=[],
                recommended_actions=["Verify SSH access controls on linux-server-01."],
            )

    class _FakeOSLLM:
        def bind_tools(self, _tools, **_kwargs):
            return self

        def invoke(self, messages):
            from langchain_core.messages import ToolMessage

            if not any(isinstance(msg, ToolMessage) for msg in messages):
                return AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "name": "get_auth_and_account_events",
                            "args": {"source_ip": "203.0.113.50"},
                            "id": "os-call-0",
                        }
                    ],
                )
            return AIMessage(content="Finished tool calls.")

        def with_structured_output(self, _schema, **_kwargs):
            return _FakeStructuredOS()

    fake_os_llm = _FakeOSLLM()

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.os_agent.agent.build_os_llm_chain", return_value=[fake_os_llm]),
    ):
        web_res = investigate_alert(
            make_alert(
                alert_id="WEB-ALERT-001",
                rule_type="web_attack",
                alert_type="SQLI_ATTEMPT",
                source_ip="192.0.2.10",
                target_ip=None,
                target_asset="web-server-01",
                evidence=["WEB-EVENT-001"],
            ),
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=_triage_client(["web"]),
                max_followup_rounds=0,
            ),
        )
        net_res = investigate_alert(
            make_alert(
                alert_id="ALT-NET-001",
                rule_type="network",
                alert_type="port_scan",
                source_ip="192.0.2.10",
                target_ip="192.0.2.20",
                target_asset=None,
            ),
            OrchestratorDependencies(
                llm_config=_no_llm_config(),
                groq_client=_triage_client(["network"]),
                max_followup_rounds=0,
            ),
        )
        os_res = investigate_alert(
            make_alert(
                alert_id="ALT-OS-001",
                rule_type="sigma",
                alert_type="ssh_brute_force",
                timestamp=datetime(2026, 11, 20, 10, 5, tzinfo=timezone.utc),
                source_ip="203.0.113.50",
                target_ip="192.0.2.20",
                target_asset="linux-server-01",
            ),
            OrchestratorDependencies(
                llm_config=_no_llm_config(),
                groq_client=_triage_client(["os_agent"]),
                max_followup_rounds=0,
            ),
        )

    assert web_res.results, f"Web outcomes: {web_res.outcomes}"
    assert web_res.results[0].agent_id == "WEB"
    assert web_res.results[0].status == "COMPLETED"
    assert net_res.results, f"Net outcomes: {net_res.outcomes}"
    assert net_res.results[0].agent_id == "network_agent"
    assert net_res.results[0].status == "completed"
    assert os_res.results, f"OS outcomes: {os_res.outcomes}"
    assert os_res.results[0].agent_id == "os_agent"
    assert os_res.results[0].status == "completed"


@pytest.mark.parametrize("ok_status", ["COMPLETED", "completed", "PARTIAL", "inconclusive"])
def test_adapter_accepts_completed_partial_and_inconclusive_preserving_status(ok_status: str):
    alert = make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT")
    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=_triage_client(["web"]),
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                status=ok_status,
            ),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "COMPLETED"
    assert len(res.outcomes) == 1
    assert res.outcomes[0].execution_status == "COMPLETED"
    assert res.outcomes[0].error_category is None
    assert res.results[0].status == ok_status


@pytest.mark.parametrize("bad_status", ["WEIRD_STATUS", "", "UNKNOWN"])
def test_adapter_rejects_unknown_or_empty_status_as_failed(bad_status: str):
    alert = make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT")
    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=_triage_client(["web"]),
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                status=bad_status,
            ),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert len(res.results) == 1
    assert res.results[0].status == bad_status
    assert res.outcomes[0].execution_status == "FAILED"
    assert res.outcomes[0].error_category == "agent_error"


def test_adapter_rejects_mismatched_agent_id_as_failed():
    alert = make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT")
    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=_triage_client(["web"]),
            web_runner=lambda a, _ev: make_result(
                agent_id="network_agent",
                alert_id=a.alert_id,
                status="COMPLETED",
            ),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert len(res.results) == 1
    assert res.results[0].agent_id == "network_agent"
    assert res.outcomes[0].execution_status == "FAILED"
    assert res.outcomes[0].error_category == "agent_error"
    assert "agent_id mismatch" in (res.outcomes[0].error_message or "")


def test_adapter_rejects_mismatched_alert_id_as_failed():
    alert = make_alert(rule_type="network", alert_type="port_scan")
    res = investigate_alert(
        alert,
        _simple_deps(
            groq_client=_triage_client(["network"]),
            network_runner=lambda _a, _repo: make_result(
                agent_id="network_agent",
                alert_id="OTHER-ALERT-999",
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert len(res.results) == 1
    assert res.results[0].alert_id == "OTHER-ALERT-999"
    assert res.outcomes[0].execution_status == "FAILED"
    assert res.outcomes[0].error_category == "agent_error"
    assert "alert_id mismatch" in (res.outcomes[0].error_message or "")


def test_adapter_handles_none_details_and_malformed_nested_ai_investigation():
    alert = make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT")

    none_details_result = InvestigationResultSchema.model_construct(
        result_id="RES-NONE-1",
        alert_id=alert.alert_id,
        agent_id="WEB",
        status="FAILED",
        findings=[],
        evidence=[],
        confidence=0.0,
        recommended_actions=[],
        details=None,
    )
    bad_ai_info_result = make_result(
        agent_id="WEB",
        alert_id=alert.alert_id,
        status="FAILED",
        extra_details={"ai_investigation": "not-a-dict"},
    )
    bad_limitations_result = make_result(
        agent_id="WEB",
        alert_id=alert.alert_id,
        status="UNKNOWN_STATUS",
        extra_details={"ai_investigation": {"limitations": "not-a-list"}},
    )

    for malformed in (none_details_result, bad_ai_info_result, bad_limitations_result):
        res = investigate_alert(
            alert,
            _simple_deps(
                groq_client=_triage_client(["web"]),
                web_runner=lambda _a, _ev, r=malformed: r,
                max_followup_rounds=0,
            ),
        )
        assert res.status == "FAILED"
        assert res.outcomes[0].execution_status == "FAILED"
        assert res.outcomes[0].error_category == "agent_error"


def test_sync_provider_timeout_does_not_block_and_discards_late_value():
    import threading

    provider_finished = threading.Event()
    runner_called = False

    def slow_events_provider(_alert):
        try:
            time.sleep(0.8)
            return [{"event_id": "LATE-WEB-1"}]
        finally:
            provider_finished.set()

    def web_runner(alert, _ev):
        nonlocal runner_called
        runner_called = True
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    async def _run():
        started = time.perf_counter()
        res = await ainvestigate_alert(
            make_alert(rule_type="web_attack", alert_type="web_rce"),
            _simple_deps(
                groq_client=_triage_client(["web", "os_agent"]),
                agent_timeout_seconds=0.05,
                web_events_provider=slow_events_provider,
                web_runner=web_runner,
                os_runner=lambda a, _r: make_result(
                    agent_id="os_agent",
                    alert_id=a.alert_id,
                    status="completed",
                ),
                max_followup_rounds=0,
            ),
        )
        elapsed = time.perf_counter() - started
        finished_before_return = provider_finished.is_set()
        await asyncio.to_thread(provider_finished.wait, 2.0)
        return res, elapsed, finished_before_return

    res, elapsed, finished_before_return = asyncio.run(_run())
    assert finished_before_return is False
    assert elapsed < 0.65
    assert provider_finished.is_set()
    assert runner_called is False
    assert res.status == "PARTIAL"
    assert [r.agent_id for r in res.results] == ["os_agent"]
    web_outcome = next(o for o in res.outcomes if o.agent_key == "web")
    assert web_outcome.execution_status == "TIMED_OUT"
    assert web_outcome.error_category == "timeout"


def test_async_provider_timeout_records_timed_out():
    async def slow_async_provider(_alert):
        await asyncio.sleep(0.8)
        return []

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=_triage_client(["web"]),
            agent_timeout_seconds=0.05,
            web_events_provider=slow_async_provider,
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
            ),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert res.results == []
    assert res.outcomes[0].execution_status == "TIMED_OUT"
    assert res.outcomes[0].error_category == "timeout"


def test_combined_provider_and_runner_timeout_budget_enforced():
    async def moderate_provider(_alert):
        await asyncio.sleep(0.04)
        return []

    async def moderate_runner(a, _ev):
        await asyncio.sleep(0.06)
        return make_result(agent_id="WEB", alert_id=a.alert_id)

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=_triage_client(["web"]),
            agent_timeout_seconds=0.06,
            web_events_provider=moderate_provider,
            web_runner=moderate_runner,
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert res.outcomes[0].execution_status == "TIMED_OUT"
    assert res.outcomes[0].error_category == "timeout"


def test_provider_exception_isolated_as_failed():
    def failing_provider(_alert):
        raise RuntimeError("HTTP event store unavailable")

    res = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            web_events_provider=failing_provider,
            network_runner=lambda a, _r: make_result(
                agent_id="network_agent",
                alert_id=a.alert_id,
                status="completed",
            ),
            os_runner=lambda a, _r: make_result(
                agent_id="os_agent",
                alert_id=a.alert_id,
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "PARTIAL"
    assert {r.agent_id for r in res.results} == {"network_agent", "os_agent"}
    web_outcome = next(o for o in res.outcomes if o.agent_key == "web")
    assert web_outcome.execution_status == "FAILED"
    assert "HTTP event store unavailable" in (web_outcome.error_message or "")


def test_repository_factory_exception_isolated_as_failed():
    def failing_net_factory(_alert):
        raise RuntimeError("Network repo connection failed")

    def failing_os_factory(_alert):
        raise RuntimeError("OS repo connection failed")

    res = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        _simple_deps(
            groq_client=_triage_client(is_ambiguous=True),
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                status="COMPLETED",
            ),
            network_repository_factory=failing_net_factory,
            os_repository_factory=failing_os_factory,
            max_followup_rounds=0,
        ),
    )
    assert res.status == "PARTIAL"
    assert [r.agent_id for r in res.results] == ["WEB"]
    by_key = {o.agent_key: o for o in res.outcomes}
    assert by_key["web"].execution_status == "COMPLETED"
    assert by_key["network"].execution_status == "FAILED"
    assert by_key["os_agent"].execution_status == "FAILED"


def test_default_network_repository_selects_exact_matching_fixture():
    from app.modules.orchestration.adapters import _default_network_repository

    repo = _default_network_repository(
        make_alert(rule_type="network", alert_type="port_scan")
    )
    assert isinstance(repo, DummyNetworkRepository)
    assert repo.file_path.name == "port_scan.json"


def test_default_network_repository_skips_when_no_matching_fixture():
    res = investigate_alert(
        make_alert(rule_type="network", alert_type="nonexistent_network_type"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["network"]),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert res.results == []
    assert len(res.outcomes) == 1
    assert res.outcomes[0].execution_status == "SKIPPED"
    assert res.outcomes[0].error_category == "missing_dependency"


@pytest.mark.parametrize(
    "malicious_type",
    [
        "../../secrets",
        "../network/port_scan",
        "..\\..\\pyproject",
        "port_scan\x00.json",
        "/etc/passwd",
    ],
)
def test_default_network_repository_blocks_path_traversal(malicious_type: str):
    from app.modules.orchestration.adapters import _default_network_repository

    alert = make_alert(rule_type="network", alert_type=malicious_type)
    assert _default_network_repository(alert) is None

    res = investigate_alert(
        alert,
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["web", "network", "os_agent"], is_ambiguous=True),
            network_repository_factory=None,
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            os_runner=lambda a, _r: make_result(
                agent_id="os_agent",
                alert_id=a.alert_id,
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )
    net_outcome = next(o for o in res.outcomes if o.agent_key == "network")
    assert net_outcome.execution_status == "SKIPPED"
    assert net_outcome.error_category == "missing_dependency"


def test_default_network_repository_handles_invalid_json_fixture(tmp_path, monkeypatch):
    from app.modules.orchestration import adapters as adapters_mod

    bad_fixture = tmp_path / "port_scan.json"
    bad_fixture.write_text("{invalid json", encoding="utf-8")
    monkeypatch.setattr(adapters_mod, "NETWORK_FIXTURES_DIR", tmp_path)

    res = investigate_alert(
        make_alert(rule_type="network", alert_type="port_scan"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["network"]),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert res.results == []
    assert len(res.outcomes) == 1
    assert res.outcomes[0].execution_status == "FAILED"
    assert res.outcomes[0].error_category == "repository_error"
    assert "invalid JSON" in (res.outcomes[0].error_message or "")


def test_followup_source_ip_pivot_from_validated_evidence():
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["os_agent"],
                        "is_ambiguous": False,
                        "reasoning": "Initial OS check.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        if payload["current_round"] == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "network",
                                "reason": "Pivot from compromised internal host to external C2 IP.",
                                "source_ip": "192.0.2.20",
                                "target_ip": "198.51.100.44",
                                "alert_type_hint": "lateral_movement",
                                "evidence_ids": ["OS-PIVOT-1"],
                            }
                        ],
                        "reasoning": "Evidence shows outbound SSH from compromised web host.",
                    }
                )
            )
        return AIMessage(content=json.dumps({"should_followup": False, "requests": [], "reasoning": "Done."}))

    groq_client.invoke.side_effect = _side_effect
    observed_network_alerts: list[AlertSchema] = []

    res = investigate_alert(
        make_alert(
            rule_type="sigma",
            alert_type="ssh_brute_force",
            source_ip="203.0.113.50",
            target_ip="192.0.2.20",
            target_asset="web-prod-02",
        ),
        _simple_deps(
            groq_client=groq_client,
            os_runner=lambda a, _r: make_result(
                agent_id="os_agent",
                alert_id=a.alert_id,
                status="completed",
                evidence=[
                    {
                        "event_id": "OS-PIVOT-1",
                        "timestamp": "2026-11-20T10:12:00Z",
                        "event_type": "outbound_ssh",
                        "source_ip": "192.0.2.20",
                        "dest_ip": "198.51.100.44",
                        "host": "web-prod-02",
                    }
                ],
            ),
            network_runner=lambda a, _r: observed_network_alerts.append(a)
            or make_result(agent_id="network_agent", alert_id=a.alert_id, status="completed"),
            max_followup_rounds=2,
        ),
    )

    assert res.status == "COMPLETED"
    assert len(observed_network_alerts) == 1
    derived = observed_network_alerts[0]
    assert str(derived.source.ip) == "192.0.2.20"
    assert str(derived.target.ip) == "198.51.100.44"


def test_followup_rejects_unsupported_source_ip_pivot():
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["os_agent"],
                        "is_ambiguous": False,
                        "reasoning": "Initial OS check.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": True,
                    "requests": [
                        {
                            "agent_key": "network",
                            "reason": "Unsupported invented source IP pivot.",
                            "source_ip": "198.51.100.250",
                            "target_ip": "198.51.100.44",
                            "alert_type_hint": "lateral_movement",
                            "evidence_ids": ["OS-SRC-1"],
                        }
                    ],
                    "reasoning": "Attempt ungrounded source pivot.",
                }
            )
        )

    groq_client.invoke.side_effect = _side_effect
    net_called = False

    def net_runner(a, _r):
        nonlocal net_called
        net_called = True
        return make_result(agent_id="network_agent", alert_id=a.alert_id, status="completed")

    res = investigate_alert(
        make_alert(rule_type="sigma", alert_type="ssh_brute_force"),
        _simple_deps(
            groq_client=groq_client,
            os_runner=lambda a, _r: make_result(
                agent_id="os_agent",
                alert_id=a.alert_id,
                status="completed",
                evidence=[
                    {
                        "event_id": "OS-SRC-1",
                        "source_ip": "192.0.2.20",
                        "dest_ip": "198.51.100.44",
                    }
                ],
            ),
            network_runner=net_runner,
            max_followup_rounds=2,
        ),
    )

    assert net_called is False
    assert res.followup_rounds_executed == 0
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"


def test_followup_target_pivots_clear_stale_target_ip_and_asset():
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Initial web check.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        if payload["current_round"] == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "os_agent",
                                "reason": "Inspect new asset without inheriting old IP.",
                                "target_asset": "app-host-02",
                                "alert_type_hint": "web_rce",
                                "evidence_ids": ["WEB-NEW-ASSET"],
                            },
                            {
                                "agent_key": "network",
                                "reason": "Inspect new target IP without inheriting old asset.",
                                "target_ip": "198.51.100.88",
                                "alert_type_hint": "lateral_movement",
                                "evidence_ids": ["WEB-NEW-IP"],
                            },
                        ],
                        "reasoning": "Check new targets cleanly.",
                    }
                )
            )
        return AIMessage(content=json.dumps({"should_followup": False, "requests": [], "reasoning": "Done."}))

    groq_client.invoke.side_effect = _side_effect
    os_alerts: list[AlertSchema] = []
    net_alerts: list[AlertSchema] = []

    res = investigate_alert(
        make_alert(
            rule_type="web_attack",
            alert_type="LFI_ATTEMPT",
            source_ip="203.0.113.10",
            target_ip="192.0.2.20",
            target_asset="web-server-01",
        ),
        _simple_deps(
            groq_client=groq_client,
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                evidence=[
                    {"event_id": "WEB-NEW-ASSET", "host": "app-host-02"},
                    {"event_id": "WEB-NEW-IP", "destination_ip": "198.51.100.88"},
                ],
            ),
            os_runner=lambda a, _r: os_alerts.append(a)
            or make_result(agent_id="os_agent", alert_id=a.alert_id, status="completed"),
            network_runner=lambda a, _r: net_alerts.append(a)
            or make_result(agent_id="network_agent", alert_id=a.alert_id, status="completed"),
            max_followup_rounds=2,
        ),
    )

    assert res.status == "COMPLETED"
    assert len(os_alerts) == 1
    assert os_alerts[0].target.asset == "app-host-02"
    assert os_alerts[0].target.ip is None

    assert len(net_alerts) == 1
    assert str(net_alerts[0].target.ip) == "198.51.100.88"
    assert net_alerts[0].target.asset is None


def test_followup_uses_valid_cited_event_timestamp_or_preserves_root_timestamp():
    root_ts = datetime(2026, 11, 20, 10, 0, 10, tzinfo=timezone.utc)
    later_ts_str = "2026-11-20T10:18:45Z"
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Initial web check.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        if payload["current_round"] == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "os_agent",
                                "reason": "Later valid cited event timestamp.",
                                "target_asset": "host-valid-ts",
                                "alert_type_hint": "web_rce",
                                "evidence_ids": ["EV-VALID-TS"],
                            },
                            {
                                "agent_key": "os_agent",
                                "reason": "Cited event with naive/invalid timestamp preserves root timestamp.",
                                "target_asset": "host-bad-ts",
                                "alert_type_hint": "web_rce",
                                "evidence_ids": ["EV-BAD-TS"],
                            },
                        ],
                        "reasoning": "Compare cited timestamps.",
                    }
                )
            )
        return AIMessage(content=json.dumps({"should_followup": False, "requests": [], "reasoning": "Done."}))

    groq_client.invoke.side_effect = _side_effect
    seen_alerts: dict[str, AlertSchema] = {}

    res = investigate_alert(
        make_alert(
            rule_type="web_attack",
            alert_type="LFI_ATTEMPT",
            timestamp=root_ts,
        ),
        _simple_deps(
            groq_client=groq_client,
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                evidence=[
                    {"event_id": "EV-VALID-TS", "host": "host-valid-ts", "timestamp": later_ts_str},
                    {"event_id": "EV-BAD-TS", "host": "host-bad-ts", "timestamp": "2026-11-20T10:25:00"},
                ],
            ),
            os_runner=lambda a, _r: seen_alerts.__setitem__(a.target.asset or "", a)
            or make_result(agent_id="os_agent", alert_id=a.alert_id, status="completed"),
            max_followup_rounds=2,
        ),
    )

    assert res.status == "COMPLETED"
    assert seen_alerts["host-valid-ts"].timestamp == datetime(2026, 11, 20, 10, 18, 45, tzinfo=timezone.utc)
    assert seen_alerts["host-bad-ts"].timestamp == root_ts


def test_followup_rejects_missing_or_unsupported_cross_agent_alert_type():
    groq_client = MagicMock()

    def _side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Initial web check.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": True,
                    "requests": [
                        {
                            "agent_key": "network",
                            "reason": "Cross-agent follow-up omitting hint on non-network root alert type.",
                            "target_ip": "192.0.2.20",
                            "evidence_ids": ["WEB-NO-NET-CUE"],
                        },
                        {
                            "agent_key": "os_agent",
                            "reason": "Unsupported invented alert_type_hint.",
                            "target_asset": "web-server-01",
                            "alert_type_hint": "totally_invented_type",
                            "evidence_ids": ["WEB-NO-NET-CUE"],
                        },
                    ],
                    "reasoning": "Invalid cross-agent alert types.",
                }
            )
        )

    groq_client.invoke.side_effect = _side_effect

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=groq_client,
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB",
                alert_id=a.alert_id,
                evidence=[{"event_id": "WEB-NO-NET-CUE", "source_ip": "192.0.2.10"}],
            ),
            max_followup_rounds=2,
        ),
    )

    assert res.status == "COMPLETED"
    assert res.followup_rounds_executed == 0
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"


def test_explicit_os_repository_factory_returning_none_skips_agent():
    os_runner_called = False

    async def os_runner(alert, _repo):
        nonlocal os_runner_called
        os_runner_called = True
        return make_result(agent_id="os_agent", alert_id=alert.alert_id, status="completed")

    res = investigate_alert(
        make_alert(rule_type="sigma", alert_type="ssh_brute_force"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["os_agent"]),
            os_repository_factory=lambda _alert: None,
            os_runner=os_runner,
            max_followup_rounds=0,
        ),
    )

    assert os_runner_called is False
    assert res.status == "FAILED"
    assert res.outcomes[0].execution_status == "SKIPPED"
    assert res.outcomes[0].error_category == "missing_dependency"
    assert "returned None" in (res.outcomes[0].error_message or "")


def test_no_os_repository_factory_configured_passes_none_preserving_default_fallback():
    seen_repos: list[object] = []

    async def os_runner(alert, repo):
        seen_repos.append(repo)
        return make_result(agent_id="os_agent", alert_id=alert.alert_id, status="completed")

    res = investigate_alert(
        make_alert(rule_type="sigma", alert_type="ssh_brute_force"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["os_agent"]),
            os_repository_factory=None,
            os_runner=os_runner,
            max_followup_rounds=0,
        ),
    )

    assert res.status == "COMPLETED"
    assert seen_repos == [None]


def test_unknown_alert_network_behavior_without_and_with_custom_factory():
    # Without custom factory, no generic UNKNOWN fixture exists -> SKIPPED cleanly.
    res_default = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["network"]),
            network_repository_factory=None,
            max_followup_rounds=0,
        ),
    )
    assert res_default.status == "FAILED"
    assert res_default.outcomes[0].execution_status == "SKIPPED"
    assert res_default.outcomes[0].error_category == "missing_dependency"
    assert "UNKNOWN" in (res_default.outcomes[0].error_message or "")

    # With explicit custom repository factory, UNKNOWN executes cleanly.
    res_custom = investigate_alert(
        make_alert(rule_type="unknown", alert_type="UNKNOWN"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["network"]),
            network_repository_factory=lambda _a: DummyNetworkRepository(FIXTURES_DIR / "port_scan.json"),
            network_runner=lambda a, _r: make_result(
                agent_id="network_agent",
                alert_id=a.alert_id,
                status="completed",
            ),
            max_followup_rounds=0,
        ),
    )
    assert res_custom.status == "COMPLETED"
    assert res_custom.outcomes[0].execution_status == "COMPLETED"


def test_node_exception_boundary_uses_default_agent_ids(monkeypatch):
    from app.modules.orchestration import adapters as adapters_mod

    class _ExplodingWebAdapter:
        agent_key = "web"

        async def run(self, _task, _deps):
            raise RuntimeError("Unexpected adapter escape")

    monkeypatch.setitem(adapters_mod.ADAPTER_REGISTRY, "web", _ExplodingWebAdapter())
    # Patch imported symbol in graph.py as well since graph imported ADAPTER_REGISTRY binding.
    from app.modules.orchestration import graph as graph_mod

    monkeypatch.setitem(graph_mod.ADAPTER_REGISTRY, "web", _ExplodingWebAdapter())

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=_triage_client(["web"]),
            max_followup_rounds=0,
        ),
    )
    assert res.status == "FAILED"
    assert res.outcomes[0].execution_status == "FAILED"
    assert res.outcomes[0].agent_id == "WEB"
    assert res.outcomes[0].error_category == "unexpected_error"


@pytest.mark.parametrize("bad_events", ["not-a-list", [{"event_id": "ok"}, "not-a-dict"]])
def test_invalid_web_events_provider_output_skips_before_agent(bad_events):
    web_called = False

    def web_runner(alert, _ev):
        nonlocal web_called
        web_called = True
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        _simple_deps(
            groq_client=_triage_client(["web"]),
            web_events_provider=lambda _a: bad_events,
            web_runner=web_runner,
            max_followup_rounds=0,
        ),
    )

    assert web_called is False
    assert res.status == "FAILED"
    assert res.outcomes[0].execution_status == "SKIPPED"
    assert res.outcomes[0].error_category == "missing_dependency"


def test_optional_llm_models_match_config_protocol():
    from app.modules.orchestration.models import OrchestratorLLMConfigProtocol

    cfg = OrchestratorLLMConfig(
        groq_api_key=None,
        groq_model=None,
        gemini_api_key=None,
        gemini_model=None,
    )
    assert isinstance(cfg, OrchestratorLLMConfigProtocol)
    deps = OrchestratorDependencies(llm_config=cfg)
    assert deps.llm_config is cfg


def test_complete_real_agents_multi_round_e2e_workflow(tmp_path):
    """Run full AlertSchema -> LangGraph Orchestrator -> real Web/Network/OS -> follow-up -> OrchestratorResult."""
    from app.modules.agents.network.report import EvidenceFinding, NetworkDraft

    incoming_alert = make_alert(
        alert_id="ALT-E2E-CHAIN-001",
        rule_id="RULE-WEB-EXPLOIT-001",
        rule_type="web_attack",
        alert_type="LFI_ATTEMPT",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 15, 0, tzinfo=timezone.utc),
        source_ip="192.0.2.25",
        target_ip="192.0.2.20",
        target_asset="web-server-01",
        evidence=["WEB-EVENT-007", "WEB-EVENT-012"],
        details={"endpoint": "/page", "http_method": "GET"},
    )

    network_fixture = tmp_path / "e2e_network_flows.json"
    network_fixture.write_text(
        json.dumps(
            [
                {
                    "event_id": "net-e2e-001",
                    "timestamp": "2026-11-20T10:15:30Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "192.0.2.20",
                    "destination_port": 443,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
                {
                    "event_id": "net-e2e-002",
                    "timestamp": "2026-11-20T10:17:10Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "192.0.2.20",
                    "destination_port": 22,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
                {
                    "event_id": "net-e2e-003",
                    "timestamp": "2026-11-20T10:18:40Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "198.51.100.30",
                    "destination_port": 22,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
            ]
        ),
        encoding="utf-8",
    )

    synthetic_os_logs = [
        {
            "event_id": "OS-E2E-001",
            "timestamp": "2026-11-20T10:18:10Z",
            "host": "bastion-02",
            "source_ip": "192.0.2.25",
            "dest_ip": "198.51.100.30",
            "dest_port": 22,
            "username": "ops",
            "uid": None,
            "euid": None,
            "session_id": None,
            "pid": 4401,
            "ppid": 1,
            "process_name": "sshd",
            "command_line": None,
            "target_path": None,
            "event_type": "failed_password",
            "raw_message": "Failed password for ops from 192.0.2.25 port 52001 ssh2",
        },
        {
            "event_id": "OS-E2E-002",
            "timestamp": "2026-11-20T10:18:40Z",
            "host": "bastion-02",
            "source_ip": "192.0.2.25",
            "dest_ip": "198.51.100.30",
            "dest_port": 22,
            "username": "ops",
            "uid": 1002,
            "euid": 1002,
            "session_id": "sshd-901",
            "pid": 4401,
            "ppid": 1,
            "process_name": "sshd",
            "command_line": None,
            "target_path": None,
            "event_type": "accepted_password",
            "raw_message": "Accepted password for ops from 192.0.2.25 port 52002 ssh2",
        },
        {
            "event_id": "OS-E2E-003",
            "timestamp": "2026-11-20T10:19:05Z",
            "host": "bastion-02",
            "source_ip": None,
            "dest_ip": "198.51.100.30",
            "dest_port": None,
            "username": "ops",
            "uid": 1002,
            "euid": 0,
            "session_id": "sshd-901",
            "pid": 4410,
            "ppid": 4401,
            "process_name": "sudo",
            "command_line": "/usr/bin/id",
            "target_path": None,
            "event_type": "sudo_command",
            "raw_message": "sudo: ops : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
        },
    ]

    # Mock external agent LLMs (real agents run all tools, evidence validation, and scoring).
    fake_web_llm = MagicMock()
    fake_web_llm.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "assessments": [
                    {
                        "event_reference": "event-0",
                        "verdict": "suspicious",
                        "confidence": 0.85,
                        "indicators": ["Path traversal attempt for /etc/passwd"],
                        "reasoning": "GET /page requested ../../../../etc/passwd (HTTP 404).",
                    },
                    {
                        "event_reference": "event-1",
                        "verdict": "suspicious",
                        "confidence": 0.92,
                        "indicators": ["HTTP 200 containing /etc/passwd entry"],
                        "reasoning": "Response returned root:x:0:0:root:/root:/bin/bash.",
                    },
                ],
                "overall_confidence": 0.90,
                "summary": "Confirmed suspicious LFI probing with /etc/passwd content in HTTP response.",
                "attack_assessment": "Active LFI exploitation indicator from 192.0.2.25 against web-server-01.",
                "attack_chain": ["GET /page?template=../../../../etc/passwd returned HTTP 200"],
                "impact_assessment": "Potential host file disclosure requiring host/network verification.",
                "recommended_actions": ["Inspect web-server-01 host activity and source network flows."],
                "limitations": ["Host authentication and downstream network activity unverified from HTTP logs alone."],
            }
        )
    )

    fake_net_llm = MagicMock()
    fake_net_llm.bind_tools.return_value.invoke.side_effect = [
        AIMessage(
            content="",
            tool_calls=[
                {"name": "search_network_connections", "args": {}, "id": "net-call-0"},
                {"name": "search_source_connections", "args": {}, "id": "net-call-1"},
            ],
        ),
        AIMessage(content="Finished network tool collection."),
    ]
    fake_net_llm.with_structured_output.return_value.invoke.return_value = NetworkDraft(
        findings=[
            EvidenceFinding(
                text="Source IP contacted web-server-01 on HTTPS/SSH and also connected to secondary host 198.51.100.30 on SSH.",
                evidence_ids=["net-e2e-001", "net-e2e-002", "net-e2e-003"],
            )
        ],
        confidence=0.82,
        missing_evidence=["Host authentication and process telemetry on 198.51.100.30."],
        recommended_actions=["Review SSH authentication and privilege escalation logs on 198.51.100.30."],
    )

    class _FakeStructuredOS:
        def invoke(self, _messages):
            return OSDraft(
                assessment="confirmed_compromise",
                findings=[
                    OSFinding(
                        text="Source IP succeeded in SSH login for ops on bastion-02 followed by sudo execution.",
                        event_ids=["OS-E2E-001", "OS-E2E-002", "OS-E2E-003"],
                    )
                ],
                confidence=0.92,
                missing_evidence=[],
                recommended_actions=["Review bastion-02 SSH sessions and sudo history for ops."],
            )

    class _FakeOSLLM:
        def bind_tools(self, _tools, **_kwargs):
            return self

        def invoke(self, messages):
            from langchain_core.messages import ToolMessage

            tool_msgs = [msg for msg in messages if isinstance(msg, ToolMessage)]
            if len(tool_msgs) == 0:
                return AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "name": "get_auth_and_account_events",
                            "args": {"source_ip": "192.0.2.25"},
                            "id": "os-call-0",
                        }
                    ],
                )
            if len(tool_msgs) == 1:
                return AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "name": "get_post_login_and_privesc_events",
                            "args": {"username": "ops"},
                            "id": "os-call-1",
                        }
                    ],
                )
            return AIMessage(content="Finished OS tool calls.")

        def with_structured_output(self, _schema, **_kwargs):
            return _FakeStructuredOS()

    # Track actual factory inputs and Orchestrator LLM review payloads.
    observed_network_alerts: list[AlertSchema] = []
    observed_os_alerts: list[AlertSchema] = []
    review_payloads: list[dict] = []

    groq_client = MagicMock()
    gemini_client = MagicMock()

    def _orchestrator_groq_side_effect(messages):
        sys_text = messages[0].content
        payload = json.loads(messages[1].content)
        if "Alert Triage Router" in sys_text:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": (
                            "LFI_ATTEMPT from 192.0.2.25 targeting web-server-01 requires "
                            "parallel HTTP inspection and Zeek network flow checks."
                        ),
                    }
                )
            )

        review_payloads.append(payload)
        cur_round = payload["current_round"]
        if cur_round == 0:
            # Dynamically cite actual Network evidence event net-e2e-003 returned in Round 0.
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "os_agent",
                                "reason": "Network telemetry shows 192.0.2.25 reached 198.51.100.30 on TCP/22; inspect host auth/process logs.",
                                "source_ip": "192.0.2.25",
                                "target_ip": "198.51.100.30",
                                "alert_type_hint": "ssh_brute_force",
                                "evidence_ids": ["net-e2e-003"],
                            }
                        ],
                        "reasoning": "Round 0 Network Agent found SSH traffic to secondary host 198.51.100.30 with missing host telemetry.",
                    }
                )
            )

        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "Round 1 OS investigation confirmed SSH authentication and sudo impact on bastion-02; no further follow-up needed.",
                }
            )
        )

    groq_client.invoke.side_effect = _orchestrator_groq_side_effect

    def _net_repo_factory(alert: AlertSchema):
        observed_network_alerts.append(alert)
        return DummyNetworkRepository(network_fixture)

    def _os_repo_factory(alert: AlertSchema):
        observed_os_alerts.append(alert)
        return MockOSLogRepository(synthetic_os_logs)

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.os_agent.agent.build_os_llm_chain", return_value=[_FakeOSLLM()]),
    ):
        final_result = investigate_alert(
            incoming_alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                gemini_client=gemini_client,
                network_repository_factory=_net_repo_factory,
                os_repository_factory=_os_repo_factory,
                max_followup_rounds=3,
            ),
        )

    # Print full execution trace for inspection under pytest -s
    print("\n=== E2E EXECUTION TRACE ===")
    print("Incoming Alert:", incoming_alert.model_dump(mode="json"))
    print("Round 0 Review Untrusted Results:", [r["agent_id"] for r in review_payloads[0]["untrusted_results"]])
    print("Round 1 Review Untrusted Results:", [r["agent_id"] for r in review_payloads[1]["untrusted_results"]])
    print("Derived Follow-Up Alert:", observed_os_alerts[0].model_dump(mode="json"))
    print("Final OrchestratorResult:", json.dumps(final_result.model_dump(mode="json"), indent=2))

    # Assertions on complete workflow lifecycle & final OrchestratorResult
    assert final_result.status == "COMPLETED"
    assert final_result.alert_id == "ALT-E2E-CHAIN-001"
    assert final_result.retry_required is False
    assert final_result.stopped_at_stage == "completed"
    assert final_result.rounds_executed == 2
    assert final_result.followup_rounds_executed == 1
    assert final_result.current_round == 1

    # Groq primary used throughout; Gemini secondary never called; no deterministic fallback
    assert gemini_client.invoke.call_count == 0
    assert [(ev.stage, ev.round_number, ev.provider, ev.outcome) for ev in final_result.llm_events] == [
        ("triage", 0, "groq", "succeeded"),
        ("review", 0, "groq", "succeeded"),
        ("review", 1, "groq", "succeeded"),
    ]

    # Outcomes: Round 0 (web + network), Round 1 (os_agent)
    assert len(final_result.outcomes) == 3
    by_key = {o.agent_key: o for o in final_result.outcomes}
    assert by_key["web"].round_number == 0
    assert by_key["web"].agent_id == "WEB"
    assert by_key["web"].execution_status == "COMPLETED"
    assert by_key["network"].round_number == 0
    assert by_key["network"].agent_id == "network_agent"
    assert by_key["network"].execution_status == "COMPLETED"
    assert by_key["os_agent"].round_number == 1
    assert by_key["os_agent"].agent_id == "os_agent"
    assert by_key["os_agent"].execution_status == "COMPLETED"

    # Results preserved cleanly without duplicates or loss
    assert len(final_result.results) == 3
    assert {r.agent_id for r in final_result.results[:2]} == {"WEB", "network_agent"}
    assert final_result.results[2].agent_id == "os_agent"
    assert len({r.result_id for r in final_result.results}) == 3
    net_result = next(r for r in final_result.results if r.agent_id == "network_agent")
    assert any(item.get("event_id") == "net-e2e-003" for item in net_result.evidence)
    os_result = next(r for r in final_result.results if r.agent_id == "os_agent")
    assert [item.get("event_id") for item in os_result.evidence] == ["OS-E2E-001", "OS-E2E-002", "OS-E2E-003"]
    assert os_result.details["assessment"] == "confirmed_compromise"

    # Round-only review isolation proven
    assert len(review_payloads) == 2
    assert {r["agent_id"] for r in review_payloads[0]["untrusted_results"]} == {"WEB", "network_agent"}
    assert [r["agent_id"] for r in review_payloads[1]["untrusted_results"]] == ["os_agent"]

    # Follow-up decisions & derived alert validation (Fixes #1, #2, #3 exercised live)
    assert len(final_result.followup_decisions) == 2
    assert final_result.followup_decisions[0].action == "continue"
    assert final_result.followup_decisions[0].decision_source == "groq"
    assert final_result.followup_decisions[0].scheduled_agents == ["os_agent"]
    assert final_result.followup_decisions[1].action == "stop"
    assert final_result.followup_decisions[1].decision_source == "groq"
    assert final_result.followup_decisions[1].scheduled_agents == []

    assert len(observed_network_alerts) == 1
    assert len(observed_os_alerts) == 1
    derived_os_alert = observed_os_alerts[0]
    assert str(derived_os_alert.source.ip) == "192.0.2.25"
    assert str(derived_os_alert.target.ip) == "198.51.100.30"
    assert derived_os_alert.target.asset is None
    assert derived_os_alert.timestamp == datetime(2026, 11, 20, 10, 18, 40, tzinfo=timezone.utc)
    assert derived_os_alert.alert_type == "ssh_brute_force"
    assert derived_os_alert.details["parent_alert_id"] == "ALT-E2E-CHAIN-001"
    assert derived_os_alert.details["followup_round"] == 1
    assert derived_os_alert.details["followup_from_result_id"] == net_result.result_id
    assert by_key["os_agent"].source_result_id == net_result.result_id

    # Original incoming alert was never mutated
    assert str(incoming_alert.target.ip) == "192.0.2.20"
    assert incoming_alert.target.asset == "web-server-01"
    assert incoming_alert.alert_type == "LFI_ATTEMPT"


def _e2e_lfi_alert(alert_id: str = "ALT-FAIL-E2E-001") -> AlertSchema:
    return make_alert(
        alert_id=alert_id,
        rule_id="RULE-WEB-EXPLOIT-001",
        rule_type="web_attack",
        alert_type="LFI_ATTEMPT",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 15, 0, tzinfo=timezone.utc),
        source_ip="192.0.2.25",
        target_ip="192.0.2.20",
        target_asset="web-server-01",
        evidence=["WEB-EVENT-007", "WEB-EVENT-012"],
        details={"endpoint": "/page", "http_method": "GET"},
    )


def _mock_web_lfi_llm_ok() -> MagicMock:
    fake_web_llm = MagicMock()
    fake_web_llm.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "assessments": [
                    {
                        "event_reference": "event-0",
                        "verdict": "suspicious",
                        "confidence": 0.85,
                        "indicators": ["Path traversal attempt for /etc/passwd"],
                        "reasoning": "GET /page requested ../../../../etc/passwd (HTTP 404).",
                    },
                    {
                        "event_reference": "event-1",
                        "verdict": "suspicious",
                        "confidence": 0.92,
                        "indicators": ["HTTP 200 containing /etc/passwd entry"],
                        "reasoning": "Response returned root:x:0:0:root:/root:/bin/bash.",
                    },
                ],
                "overall_confidence": 0.90,
                "summary": "Confirmed suspicious LFI probing with /etc/passwd content in HTTP response.",
                "attack_assessment": "Active LFI exploitation indicator from 192.0.2.25 against web-server-01.",
                "attack_chain": ["GET /page?template=../../../../etc/passwd returned HTTP 200"],
                "impact_assessment": "Potential host file disclosure requiring host/network verification.",
                "recommended_actions": ["Inspect web-server-01 host activity and source network flows."],
                "limitations": ["Host authentication and downstream network activity unverified from HTTP logs alone."],
            }
        )
    )
    return fake_web_llm


def _write_e2e_network_fixture(tmp_path: Path, filename: str = "e2e_flows.json") -> Path:
    fixture = tmp_path / filename
    fixture.write_text(
        json.dumps(
            [
                {
                    "event_id": "net-e2e-001",
                    "timestamp": "2026-11-20T10:15:30Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "192.0.2.20",
                    "destination_port": 443,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
                {
                    "event_id": "net-e2e-002",
                    "timestamp": "2026-11-20T10:17:10Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "192.0.2.20",
                    "destination_port": 22,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
                {
                    "event_id": "net-e2e-003",
                    "timestamp": "2026-11-20T10:18:40Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "198.51.100.30",
                    "destination_port": 22,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
                {
                    "event_id": "net-e2e-004",
                    "timestamp": "2026-11-20T10:19:30Z",
                    "source_ip": "192.0.2.25",
                    "destination_ip": "198.51.100.99",
                    "destination_port": 22,
                    "protocol": "tcp",
                    "connection_state": "SF",
                },
            ]
        ),
        encoding="utf-8",
    )
    return fixture


def _mock_net_llm_ok(finding_text: str, evidence_ids: list[str]) -> MagicMock:
    from app.modules.agents.network.report import EvidenceFinding, NetworkDraft

    fake_net_llm = MagicMock()
    fake_net_llm.bind_tools.return_value.invoke.side_effect = [
        AIMessage(
            content="",
            tool_calls=[
                {"name": "search_network_connections", "args": {}, "id": "net-call-0"},
                {"name": "search_source_connections", "args": {}, "id": "net-call-1"},
            ],
        ),
        AIMessage(content="Finished network tool collection."),
    ]
    fake_net_llm.with_structured_output.return_value.invoke.return_value = NetworkDraft(
        findings=[EvidenceFinding(text=finding_text, evidence_ids=evidence_ids)],
        confidence=0.82,
        missing_evidence=["Host authentication telemetry missing."],
        recommended_actions=["Review SSH authentication logs on destination hosts."],
    )
    return fake_net_llm


def test_failure_scenario_a_web_succeeds_network_fails_real_workflow(tmp_path):
    """Scenario A: Real Web succeeds while real Network fails via repository error."""
    from app.modules.agents.network.exceptions import NetworkRepositoryError

    alert = _e2e_lfi_alert("ALT-SCEN-A-001")
    fake_web_llm = _mock_web_lfi_llm_ok()
    fake_net_llm = _mock_net_llm_ok(
        "Unreachable finding",
        ["net-e2e-001"],
    )

    class _FailingNetworkRepo:
        def reset_data_quality(self):
            return None

        def search_connections(self, **_kwargs):
            raise NetworkRepositoryError("Zeek store unreachable during query")

        def search_source_connections(self, **_kwargs):
            raise NetworkRepositoryError("Zeek store unreachable during query")

    review_payloads: list[dict] = []
    groq_client = MagicMock()
    gemini_client = MagicMock()

    def _groq_side_effect(messages):
        payload = json.loads(messages[1].content)
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Dispatch web and network.",
                    }
                )
            )
        review_payloads.append(payload)
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "Only Web result succeeded; stop without fabricating Network follow-up.",
                }
            )
        )

    groq_client.invoke.side_effect = _groq_side_effect

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
    ):
        res = investigate_alert(
            alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                gemini_client=gemini_client,
                network_repository_factory=lambda _a: _FailingNetworkRepo(),
                max_followup_rounds=2,
            ),
        )

    assert res.status == "PARTIAL"
    assert res.alert_id == "ALT-SCEN-A-001"
    assert res.retry_required is False
    assert res.stopped_at_stage == "completed"
    assert res.followup_rounds_executed == 0
    assert len(res.results) == 1
    assert res.results[0].agent_id == "WEB"
    assert res.results[0].status == "COMPLETED"

    by_key = {o.agent_key: o for o in res.outcomes}
    assert len(res.outcomes) == 2
    assert by_key["web"].execution_status == "COMPLETED"
    assert by_key["network"].execution_status == "FAILED"
    assert by_key["network"].agent_id == "network_agent"
    assert by_key["network"].error_category == "tool_error"
    assert by_key["network"].result_id is None
    assert len(review_payloads) == 1
    assert [r["agent_id"] for r in review_payloads[0]["untrusted_results"]] == ["WEB"]


def test_failure_scenario_b_groq_fails_gemini_succeeds_real_workflow(tmp_path):
    """Scenario B: Groq fails on triage; Gemini succeeds and runs only selected real agents."""
    alert = _e2e_lfi_alert("ALT-SCEN-B-001")
    fixture = _write_e2e_network_fixture(tmp_path)
    fake_web_llm = _mock_web_lfi_llm_ok()
    fake_net_llm = _mock_net_llm_ok(
        "Source IP contacted web-server-01 on HTTPS and SSH.",
        ["net-e2e-001", "net-e2e-002"],
    )

    os_repo_called = False

    def _os_factory(_alert):
        nonlocal os_repo_called
        os_repo_called = True
        return MockOSLogRepository(MOCK_OS_LOGS)

    groq_client = MagicMock()
    groq_client.invoke.side_effect = RuntimeError("Groq 503 primary outage")

    gemini_client = MagicMock()

    def _gemini_side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Gemini secondary triage selected web and network.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "Gemini review confirmed complete web/network scope.",
                }
            )
        )

    gemini_client.invoke.side_effect = _gemini_side_effect

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
    ):
        res = investigate_alert(
            alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                gemini_client=gemini_client,
                network_repository_factory=lambda _a: DummyNetworkRepository(fixture),
                os_repository_factory=_os_factory,
                max_followup_rounds=2,
            ),
        )

    assert os_repo_called is False
    assert res.status == "COMPLETED"
    assert res.alert_id == "ALT-SCEN-B-001"
    assert res.retry_required is False
    assert {r.agent_id for r in res.results} == {"WEB", "network_agent"}
    assert {o.agent_key for o in res.outcomes} == {"web", "network"}
    assert all(o.execution_status == "COMPLETED" for o in res.outcomes)
    assert res.followup_decisions[-1].decision_source == "gemini"
    assert any(ev.stage == "triage" and ev.provider == "groq" and ev.outcome == "failed" for ev in res.llm_events)
    assert any(ev.stage == "triage" and ev.provider == "gemini" and ev.outcome == "succeeded" for ev in res.llm_events)
    assert all(ev.provider in {"groq", "gemini"} for ev in res.llm_events)


def test_failure_scenario_c_both_llms_fail_during_followup_review(tmp_path):
    """Scenario C: Round 0 real Web+Network succeed; Groq & Gemini fail at review -> PENDING_RETRY preserving results."""
    alert = _e2e_lfi_alert("ALT-SCEN-C-001")
    fixture = _write_e2e_network_fixture(tmp_path)
    fake_web_llm = _mock_web_lfi_llm_ok()
    fake_net_llm = _mock_net_llm_ok(
        "Source IP contacted web-server-01 and secondary host 198.51.100.30.",
        ["net-e2e-001", "net-e2e-002", "net-e2e-003"],
    )

    os_repo_called = False

    def _os_factory(_alert):
        nonlocal os_repo_called
        os_repo_called = True
        return MockOSLogRepository(MOCK_OS_LOGS)

    groq_client = MagicMock()

    def _groq_side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Run web and network.",
                    }
                )
            )
        raise RuntimeError("Groq review outage")

    groq_client.invoke.side_effect = _groq_side_effect
    gemini_client = MagicMock()
    gemini_client.invoke.side_effect = TimeoutError("Gemini review request timed out")

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
    ):
        res = investigate_alert(
            alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                gemini_client=gemini_client,
                network_repository_factory=lambda _a: DummyNetworkRepository(fixture),
                os_repository_factory=_os_factory,
                max_followup_rounds=2,
            ),
        )

    assert os_repo_called is False
    assert res.status == "PENDING_RETRY"
    assert res.retry_required is True
    assert res.stopped_at_stage == "review"
    assert res.stop_reason is not None and "groq, gemini" in res.stop_reason
    assert res.rounds_executed == 1
    assert res.followup_rounds_executed == 0
    assert len(res.results) == 2
    assert len({r.result_id for r in res.results}) == 2
    assert {r.agent_id for r in res.results} == {"WEB", "network_agent"}
    assert len(res.outcomes) == 2
    assert all(o.execution_status == "COMPLETED" for o in res.outcomes)
    assert len(res.followup_decisions) == 1
    assert res.followup_decisions[0].action == "stop"
    assert res.followup_decisions[0].decision_source == "system"
    assert [(ev.stage, ev.provider, ev.outcome) for ev in res.llm_events] == [
        ("triage", "groq", "succeeded"),
        ("review", "groq", "failed"),
        ("review", "gemini", "failed"),
    ]


def test_failure_scenario_d_nonexistent_evidence_id_rejected_cleanly(tmp_path):
    """Scenario D: Follow-up citing nonexistent evidence_id is rejected without dispatching any Round 1 agent."""
    alert = _e2e_lfi_alert("ALT-SCEN-D-001")
    fixture = _write_e2e_network_fixture(tmp_path)
    fake_web_llm = _mock_web_lfi_llm_ok()
    fake_net_llm = _mock_net_llm_ok(
        "Source IP contacted web-server-01 and secondary host 198.51.100.30.",
        ["net-e2e-001", "net-e2e-002", "net-e2e-003"],
    )

    os_repo_called = False

    def _os_factory(_alert):
        nonlocal os_repo_called
        os_repo_called = True
        return MockOSLogRepository(MOCK_OS_LOGS)

    groq_client = MagicMock()

    def _groq_side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Run web and network.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": True,
                    "requests": [
                        {
                            "agent_key": "os_agent",
                            "reason": "Inspect fabricated event reference.",
                            "target_ip": "198.51.100.30",
                            "alert_type_hint": "ssh_brute_force",
                            "evidence_ids": ["NONEXISTENT-EV-999"],
                        }
                    ],
                    "reasoning": "Invalid follow-up citing missing evidence.",
                }
            )
        )

    groq_client.invoke.side_effect = _groq_side_effect

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
    ):
        res = investigate_alert(
            alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                network_repository_factory=lambda _a: DummyNetworkRepository(fixture),
                os_repository_factory=_os_factory,
                max_followup_rounds=2,
            ),
        )

    assert os_repo_called is False
    assert res.status == "COMPLETED"
    assert res.retry_required is False
    assert res.stopped_at_stage == "completed"
    assert res.rounds_executed == 1
    assert res.followup_rounds_executed == 0
    assert len(res.results) == 2
    assert {r.agent_id for r in res.results} == {"WEB", "network_agent"}
    assert len(res.outcomes) == 2
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"
    assert "guardrails" in res.followup_decisions[-1].reason


def test_failure_scenario_e_two_followup_rounds_no_duplicates_real_workflow(tmp_path):
    """Scenario E: Two legitimate real-agent follow-up rounds (R0 -> R1 -> R2 -> stop) without duplicate collection."""
    alert = _e2e_lfi_alert("ALT-SCEN-E-001")
    fixture = _write_e2e_network_fixture(tmp_path)
    fake_web_llm = _mock_web_lfi_llm_ok()

    # Network runs twice (Round 0 and Round 2); configure bind_tools & structured output per invocation.
    from app.modules.agents.network.report import EvidenceFinding, NetworkDraft

    net_call_idx = {"round": 0}
    fake_net_llm = MagicMock()

    def _net_tool_side_effect(_messages):
        if net_call_idx["round"] == 0:
            net_call_idx["round"] += 1
            return AIMessage(
                content="",
                tool_calls=[
                    {"name": "search_network_connections", "args": {}, "id": "n0-0"},
                    {"name": "search_source_connections", "args": {}, "id": "n0-1"},
                ],
            )
        if net_call_idx["round"] == 1:
            net_call_idx["round"] += 1
            return AIMessage(content="Round 0 network done.")
        if net_call_idx["round"] == 2:
            net_call_idx["round"] += 1
            return AIMessage(
                content="",
                tool_calls=[
                    {"name": "search_network_connections", "args": {}, "id": "n2-0"},
                ],
            )
        return AIMessage(content="Round 2 network done.")

    fake_net_llm.bind_tools.return_value.invoke.side_effect = _net_tool_side_effect
    fake_net_llm.with_structured_output.return_value.invoke.side_effect = [
        NetworkDraft(
            findings=[
                EvidenceFinding(
                    text="Source IP contacted web-server-01 and secondary host 198.51.100.30 on SSH.",
                    evidence_ids=["net-e2e-001", "net-e2e-002", "net-e2e-003"],
                )
            ],
            confidence=0.82,
            missing_evidence=["Host auth logs needed for 198.51.100.30."],
            recommended_actions=["Review host auth logs on 198.51.100.30."],
        ),
        NetworkDraft(
            findings=[
                EvidenceFinding(
                    text="Source IP also connected to lateral destination 198.51.100.99 on SSH.",
                    evidence_ids=["net-e2e-004"],
                )
            ],
            confidence=0.86,
            missing_evidence=[],
            recommended_actions=["Inspect bastion-02 and 198.51.100.99 firewall policy."],
        ),
    ]

    synthetic_os_logs = [
        {
            "event_id": "OS-E2E-001",
            "timestamp": "2026-11-20T10:18:10Z",
            "host": "bastion-02",
            "source_ip": "192.0.2.25",
            "dest_ip": "198.51.100.30",
            "dest_port": 22,
            "username": "ops",
            "uid": None,
            "euid": None,
            "session_id": None,
            "pid": 4401,
            "ppid": 1,
            "process_name": "sshd",
            "command_line": None,
            "target_path": None,
            "event_type": "failed_password",
            "raw_message": "Failed password for ops from 192.0.2.25 port 52001 ssh2",
        },
        {
            "event_id": "OS-E2E-002",
            "timestamp": "2026-11-20T10:18:40Z",
            "host": "bastion-02",
            "source_ip": "192.0.2.25",
            "dest_ip": "198.51.100.30",
            "dest_port": 22,
            "username": "ops",
            "uid": 1002,
            "euid": 1002,
            "session_id": "sshd-901",
            "pid": 4401,
            "ppid": 1,
            "process_name": "sshd",
            "command_line": None,
            "target_path": None,
            "event_type": "accepted_password",
            "raw_message": "Accepted password for ops from 192.0.2.25 port 52002 ssh2",
        },
        {
            "event_id": "OS-E2E-004",
            "timestamp": "2026-11-20T10:19:30Z",
            "host": "bastion-02",
            "source_ip": None,
            "dest_ip": "198.51.100.99",
            "dest_port": 22,
            "username": "ops",
            "uid": 1002,
            "euid": 1002,
            "session_id": "sshd-901",
            "pid": 4420,
            "ppid": 4401,
            "process_name": "ssh",
            "command_line": "ssh ops@198.51.100.99",
            "target_path": None,
            "event_type": "outbound_ssh",
            "raw_message": "Outbound SSH initiated by ops toward 198.51.100.99 port 22",
        },
    ]

    class _FakeStructuredOS:
        def invoke(self, _messages):
            return OSDraft(
                assessment="confirmed_compromise",
                findings=[
                    OSFinding(
                        text="Ops SSH login succeeded on bastion-02 followed by outbound SSH toward 198.51.100.99.",
                        event_ids=["OS-E2E-001", "OS-E2E-002", "OS-E2E-004"],
                    )
                ],
                confidence=0.9,
                missing_evidence=["Network logs for destination 198.51.100.99."],
                recommended_actions=["Inspect network flows toward 198.51.100.99."],
            )

    class _FakeOSLLM:
        def bind_tools(self, _tools, **_kwargs):
            return self

        def invoke(self, messages):
            from langchain_core.messages import ToolMessage

            tool_msgs = [msg for msg in messages if isinstance(msg, ToolMessage)]
            if len(tool_msgs) == 0:
                return AIMessage(
                    content="",
                    tool_calls=[
                        {"name": "get_auth_and_account_events", "args": {"source_ip": "192.0.2.25"}, "id": "os0"}
                    ],
                )
            if len(tool_msgs) == 1:
                return AIMessage(
                    content="",
                    tool_calls=[
                        {"name": "get_post_login_and_privesc_events", "args": {"username": "ops"}, "id": "os1"}
                    ],
                )
            return AIMessage(content="Finished OS tool calls.")

        def with_structured_output(self, _schema, **_kwargs):
            return _FakeStructuredOS()

    review_payloads: list[dict] = []
    groq_client = MagicMock()

    def _groq_side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Start with web and network.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        review_payloads.append(payload)
        cur_round = payload["current_round"]
        if cur_round == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "os_agent",
                                "reason": "Check host auth on 198.51.100.30.",
                                "source_ip": "192.0.2.25",
                                "target_ip": "198.51.100.30",
                                "alert_type_hint": "ssh_brute_force",
                                "evidence_ids": ["net-e2e-003"],
                            }
                        ],
                        "reasoning": "Follow up into OS Agent from net-e2e-003.",
                    }
                )
            )
        if cur_round == 1:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "network",
                                "reason": "Verify outbound SSH target 198.51.100.99 discovered in OS telemetry.",
                                "target_ip": "198.51.100.99",
                                "alert_type_hint": "suspicious_connections",
                                "evidence_ids": ["OS-E2E-004"],
                            }
                        ],
                        "reasoning": "Follow up into Network Agent from OS-E2E-004.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "Both follow-up rounds verified.",
                }
            )
        )

    groq_client.invoke.side_effect = _groq_side_effect

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=fake_net_llm),
        patch("app.modules.agents.os_agent.agent.build_os_llm_chain", return_value=[_FakeOSLLM()]),
    ):
        res = investigate_alert(
            alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                network_repository_factory=lambda _a: DummyNetworkRepository(fixture),
                os_repository_factory=lambda _a: MockOSLogRepository(synthetic_os_logs),
                max_followup_rounds=3,
            ),
        )

    assert res.status == "COMPLETED"
    assert res.rounds_executed == 3
    assert res.followup_rounds_executed == 2
    assert res.current_round == 2
    assert len(res.results) == 4
    assert len({r.result_id for r in res.results}) == 4
    assert len(res.outcomes) == 4
    assert [o.round_number for o in res.outcomes] == [0, 0, 1, 2]
    assert all(o.execution_status == "COMPLETED" for o in res.outcomes)
    assert len(review_payloads) == 3
    assert {r["agent_id"] for r in review_payloads[0]["untrusted_results"]} == {"WEB", "network_agent"}
    assert [r["agent_id"] for r in review_payloads[1]["untrusted_results"]] == ["os_agent"]
    assert [r["agent_id"] for r in review_payloads[2]["untrusted_results"]] == ["network_agent"]
    assert [(d.round_number, d.action, d.decision_source) for d in res.followup_decisions] == [
        (0, "continue", "groq"),
        (1, "continue", "groq"),
        (2, "stop", "groq"),
    ]


def test_failure_scenario_f_all_dispatched_agents_fail_real_workflow(tmp_path):
    """Scenario F: All 3 dispatched real agents fail cleanly -> status=FAILED, zero fabricated successes."""
    alert = _e2e_lfi_alert("ALT-SCEN-F-001")
    fixture = _write_e2e_network_fixture(tmp_path)

    failing_web_llm = MagicMock()
    failing_web_llm.invoke.side_effect = RuntimeError("Web analyzer LLM failure")

    failing_net_llm = MagicMock()
    failing_net_llm.bind_tools.return_value.invoke.side_effect = RuntimeError("Network LLM outage")

    class _FailingOSLLM:
        def bind_tools(self, _tools, **_kwargs):
            return self

        def invoke(self, _messages):
            raise RuntimeError("OS telemetry LLM failure")

        def with_structured_output(self, _schema, **_kwargs):
            return self

    groq_client = _triage_client(["web", "network", "os_agent"])

    with (
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=failing_web_llm),
        patch("app.modules.agents.network.agent.build_network_llm", return_value=failing_net_llm),
        patch("app.modules.agents.network.report.build_network_llm", return_value=failing_net_llm),
        patch("app.modules.agents.os_agent.agent.build_os_llm_chain", return_value=[_FailingOSLLM()]),
    ):
        res = investigate_alert(
            alert,
            OrchestratorDependencies(
                web_events_provider=_explicit_web_events_provider,
                llm_config=_no_llm_config(),
                groq_client=groq_client,
                network_repository_factory=lambda _a: DummyNetworkRepository(fixture),
                os_repository_factory=lambda _a: MockOSLogRepository(MOCK_OS_LOGS),
                max_followup_rounds=2,
            ),
        )

    assert res.status == "FAILED"
    assert res.retry_required is False
    assert res.stopped_at_stage == "completed"
    assert res.followup_rounds_executed == 0
    assert len(res.outcomes) == 3
    assert {o.agent_id for o in res.outcomes} == {"WEB", "network_agent", "os_agent"}
    assert all(o.execution_status == "FAILED" for o in res.outcomes)
    # Web catches AI failures and returns an explicit status="FAILED" schema; Network/OS raise -> zero fabricated results.
    assert len(res.results) == 1
    assert res.results[0].agent_id == "WEB"
    assert res.results[0].status == "FAILED"
    assert res.followup_decisions[-1].action == "stop"
    assert res.followup_decisions[-1].decision_source == "system"


def test_run_orchestrator_public_import_and_default_dependency_path_without_callback(monkeypatch):
    """Public run_orchestrator(alert) works with on_progress=None using default dependencies."""
    from app.modules.orchestration import run_orchestrator as public_run

    assert public_run is run_orchestrator

    monkeypatch.setenv("ORCHESTRATOR_LLM_PROVIDER", "groq")
    monkeypatch.setenv("ORCHESTRATOR_LLM_API_KEY", "test-groq-key")
    monkeypatch.setenv("ORCHESTRATOR_LLM_MODEL", "openai/gpt-oss-20b")
    monkeypatch.delenv("ORCHESTRATOR_FALLBACK_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("ORCHESTRATOR_FALLBACK_LLM_API_KEY", raising=False)
    monkeypatch.delenv("ORCHESTRATOR_FALLBACK_LLM_MODEL", raising=False)

    fake_groq = _triage_client(["web"], reasoning="Web SQLi triage.")
    fake_web_llm = MagicMock()
    fake_web_llm.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "assessments": [
                    {
                        "event_reference": "event-0",
                        "verdict": "suspicious",
                        "confidence": 0.88,
                        "indicators": ["SQL injection payload"],
                        "reasoning": "Suspicious SQLi query observed.",
                    }
                ],
                "overall_confidence": 0.88,
                "summary": "SQLi probe detected.",
                "attack_assessment": "Active SQLi attempt.",
                "attack_chain": ["GET /products?id=1 OR 1=1"],
                "impact_assessment": "Potential DB exposure.",
                "recommended_actions": ["Block source IP."],
                "limitations": [],
            }
        )
    )

    alert = make_alert(
        alert_id="ALT-PUB-DEFAULT-001",
        rule_type="web_attack",
        alert_type="SQLI_ATTEMPT",
    )

    # Real-data-only default path: the production default dependencies must
    # inject the Elasticsearch provider (patched here to a fake returning
    # one ES-shaped event; no dummy events are involved).
    es_event = {
        "event_id": "ES-DOC-001",
        "index": "logs-webserver-default",
        "doc_id": "ES-DOC-001",
        "timestamp": "2026-11-20T10:00:10Z",
        "source_ip": "192.0.2.10",
        "target": "web-server-01",
        "request": {
            "method": "GET",
            "url": "/products?id=1%27%20OR%20%271%27=%271",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None,
        },
        "response": {"status_code": 200},
    }

    with (
        patch("app.modules.orchestration.llm._build_groq_client", return_value=fake_groq),
        patch("app.modules.agents.web.services.ai_analyzer.build_web_llm", return_value=fake_web_llm),
        patch(
            "app.modules.orchestration.graph.create_elasticsearch_web_events_provider",
            return_value=lambda _alert: [es_event],
        ) as mock_provider_factory,
    ):
        output = asyncio.run(run_orchestrator(alert))

    mock_provider_factory.assert_called_once_with()

    assert "report" not in output
    assert set(output.keys()) == set(OrchestratorResult.model_fields.keys())
    assert output["status"] == "completed"
    assert output["alert_id"] == "ALT-PUB-DEFAULT-001"
    assert output["retry_required"] is False
    assert output["stopped_at_stage"] == "completed"
    assert [r["agent_id"] for r in output["results"]] == ["WEB"]
    assert len(output["outcomes"]) == 1
    assert output["outcomes"][0]["execution_status"] == "COMPLETED"


def test_web_adapter_without_provider_skips_without_dummy_events():
    """No provider configured -> explicit SKIPPED, never dummy investigation."""
    res = investigate_alert(
        make_alert(rule_type="web_attack", alert_type="SQLI_ATTEMPT"),
        OrchestratorDependencies(
            llm_config=_no_llm_config(),
            groq_client=_triage_client(["web"]),
            web_events_provider=None,
            max_followup_rounds=0,
        ),
    )

    assert res.status == "FAILED"
    assert res.results == []
    assert res.outcomes[0].execution_status == "SKIPPED"
    assert res.outcomes[0].error_category == "missing_dependency"
    assert "Elasticsearch" in (res.outcomes[0].error_message or "")


def test_run_orchestrator_invokes_existing_compiled_graph_and_preserves_full_report():
    """run_orchestrator invokes build_orchestrator_graph/ainvoke once and returns full serialized report."""
    groq_client = _triage_client(["web", "network"], reasoning="Run web and network.")
    deps = _simple_deps(
        groq_client=groq_client,
        web_runner=lambda alert, _ev: make_result(agent_id="WEB", alert_id=alert.alert_id),
        network_runner=lambda alert, _repo: make_result(
            agent_id="network_agent",
            alert_id=alert.alert_id,
            status="completed",
        ),
        max_followup_rounds=0,
    )

    compile_calls = 0
    ainvoke_calls = 0
    real_builder = build_orchestrator_graph

    def _spied_builder(passed_deps=None, *, on_progress=None):
        nonlocal compile_calls
        compile_calls += 1
        compiled = real_builder(passed_deps, on_progress=on_progress)
        orig_ainvoke = compiled.ainvoke

        async def _spied_ainvoke(*args, **kwargs):
            nonlocal ainvoke_calls
            ainvoke_calls += 1
            return await orig_ainvoke(*args, **kwargs)

        compiled.ainvoke = _spied_ainvoke  # type: ignore[method-assign]
        return compiled

    alert = make_alert(alert_id="ALT-PUB-GRAPH-001")
    with (
        patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps),
        patch("app.modules.orchestration.graph.build_orchestrator_graph", side_effect=_spied_builder),
    ):
        output = asyncio.run(run_orchestrator(alert))

    assert compile_calls == 1
    assert ainvoke_calls == 1
    assert output["status"] == "completed"
    expected_keys = set(OrchestratorResult.model_fields.keys())
    assert set(output.keys()) == expected_keys
    assert output["alert_id"] == "ALT-PUB-GRAPH-001"
    assert output["rounds_executed"] == 1
    assert output["followup_rounds_executed"] == 0
    assert output["retry_required"] is False
    assert output["stopped_at_stage"] == "completed"
    assert len(output["results"]) == 2
    assert len(output["outcomes"]) == 2
    assert len(output["followup_decisions"]) == 1
    assert len(output["llm_events"]) >= 1


def test_run_orchestrator_progress_events_lifecycle_parallel_and_pivots():
    """Verify exact progress event names, payloads, awaiting, ordering, parallel identities, and pivots."""
    events: list[tuple[str, dict]] = []
    awaited_markers: list[str] = []

    async def on_progress(event_name: str, payload: dict) -> None:
        await asyncio.sleep(0)
        awaited_markers.append(event_name)
        json.dumps(payload)
        events.append((event_name, dict(payload)))

    net_evidence = [
        {
            "event_id": "net-ev-100",
            "timestamp": "2026-11-20T10:02:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.44",
            "destination_port": 22,
        }
    ]

    groq_client = MagicMock()

    def _groq_side_effect(messages):
        sys_text = messages[0].content
        if "Alert Triage Router" in sys_text:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web", "network"],
                        "is_ambiguous": False,
                        "reasoning": "Start with web and network in parallel.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        if payload["current_round"] == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "os_agent",
                                "reason": "Inspect SSH activity on 198.51.100.44 from net-ev-100.",
                                "source_ip": "192.0.2.10",
                                "target_ip": "198.51.100.44",
                                "alert_type_hint": "ssh_brute_force",
                                "evidence_ids": ["net-ev-100"],
                            }
                        ],
                        "reasoning": "Follow up on SSH connection to secondary host.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {
                    "should_followup": False,
                    "requests": [],
                    "reasoning": "Investigation complete.",
                }
            )
        )

    groq_client.invoke.side_effect = _groq_side_effect

    async def slow_web_runner(alert, _ev):
        await asyncio.sleep(0.03)
        return make_result(agent_id="WEB", alert_id=alert.alert_id)

    async def slow_net_runner(alert, _repo):
        await asyncio.sleep(0.01)
        return make_result(
            agent_id="network_agent",
            alert_id=alert.alert_id,
            status="completed",
            evidence=net_evidence,
        )

    async def os_runner(alert, _repo):
        return make_result(
            agent_id="os_agent",
            alert_id=alert.alert_id,
            status="completed",
        )

    deps = _simple_deps(
        groq_client=groq_client,
        web_runner=slow_web_runner,
        network_runner=slow_net_runner,
        os_runner=os_runner,
        max_followup_rounds=2,
    )

    alert = make_alert(alert_id="ALT-PUB-EVENTS-001")
    with patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps):
        output = asyncio.run(run_orchestrator(alert, on_progress=on_progress))

    assert output["status"] == "completed"
    assert awaited_markers == [name for name, _ in events]

    assert events[0] == ("routing_completed", {"selected_agents": ["web", "network"]})
    assert events[-1] == ("synthesizing", {})
    assert not any(name == "investigation_completed" for name, _ in events)
    assert sum(1 for name, _ in events if name == "routing_completed") == 1

    pivot_indices = [i for i, (name, _) in enumerate(events) if name == "pivot_triggered"]
    assert len(pivot_indices) == 1
    pivot_idx = pivot_indices[0]
    assert events[pivot_idx] == (
        "pivot_triggered",
        {
            "target_agent": "os_agent",
            "reason": "Inspect SSH activity on 198.51.100.44 from net-ev-100.",
        },
    )

    round0_events = events[1:pivot_idx]
    assert {(n, p.get("agent")) for n, p in round0_events} == {
        ("agent_started", "web"),
        ("agent_started", "network"),
        ("agent_completed", "web"),
        ("agent_completed", "network"),
    }
    for name, payload in round0_events:
        if name == "agent_started":
            assert set(payload.keys()) == {"agent"}
        elif name == "agent_completed":
            assert set(payload.keys()) == {"agent", "status"}
            assert payload["status"] == "completed"

    round1_events = events[pivot_idx + 1 : -1]
    assert round1_events == [
        ("agent_started", {"agent": "os_agent"}),
        ("agent_completed", {"agent": "os_agent", "status": "completed"}),
    ]


def test_run_orchestrator_invalid_followup_does_not_emit_pivot_triggered():
    """Rejected/invalid LLM follow-up proposals must never emit pivot_triggered."""
    events: list[tuple[str, dict]] = []

    async def on_progress(event_name: str, payload: dict) -> None:
        events.append((event_name, payload))

    groq_client = _triage_client(
        ["web"],
        should_followup=True,
        followup_requests=[
            {
                "agent_key": "os_agent",
                "reason": "Hallucinated evidence reference.",
                "target_ip": "198.51.100.99",
                "alert_type_hint": "ssh_brute_force",
                "evidence_ids": ["DOES-NOT-EXIST-999"],
            }
        ],
    )
    deps = _simple_deps(
        groq_client=groq_client,
        web_runner=lambda alert, _ev: make_result(agent_id="WEB", alert_id=alert.alert_id),
        max_followup_rounds=2,
    )

    with patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps):
        output = asyncio.run(run_orchestrator(make_alert(), on_progress=on_progress))

    assert output["status"] == "completed"
    assert not any(name == "pivot_triggered" for name, _ in events)
    assert events[-1] == ("synthesizing", {})
    assert not any(name == "investigation_completed" for name, _ in events)


def test_run_orchestrator_multiple_accepted_pivots_emit_for_each_task():
    """When multiple valid follow-up tasks are accepted, pivot_triggered is emitted for each."""
    events: list[tuple[str, dict]] = []

    async def on_progress(event_name: str, payload: dict) -> None:
        events.append((event_name, payload))

    web_evidence = [
        {
            "event_id": "web-ev-50",
            "timestamp": "2026-11-20T10:03:00Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.50",
            "destination_port": 22,
        }
    ]
    groq_client = MagicMock()

    def _groq_side_effect(messages):
        if "Alert Triage Router" in messages[0].content:
            return AIMessage(
                content=json.dumps(
                    {
                        "selected_agents": ["web"],
                        "is_ambiguous": False,
                        "reasoning": "Run web first.",
                    }
                )
            )
        payload = json.loads(messages[1].content)
        if payload["current_round"] == 0:
            return AIMessage(
                content=json.dumps(
                    {
                        "should_followup": True,
                        "requests": [
                            {
                                "agent_key": "network",
                                "reason": "Check flows to 198.51.100.50.",
                                "source_ip": "192.0.2.10",
                                "target_ip": "198.51.100.50",
                                "alert_type_hint": "suspicious_connections",
                                "evidence_ids": ["web-ev-50"],
                            },
                            {
                                "agent_key": "os_agent",
                                "reason": "Check SSH logs on 198.51.100.50.",
                                "source_ip": "192.0.2.10",
                                "target_ip": "198.51.100.50",
                                "alert_type_hint": "ssh_brute_force",
                                "evidence_ids": ["web-ev-50"],
                            },
                        ],
                        "reasoning": "Pivot to both network and os_agent.",
                    }
                )
            )
        return AIMessage(
            content=json.dumps(
                {"should_followup": False, "requests": [], "reasoning": "Done."}
            )
        )

    groq_client.invoke.side_effect = _groq_side_effect
    deps = _simple_deps(
        groq_client=groq_client,
        web_runner=lambda alert, _ev: make_result(
            agent_id="WEB", alert_id=alert.alert_id, evidence=web_evidence
        ),
        network_runner=lambda alert, _r: make_result(
            agent_id="network_agent", alert_id=alert.alert_id, status="completed"
        ),
        os_runner=lambda alert, _r: make_result(
            agent_id="os_agent", alert_id=alert.alert_id, status="completed"
        ),
        max_followup_rounds=2,
    )

    with patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps):
        output = asyncio.run(run_orchestrator(make_alert(), on_progress=on_progress))

    assert output["status"] == "completed"
    pivots = [payload for name, payload in events if name == "pivot_triggered"]
    assert pivots == [
        {"target_agent": "network", "reason": "Check flows to 198.51.100.50."},
        {"target_agent": "os_agent", "reason": "Check SSH logs on 198.51.100.50."},
    ]


@pytest.mark.parametrize(
    ("scenario", "expected_external", "expected_internal"),
    [
        ("partial_with_failure", "partial", "PARTIAL"),
        ("partial_with_skip", "partial", "PARTIAL"),
        ("partial_with_timeout", "partial", "PARTIAL"),
        ("all_failed", "failed", "FAILED"),
        ("triage_outage", "pending_retry", "PENDING_RETRY"),
        ("review_outage", "pending_retry", "PENDING_RETRY"),
    ],
)
def test_run_orchestrator_status_mapping_and_failure_semantics(
    scenario: str,
    expected_external: str,
    expected_internal: str,
):
    """Verify exact status mapping, failure isolation, skipped/timed-out preservation, and retry semantics."""
    events: list[tuple[str, dict]] = []

    async def on_progress(event_name: str, payload: dict) -> None:
        events.append((event_name, payload))

    alert = make_alert(alert_id=f"ALT-MAP-{scenario}")

    if scenario == "partial_with_failure":
        def failing_net(_a, _r):
            raise NetworkLLMError("Network LLM down")

        deps = _simple_deps(
            groq_client=_triage_client(["web", "network"]),
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            network_runner=failing_net,
            max_followup_rounds=0,
        )
    elif scenario == "partial_with_skip":
        alert = make_alert(
            alert_id=f"ALT-MAP-{scenario}",
            target_ip=None,
            target_asset="web-server-01",
        )
        deps = _simple_deps(
            groq_client=_triage_client(["web", "network"]),
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            max_followup_rounds=0,
        )
    elif scenario == "partial_with_timeout":
        def slow_net(_a, _r):
            time.sleep(0.3)
            return make_result(agent_id="network_agent", alert_id=alert.alert_id)

        deps = _simple_deps(
            groq_client=_triage_client(["web", "network"]),
            agent_timeout_seconds=0.05,
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            network_runner=slow_net,
            max_followup_rounds=0,
        )
    elif scenario == "all_failed":
        def failing_os(_a, _r):
            raise RuntimeError("OS boom")

        deps = _simple_deps(
            groq_client=_triage_client(["web", "os_agent"]),
            web_runner=lambda a, _ev: make_result(
                agent_id="WEB", alert_id=a.alert_id, status="FAILED"
            ),
            os_runner=failing_os,
            max_followup_rounds=0,
        )
    elif scenario == "triage_outage":
        deps = _simple_deps()
    else:
        groq_client = MagicMock()

        def _groq_fail_review(messages):
            if "Alert Triage Router" in messages[0].content:
                return AIMessage(
                    content=json.dumps(
                        {
                            "selected_agents": ["web"],
                            "is_ambiguous": False,
                            "reasoning": "Run web.",
                        }
                    )
                )
            raise RuntimeError("Groq review unavailable")

        groq_client.invoke.side_effect = _groq_fail_review
        deps = _simple_deps(
            groq_client=groq_client,
            web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
            max_followup_rounds=1,
        )

    with patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps):
        output = asyncio.run(run_orchestrator(alert, on_progress=on_progress))

    assert output["status"] == expected_external
    assert "report" not in output

    if scenario == "partial_with_failure":
        assert ("agent_completed", {"agent": "web", "status": "completed"}) in events
        assert ("agent_failed", {"agent": "network", "status": "failed"}) in events
        assert ("agent_completed", {"agent": "network", "status": "completed"}) not in events
    elif scenario == "partial_with_skip":
        assert ("agent_completed", {"agent": "web", "status": "completed"}) in events
        assert ("agent_completed", {"agent": "network", "status": "completed"}) not in events
        assert ("agent_failed", {"agent": "network", "status": "skipped"}) in events
        net_out = next(o for o in output["outcomes"] if o["agent_key"] == "network")
        assert net_out["execution_status"] == "SKIPPED"
    elif scenario == "partial_with_timeout":
        assert ("agent_completed", {"agent": "web", "status": "completed"}) in events
        assert ("agent_completed", {"agent": "network", "status": "completed"}) not in events
        assert ("agent_failed", {"agent": "network", "status": "timed_out"}) in events
        net_out = next(o for o in output["outcomes"] if o["agent_key"] == "network")
        assert net_out["execution_status"] == "TIMED_OUT"
    elif scenario == "all_failed":
        assert ("agent_failed", {"agent": "web", "status": "failed"}) in events
        assert ("agent_failed", {"agent": "os_agent", "status": "failed"}) in events
        assert not any(name == "agent_completed" for name, _ in events)
    elif scenario == "triage_outage":
        assert output["retry_required"] is True
        assert output["stopped_at_stage"] == "triage"
        assert output["error"] == output["stop_reason"]
        assert not any(name == "routing_completed" for name, _ in events)
        assert events == []
    elif scenario == "review_outage":
        assert output["retry_required"] is True
        assert output["stopped_at_stage"] == "review"
        assert output["error"] == output["stop_reason"]
        assert len(output["results"]) == 1
        assert not any(name == "synthesizing" for name, _ in events)
        assert not any(name == "investigation_completed" for name, _ in events)


def test_run_orchestrator_callback_error_isolated_and_logged(caplog):
    """Exceptions raised by on_progress must be logged and must not corrupt investigation state."""
    call_count = 0

    async def failing_callback(event_name: str, payload: dict) -> None:
        nonlocal call_count
        call_count += 1
        raise RuntimeError(f"Callback boom on {event_name}")

    deps = _simple_deps(
        groq_client=_triage_client(["web"]),
        web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
        max_followup_rounds=0,
    )

    with (
        patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps),
        caplog.at_level("WARNING", logger="app.modules.orchestration.graph"),
    ):
        output = asyncio.run(run_orchestrator(make_alert(), on_progress=failing_callback))

    assert call_count >= 4
    assert output["status"] == "completed"
    assert len(output["results"]) == 1
    assert "Progress callback failed" in caplog.text


def test_run_orchestrator_does_not_swallow_unexpected_orchestrator_errors():
    """Unexpected Orchestrator errors propagate without emitting investigation_completed."""
    events: list[tuple[str, dict]] = []

    async def on_progress(event_name: str, payload: dict) -> None:
        events.append((event_name, payload))

    with pytest.raises(ValueError, match="AlertSchema"):
        asyncio.run(run_orchestrator("not-an-alert", on_progress=on_progress))  # type: ignore[arg-type]
    assert events == []

    mock_graph = MagicMock()

    async def _boom(*_args, **_kwargs):
        raise RuntimeError("Unexpected LangGraph runtime failure")

    mock_graph.ainvoke.side_effect = _boom
    with (
        patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=_simple_deps()),
        patch("app.modules.orchestration.graph.build_orchestrator_graph", return_value=mock_graph),
        pytest.raises(RuntimeError, match="Unexpected LangGraph runtime failure"),
    ):
        asyncio.run(run_orchestrator(make_alert(), on_progress=on_progress))

    assert not any(name == "synthesizing" for name, _ in events)
    assert not any(name == "investigation_completed" for name, _ in events)


def test_run_orchestrator_missing_adapter_records_failure_and_isolates_other_agents():
    """Missing adapter in ADAPTER_REGISTRY must record FAILED, emit agent_failed, and isolate other agents."""
    from app.modules.orchestration.adapters import ADAPTER_REGISTRY

    events: list[tuple[str, dict]] = []

    async def on_progress(event_name: str, payload: dict) -> None:
        events.append((event_name, payload))

    deps = _simple_deps(
        groq_client=_triage_client(["web", "network"]),
        web_runner=lambda a, _ev: make_result(agent_id="WEB", alert_id=a.alert_id),
        max_followup_rounds=0,
    )
    partial_registry = {"web": ADAPTER_REGISTRY["web"]}

    with (
        patch("app.modules.orchestration.graph.OrchestratorDependencies", return_value=deps),
        patch.dict("app.modules.orchestration.graph.ADAPTER_REGISTRY", partial_registry, clear=True),
    ):
        output = asyncio.run(run_orchestrator(make_alert(), on_progress=on_progress))

    assert output["status"] == "partial"
    assert [r["agent_id"] for r in output["results"]] == ["WEB"]

    by_key = {o["agent_key"]: o for o in output["outcomes"]}
    assert by_key["web"]["execution_status"] == "COMPLETED"
    assert by_key["network"]["execution_status"] == "FAILED"
    assert by_key["network"]["error_category"] == "unexpected_error"
    assert "KeyError" in (by_key["network"]["error_message"] or "")

    assert ("agent_started", {"agent": "network"}) in events
    assert ("agent_failed", {"agent": "network", "status": "failed"}) in events
    assert ("agent_completed", {"agent": "network", "status": "completed"}) not in events
    assert ("agent_completed", {"agent": "web", "status": "completed"}) in events
    assert events[-1] == ("synthesizing", {})
    assert not any(name == "investigation_completed" for name, _ in events)
