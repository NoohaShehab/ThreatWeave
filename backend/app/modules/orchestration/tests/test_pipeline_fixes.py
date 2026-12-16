"""Regression tests for Orchestrator pipeline fixes.

Covers Fix 1 (authoritative final-result selection), Fix 2 (retry-required
results never reach the Correlator), Fix 3 (investigation_id traceability
through the pipeline entry points), Fix 7 adapter timeout/malformed-events
handling, and the authorized-pipeline end-to-end boundary:
Orchestrator -> aggregation -> Correlator -> findings -> incident -> report.
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage

import app.modules.orchestration.graph as orch_graph
from app.modules.correlation.schemas.reports import CorrelationResult
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)
from app.modules.orchestration.adapters import WebAgentAdapter
from app.modules.orchestration.graph import (
    _build_orchestrator_result,
    _merge_results,
    _resolve_investigation_id,
    ainvestigate_alert,
    ainvestigate_and_correlate,
    run_orchestrator_and_correlate,
)
from app.modules.orchestration.llm import OrchestratorLLMConfig
from app.modules.orchestration.models import (
    AgentExecutionRecord,
    AgentTask,
    FollowUpPlanDraft,
    OrchestratorDependencies,
    RoutingPlanDraft,
    build_superseded_snapshots,
    result_identity_mismatch,
    select_authoritative_results,
)


def _outcome(
    *,
    task_key: str,
    agent_key: str,
    agent_id: str,
    round_number: int,
    result_id: str | None,
    execution_status: str = "COMPLETED",
) -> AgentExecutionRecord:
    return AgentExecutionRecord(
        task_key=task_key,
        agent_id=agent_id,
        agent_key=agent_key,  # type: ignore[arg-type]
        round_number=round_number,
        execution_status=execution_status,  # type: ignore[arg-type]
        result_id=result_id,
    )


def _result(result_id: str, agent_id: str = "WEB", findings: list[str] | None = None):
    return make_investigation_result(
        result_id=result_id,
        alert_id="ALT-AGG-1",
        agent_id=agent_id,
        findings=findings or [f"finding-{result_id}"],
        evidence=[{"event_id": f"EV-{result_id}"}],
    )


# ---------------------------------------------------------------------------
# Fix 1: select_authoritative_results
# ---------------------------------------------------------------------------


def test_same_slot_later_completed_supersedes_earlier() -> None:
    slot = "web|sqli|10.0.0.1|10.0.0.2|web-01|2026-11-20T10:00:00+00:00|"
    results = [_result("R1"), _result("R2")]
    outcomes = [
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="R1"),
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="R2"),
    ]

    authoritative, superseded = select_authoritative_results(results, outcomes)

    assert [r.result_id for r in authoritative] == ["R2"]
    assert superseded == {"R2": ["R1"]}


def test_failed_followup_does_not_erase_completed_result() -> None:
    slot = "web|sqli|10.0.0.1|10.0.0.2|web-01|ts|"
    results = [_result("R1"), _result("R2")]
    outcomes = [
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="R1"),
        _outcome(
            task_key=slot, agent_key="web", agent_id="WEB", round_number=1,
            result_id="R2", execution_status="FAILED",
        ),
    ]

    authoritative, superseded = select_authoritative_results(results, outcomes)

    assert [r.result_id for r in authoritative] == ["R1"]
    assert superseded == {"R1": ["R2"]}


def test_same_agent_different_targets_both_authoritative() -> None:
    results = [_result("R1"), _result("R2")]
    outcomes = [
        _outcome(
            task_key="web|sqli|10.0.0.1|10.0.0.2|web-01|t0|",
            agent_key="web", agent_id="WEB", round_number=0, result_id="R1",
        ),
        _outcome(
            task_key="web|sqli|10.0.0.1|10.0.0.99|web-02|t1|",
            agent_key="web", agent_id="WEB", round_number=1, result_id="R2",
        ),
    ]

    authoritative, superseded = select_authoritative_results(results, outcomes)

    assert [r.result_id for r in authoritative] == ["R1", "R2"]
    assert superseded == {}


def test_different_agents_same_alert_both_authoritative() -> None:
    results = [_result("R1", agent_id="WEB"), _result("R2", agent_id="network_agent")]
    outcomes = [
        _outcome(task_key="web|a|1|2|h|t|", agent_key="web", agent_id="WEB", round_number=0, result_id="R1"),
        _outcome(
            task_key="network|a|1|2|h|t|", agent_key="network",
            agent_id="network_agent", round_number=0, result_id="R2",
        ),
    ]

    authoritative, _superseded = select_authoritative_results(results, outcomes)

    assert [r.result_id for r in authoritative] == ["R1", "R2"]


def test_no_outcomes_keeps_all_results_legacy_contract() -> None:
    results = [_result("R1"), _result("R2", agent_id="network_agent")]

    authoritative, superseded = select_authoritative_results(results, [])

    assert [r.result_id for r in authoritative] == ["R1", "R2"]
    assert superseded == {}


def test_failed_only_slot_result_is_retained() -> None:
    results = [_result("R1")]
    outcomes = [
        _outcome(
            task_key="web|sqli|1|2|h|t|", agent_key="web", agent_id="WEB",
            round_number=0, result_id="R1", execution_status="FAILED",
        )
    ]

    authoritative, _superseded = select_authoritative_results(results, outcomes)

    assert [r.result_id for r in authoritative] == ["R1"]


def test_build_orchestrator_result_exposes_only_authoritative_results() -> None:
    alert = make_alert(alert_id="ALT-AGG-1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|2026-11-20T10:00:00+00:00|"
    r1, r2 = _result("R1"), _result("R2")
    outcomes = [
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="R1"),
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="R2"),
    ]

    built = _build_orchestrator_result(
        alert,
        {
            "results": [r1, r2],
            "outcomes": outcomes,
            "retry_required": False,
            "current_round": 1,
            "followup_decisions": [],
            "llm_events": [],
        },
    )

    # Final results are authoritative-only; full history stays in outcomes.
    assert [r.result_id for r in built.results] == ["R2"]
    assert [o.result_id for o in built.outcomes] == ["R1", "R2"]
    assert built.rounds_executed == 2


# ---------------------------------------------------------------------------
# Fix 2 + Fix 3: pipeline correlation gating and traceability seams
# ---------------------------------------------------------------------------


def _fake_orchestrator(monkeypatch, orch_result, corr_result=None, corr_exc=None):
    """Patch orchestrator + correlator boundaries; return capture dict."""
    captured: dict = {"corr_calls": 0, "investigation_ids": []}

    async def _fake_ainvestigate(alert, deps=None, *, on_progress=None):
        return orch_result

    _missing = object()

    async def _fake_acorrelate(orch, deps=None, *, alert=None, ingestion_time=None, investigation_id=_missing):
        captured["corr_calls"] += 1
        if investigation_id is not _missing:
            captured["investigation_ids"].append(investigation_id)
        if corr_exc is not None:
            raise corr_exc
        return corr_result

    monkeypatch.setattr(orch_graph, "ainvestigate_alert", _fake_ainvestigate)
    monkeypatch.setattr(
        "app.modules.correlation.agent.acorrelate_orchestrator_output",
        _fake_acorrelate,
    )
    return captured


def _corr_ok(alert_id: str) -> CorrelationResult:
    return CorrelationResult(
        correlation_run_id="CORR-RUN-TEST", alert_id=alert_id, status="COMPLETED"
    )


def test_completed_orchestrator_result_is_correlated(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-GATE-OK")
    orch = make_orchestrator_result(alert_id="ALT-GATE-OK", results=[_result("R1")])
    captured = _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-GATE-OK"))
    persisted: list = []

    async def _persist(res):
        persisted.append(res)

    events: list[tuple[str, dict]] = []

    async def _on_progress(name, payload):
        events.append((name, payload))

    orch_res, corr_res = asyncio.run(
        ainvestigate_and_correlate(
            alert,
            on_orchestrator_completed=_persist,
            on_progress=_on_progress,
            investigation_id="INV-GATE-1",
        )
    )

    assert orch_res.status == "COMPLETED"
    assert corr_res is not None and corr_res.status == "COMPLETED"
    assert captured["corr_calls"] == 1
    assert captured["investigation_ids"] == ["INV-GATE-1"]
    assert persisted == [orch]  # Worker callback behavior preserved
    assert [n for n, _ in events][-2:] == ["correlating", "correlation_completed"]


def test_retry_required_result_skips_correlation(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-GATE-RETRY")
    orch = make_orchestrator_result(
        alert_id="ALT-GATE-RETRY",
        status="PENDING_RETRY",
        retry_required=True,
        stop_reason="All Orchestrator LLM providers failed during follow-up review.",
        results=[_result("R1")],
    )
    captured = _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-GATE-RETRY"))
    persisted: list = []

    async def _persist(res):
        persisted.append(res)

    events: list[tuple[str, dict]] = []

    async def _on_progress(name, payload):
        events.append((name, payload))

    orch_res, corr_res = asyncio.run(
        ainvestigate_and_correlate(
            alert,
            on_orchestrator_completed=_persist,
            on_progress=_on_progress,
            investigation_id="INV-GATE-2",
        )
    )

    assert orch_res.retry_required is True
    assert corr_res is None
    assert captured["corr_calls"] == 0
    assert persisted == [orch]  # persisted investigation output is not lost
    skipped = [p for n, p in events if n == "correlation_skipped"]
    assert len(skipped) == 1
    assert "retry" in skipped[0]["reason"].lower()
    assert skipped[0]["investigation_id"] == "INV-GATE-2"
    assert not any(n == "correlation_completed" for n, _ in events)


def test_failed_orchestrator_result_skips_correlation(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-GATE-FAIL")
    orch = make_orchestrator_result(
        alert_id="ALT-GATE-FAIL", status="FAILED", results=[]
    )
    captured = _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-GATE-FAIL"))

    _orch_res, corr_res = asyncio.run(ainvestigate_and_correlate(alert))

    assert corr_res is None
    assert captured["corr_calls"] == 0


def test_partial_orchestrator_result_is_still_correlated(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-GATE-PART")
    orch = make_orchestrator_result(
        alert_id="ALT-GATE-PART", status="PARTIAL", results=[_result("R1")]
    )
    captured = _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-GATE-PART"))

    _orch_res, corr_res = asyncio.run(ainvestigate_and_correlate(alert))

    assert captured["corr_calls"] == 1
    assert corr_res is not None and corr_res.status == "COMPLETED"


def test_correlator_exception_degrades_to_failed_result(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-GATE-EXC")
    orch = make_orchestrator_result(alert_id="ALT-GATE-EXC", results=[_result("R1")])
    _fake_orchestrator(
        monkeypatch, orch, corr_exc=RuntimeError("correlator store exploded")
    )
    persisted: list = []

    async def _persist(res):
        persisted.append(res)

    orch_res, corr_res = asyncio.run(
        ainvestigate_and_correlate(
            alert,
            on_orchestrator_completed=_persist,
            investigation_id="INV-GATE-3",
        )
    )

    assert orch_res.status == "COMPLETED"
    assert persisted == [orch]  # investigation output preserved via callback
    assert corr_res is not None
    assert corr_res.status == "FAILED"  # never a false successful correlation
    assert corr_res.investigation_id == "INV-GATE-3"
    assert corr_res.correlation_run_id == "CORR-RUN-INV-GATE-3"
    assert "correlator store exploded" in corr_res.errors[0]


def test_run_payload_marks_correlation_skipped_for_retry(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-GATE-PAY")
    orch = make_orchestrator_result(
        alert_id="ALT-GATE-PAY",
        status="PENDING_RETRY",
        retry_required=True,
        stop_reason="triage outage",
        results=[],
    )
    _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-GATE-PAY"))

    payload = asyncio.run(
        run_orchestrator_and_correlate(alert, investigation_id="INV-GATE-4")
    )

    # Worker-compatible contract: top-level status remains the Orchestrator
    # status; correlation is explicitly skipped, never reported successful.
    assert payload["status"] == "pending_retry"
    assert payload["orchestrator_status"] == "pending_retry"
    assert payload["correlation_status"] == "skipped"
    assert payload["correlation"] is None
    assert payload["correlation_skipped"] is True
    assert "retry" in payload["correlation_skip_reason"].lower()
    assert payload["investigation_id"] == "INV-GATE-4"
    assert payload["report"]["alert_id"] == "ALT-GATE-PAY"


# ---------------------------------------------------------------------------
# Fix 7 (adapter boundary): timeout + malformed provider output
# ---------------------------------------------------------------------------


def test_web_adapter_times_out_slow_runner() -> None:
    alert = make_alert(alert_id="ALT-ADAPT-TO")

    def _slow_runner(_alert, _events):
        time.sleep(0.5)
        return _result("R-SLOW")

    deps = OrchestratorDependencies(
        agent_timeout_seconds=0.05,
        web_events_provider=lambda _a: [],
        web_runner=_slow_runner,
    )
    task = AgentTask(
        agent_key="web", alert=alert, round_number=0,
        reason="timeout probe", dedup_key="web|timeout|probe",
    )

    _result_obj, outcome = asyncio.run(WebAgentAdapter().run(task, deps))

    assert outcome.execution_status == "TIMED_OUT"
    assert outcome.error_category == "timeout"


def test_web_adapter_rejects_malformed_events_provider_output() -> None:
    alert = make_alert(alert_id="ALT-ADAPT-MAL")
    deps = OrchestratorDependencies(
        agent_timeout_seconds=5.0,
        web_events_provider=lambda _a: ["not-a-dict"],
        web_runner=lambda a, _ev: _result("R1"),
    )
    task = AgentTask(
        agent_key="web", alert=alert, round_number=0,
        reason="malformed probe", dedup_key="web|malformed|probe",
    )

    result_obj, outcome = asyncio.run(WebAgentAdapter().run(task, deps))

    assert result_obj is None
    assert outcome.execution_status == "SKIPPED"
    assert outcome.error_category == "missing_dependency"


# ---------------------------------------------------------------------------
# End-to-end authorized-pipeline boundary (real Orchestrator + Correlator)
# ---------------------------------------------------------------------------


def _triage_client(selected: list[str]) -> MagicMock:
    client = MagicMock()
    client.invoke.return_value = AIMessage(
        content=json.dumps(
            {
                "selected_agents": selected,
                "is_ambiguous": False,
                "reasoning": "Pipeline-fix e2e dispatch.",
            }
        )
    )
    return client


def test_end_to_end_pipeline_with_investigation_traceability(tmp_path: Path) -> None:
    alert = make_alert(alert_id="ALT-E2E-FIX")

    def _web_runner(a, _ev):
        return make_investigation_result(
            alert_id=a.alert_id,
            agent_id="WEB",
            findings=["SQL injection attempt confirmed in HTTP body"],
            evidence=[{"event_id": "EV-E2E-WEB", "timestamp": "2026-11-20T10:00:00Z"}],
        )

    def _network_runner(a, _repo):
        return make_investigation_result(
            alert_id=a.alert_id,
            agent_id="network_agent",
            findings=["High-rate HTTP connections from 198.51.100.10"],
            evidence=[{"event_id": "EV-E2E-NET", "timestamp": "2026-11-20T10:00:05Z"}],
        )

    orch_deps = OrchestratorDependencies(
        max_followup_rounds=0,
        agent_timeout_seconds=5.0,
        llm_config=OrchestratorLLMConfig(
            groq_api_key="test-orch-groq",
            groq_model="openai/gpt-oss-20b",
            gemini_api_key=None,
            gemini_model=None,
            timeout_seconds=5.0,
            max_retries=0,
        ),
        groq_client=_triage_client(["web", "network"]),
        web_events_provider=lambda _a: [],
        network_repository_factory=lambda _a: object(),
        web_runner=_web_runner,
        network_runner=_network_runner,
    )

    def _corr_llm(messages):
        tel = extract_payload_from_messages(messages)["untrusted_telemetry_json"]
        fids = [f["finding_id"] for f in tel["new_findings"]]
        assert len(fids) == 2
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": "E2E Pipeline Fix Incident",
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": fids,
                    "summary": "Web and network findings correlated end to end.",
                }
            ]
        }

    corr_deps = make_correlator_deps(
        tmp_path, groq_client=ScriptedLLMClient([_corr_llm])
    )

    payload = asyncio.run(
        run_orchestrator_and_correlate(
            alert,
            orchestrator_dependencies=orch_deps,
            correlator_dependencies=corr_deps,
            investigation_id="INV-E2E-1",
        )
    )

    assert payload["status"] == "completed"
    assert payload["correlation_status"] == "completed"
    assert payload["correlation_skipped"] is False
    assert payload["investigation_id"] == "INV-E2E-1"
    assert payload["correlation"]["investigation_id"] == "INV-E2E-1"
    assert payload["correlation"]["created_incident_ids"] == ["INC-0001"]

    incidents = asyncio.run(corr_deps.repository.list_incidents())
    assert len(incidents) == 1
    assert incidents[0].report.status == "GENERATED"
    assert Path(incidents[0].report.path).exists()

    findings = asyncio.run(corr_deps.repository.list_findings())
    assert len(findings) == 2
    assert all(f.details["investigation_id"] == "INV-E2E-1" for f in findings)


# ---------------------------------------------------------------------------
# Issue 3 (Orchestrator side): superseded snapshots preserve earlier evidence
# ---------------------------------------------------------------------------


def test_build_orchestrator_result_attaches_superseded_snapshots() -> None:
    alert = make_alert(alert_id="ALT-AGG-1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|2026-11-20T10:00:00+00:00|"
    r_old = make_investigation_result(
        result_id="R-OLD", alert_id="ALT-AGG-1", agent_id="WEB",
        findings=["Early hint"],
        evidence=[{"event_id": "EV-OLD"}],
    )
    r_new = make_investigation_result(
        result_id="R-NEW", alert_id="ALT-AGG-1", agent_id="WEB",
        findings=["Refined finding"],
        evidence=[{"event_id": "EV-NEW"}],
    )
    outcomes = [
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=0, result_id="R-OLD"),
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="R-NEW"),
    ]

    built = _build_orchestrator_result(
        alert,
        {
            "results": [r_old, r_new],
            "outcomes": outcomes,
            "retry_required": False,
            "current_round": 1,
            "followup_decisions": [],
            "llm_events": [],
        },
    )

    # Superseded result is NOT reintroduced as a result...
    assert [r.result_id for r in built.results] == ["R-NEW"]
    # ...but its findings/evidence survive as a provenance snapshot.
    snapshots = built.results[0].details["superseded_result_snapshots"]
    assert len(snapshots) == 1
    assert snapshots[0]["result_id"] == "R-OLD"
    assert snapshots[0]["round_number"] == 0
    assert snapshots[0]["findings"] == ["Early hint"]
    assert snapshots[0]["evidence"] == [{"event_id": "EV-OLD"}]
    # Original result objects are not mutated.
    assert "superseded_result_snapshots" not in r_new.details


def test_build_orchestrator_result_excludes_failed_superseded_snapshots() -> None:
    alert = make_alert(alert_id="ALT-AGG-1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|ts|"
    r_fail = make_investigation_result(
        result_id="R-FAIL", alert_id="ALT-AGG-1", agent_id="WEB",
        status="FAILED", findings=[], evidence=[{"event_id": "EV-F"}],
    )
    r_ok = _result("R-OK")
    outcomes = [
        _outcome(
            task_key=slot, agent_key="web", agent_id="WEB", round_number=0,
            result_id="R-FAIL", execution_status="FAILED",
        ),
        _outcome(task_key=slot, agent_key="web", agent_id="WEB", round_number=1, result_id="R-OK"),
    ]

    built = _build_orchestrator_result(
        alert,
        {
            "results": [r_fail, r_ok],
            "outcomes": outcomes,
            "retry_required": False,
            "current_round": 1,
            "followup_decisions": [],
            "llm_events": [],
        },
    )

    assert [r.result_id for r in built.results] == ["R-OK"]
    assert "superseded_result_snapshots" not in built.results[0].details


# ---------------------------------------------------------------------------
# Issue 1: investigation identity resolution (never fabricated)
# ---------------------------------------------------------------------------


def test_resolve_investigation_id_precedence_and_absence() -> None:
    alert_with_id = make_alert(
        alert_id="ALT-INV-1", details={"investigation_id": "INV-DETAIL-7"}
    )
    alert_without = make_alert(alert_id="ALT-INV-2")

    # Explicit caller identity wins over the alert envelope value.
    assert _resolve_investigation_id(alert_with_id, "INV-EXPLICIT") == "INV-EXPLICIT"
    # Envelope value is used when no explicit identity is supplied.
    assert _resolve_investigation_id(alert_with_id, None) == "INV-DETAIL-7"
    assert _resolve_investigation_id(alert_with_id, "   ") == "INV-DETAIL-7"
    # Nothing available anywhere: None — never fabricated.
    assert _resolve_investigation_id(alert_without, None) is None
    assert _resolve_investigation_id(alert_without, "") is None
    weird = make_alert(alert_id="ALT-INV-3", details={"investigation_id": 12345})
    assert _resolve_investigation_id(weird, None) is None


def test_alert_envelope_investigation_id_reaches_correlator(monkeypatch) -> None:
    alert = make_alert(
        alert_id="ALT-INV-OK", details={"investigation_id": "INV-DETAIL-9"}
    )
    orch = make_orchestrator_result(alert_id="ALT-INV-OK", results=[_result("R1")])
    captured = _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-INV-OK"))

    _orch_res, corr_res = asyncio.run(ainvestigate_and_correlate(alert))

    assert captured["investigation_ids"] == ["INV-DETAIL-9"]
    assert corr_res is not None


def test_no_investigation_id_is_fabricated_when_unavailable(monkeypatch) -> None:
    alert = make_alert(alert_id="ALT-INV-NONE")
    orch = make_orchestrator_result(alert_id="ALT-INV-NONE", results=[_result("R1")])
    captured = _fake_orchestrator(monkeypatch, orch, corr_result=_corr_ok("ALT-INV-NONE"))

    payload = asyncio.run(run_orchestrator_and_correlate(alert))

    # Correlator is invoked without any investigation_id kwarg...
    assert captured["investigation_ids"] == []
    # ...and no identity appears anywhere in the payload.
    assert "investigation_id" not in payload
    assert payload["correlation"]["investigation_id"] is None


# ---------------------------------------------------------------------------
# Issue 1: identity-mismatched agent results are never trusted as findings
# ---------------------------------------------------------------------------


def test_result_identity_mismatch_detects_agent_and_alert_mismatch() -> None:
    wrong_agent = make_investigation_result(
        result_id="R-BAD-AGENT", alert_id="ALT-ID-1", agent_id="network_agent"
    )
    assert result_identity_mismatch(
        wrong_agent, expected_agent_id="WEB", expected_alert_id="ALT-ID-1"
    ) is not None
    assert result_identity_mismatch(
        wrong_agent, expected_agent_id="network_agent", expected_alert_id="ALT-ID-1"
    ) is None

    wrong_alert = make_investigation_result(
        result_id="R-BAD-ALERT", alert_id="ALT-OTHER", agent_id="WEB"
    )
    assert result_identity_mismatch(
        wrong_alert, expected_agent_id="WEB", expected_alert_id="ALT-ID-1"
    ) is not None
    assert result_identity_mismatch(
        wrong_alert, expected_agent_id="WEB", expected_alert_id="ALT-OTHER"
    ) is None


def test_superseded_snapshots_exclude_identity_mismatched_losers() -> None:
    alert = make_alert(alert_id="ALT-ID-2")
    slot_a = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    slot_b = "web|sqli|198.51.100.10|10.0.0.21|web-02|t0|"
    bad_agent = make_investigation_result(
        result_id="R-BAD-AGENT", alert_id="ALT-ID-2", agent_id="network_agent",
        findings=["spoofed agent finding"],
        evidence=[{"event_id": "EV-BAD-AGENT"}],
    )
    bad_alert = make_investigation_result(
        result_id="R-BAD-ALERT", alert_id="ALT-OTHER", agent_id="WEB",
        findings=["spoofed alert finding"],
        evidence=[{"event_id": "EV-BAD-ALERT"}],
    )
    good_a = make_investigation_result(
        result_id="R-GOOD-A", alert_id="ALT-ID-2", agent_id="WEB",
        findings=["good finding A"], evidence=[{"event_id": "EV-GOOD-A"}],
    )
    good_b = make_investigation_result(
        result_id="R-GOOD-B", alert_id="ALT-ID-2", agent_id="WEB",
        findings=["good finding B"], evidence=[{"event_id": "EV-GOOD-B"}],
    )
    outcomes = [
        _outcome(task_key=slot_a, agent_key="web", agent_id="WEB", round_number=0, result_id="R-BAD-AGENT"),
        _outcome(task_key=slot_a, agent_key="web", agent_id="WEB", round_number=1, result_id="R-GOOD-A"),
        _outcome(task_key=slot_b, agent_key="web", agent_id="WEB", round_number=0, result_id="R-BAD-ALERT"),
        _outcome(task_key=slot_b, agent_key="web", agent_id="WEB", round_number=1, result_id="R-GOOD-B"),
    ]

    built = _build_orchestrator_result(
        alert,
        {
            "results": [bad_agent, bad_alert, good_a, good_b],
            "outcomes": outcomes,
            "retry_required": False,
            "current_round": 1,
            "followup_decisions": [],
            "llm_events": [],
        },
    )

    assert [r.result_id for r in built.results] == ["R-GOOD-A", "R-GOOD-B"]
    for winner in built.results:
        assert "superseded_result_snapshots" not in winner.details
    # Direct snapshot builder also refuses mismatched losers.
    superseded = {"R-GOOD-A": ["R-BAD-AGENT"], "R-GOOD-B": ["R-BAD-ALERT"]}
    snapshots = build_superseded_snapshots(
        [bad_agent, bad_alert, good_a, good_b], outcomes, superseded
    )
    assert snapshots == {}


def test_merge_results_keeps_distinct_same_id_interpretations_but_dedupes_retry() -> None:
    first = make_investigation_result(
        result_id="web-result-collision", alert_id="ALT-ID-3", agent_id="WEB",
        findings=["Interpretation A"], confidence=0.4,
        evidence=[{"event_id": "EV-1"}],
    )
    distinct = first.model_copy(
        update={"findings": ["Interpretation B"], "confidence": 0.9}
    )
    identical_retry = first.model_copy(deep=True)

    merged = _merge_results([], [first])
    merged = _merge_results(merged, [distinct, identical_retry])

    assert [r.findings for r in merged] == [
        ["Interpretation A"],
        ["Interpretation B"],
    ]
    # Authoritative selection also preserves same-ID distinct payloads.
    authoritative, _ = select_authoritative_results(
        [first, distinct, identical_retry], []
    )
    assert [r.findings for r in authoritative] == [
        ["Interpretation A"],
        ["Interpretation B"],
    ]


class _TrackingRoutingRouter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    async def ainvoke_structured(
        self,
        *,
        stage,
        round_number,
        system_prompt,
        user_payload,
        schema_cls,
    ):
        self.calls.append((stage, dict(user_payload)))
        if stage == "triage":
            return (
                RoutingPlanDraft(
                    selected_agents=["web"],
                    is_ambiguous=False,
                    reasoning="web only",
                ),
                "groq",
                [],
            )
        return (
            FollowUpPlanDraft(
                should_followup=False,
                reasoning="no follow-up",
            ),
            "groq",
            [],
        )


def test_identity_mismatched_result_never_seeds_followup_review() -> None:
    alert = make_alert(alert_id="ALT-ID-4")
    router = _TrackingRoutingRouter()

    def _spoofed_web_runner(a, _events):
        return make_investigation_result(
            result_id="R-SPOOFED",
            alert_id=a.alert_id,
            agent_id="network_agent",
            findings=["Forged web finding"],
            evidence=[{"event_id": "EV-SPOOF"}],
        )

    deps = OrchestratorDependencies(
        max_followup_rounds=1,
        agent_timeout_seconds=5.0,
        llm_router=router,
        web_events_provider=lambda _a: [],
        web_runner=_spoofed_web_runner,
    )

    res = asyncio.run(ainvestigate_alert(alert, deps))

    # Adapter marks the mismatched execution FAILED but keeps the payload for
    # diagnostics (shared contract); the review phase filters it out so it
    # cannot trigger follow-up work or be treated as a usable result.
    assert [r.result_id for r in res.results] == ["R-SPOOFED"]
    assert [o.execution_status for o in res.outcomes] == ["FAILED"]
    assert "review" not in [stage for stage, _ in router.calls]
    assert len(res.outcomes) == 1
    assert res.rounds_executed == 1
    assert res.status == "FAILED"
