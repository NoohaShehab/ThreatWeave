"""Regression tests for final audit Issues A-D (findings/provenance/idempotency)."""
from __future__ import annotations

import asyncio
from pathlib import Path

from app.modules.correlation import correlate_orchestrator_output
from app.modules.correlation.schemas.findings import CorrelatorInput
from app.modules.correlation.services.extraction_service import (
    compute_orchestrator_idempotency_key,
    extract_normalized_findings,
)
from app.modules.correlation.tests.helpers import (
    ScriptedLLMClient,
    extract_payload_from_messages,
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)
from app.modules.orchestration.models import AgentExecutionRecord


def _outcome(
    *,
    task_key: str,
    agent_key: str,
    agent_id: str,
    round_number: int,
    result_id: str | None,
    execution_status: str = "COMPLETED",
    source_result_id: str | None = None,
) -> AgentExecutionRecord:
    return AgentExecutionRecord(
        task_key=task_key,
        agent_id=agent_id,
        agent_key=agent_key,  # type: ignore[arg-type]
        round_number=round_number,
        execution_status=execution_status,  # type: ignore[arg-type]
        result_id=result_id,
        source_result_id=source_result_id,
    )


def _create_incident_llm(title: str):
    def _llm(messages):
        payload = extract_payload_from_messages(messages)
        fid = payload["untrusted_telemetry_json"]["new_findings"][0]["finding_id"]
        return {
            "incident_decisions": [
                {
                    "action": "create_new",
                    "title": title,
                    "severity": "HIGH",
                    "confidence": 0.9,
                    "assigned_finding_ids": [fid],
                    "summary": "Regression incident.",
                }
            ]
        }

    return _llm


def test_distinct_findings_with_identical_evidence_ids_both_survive() -> None:
    alert = make_alert(alert_id="ALT-FINAL-A1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    evidence = [{"event_id": "EV-IDENTICAL", "timestamp": "2026-11-20T10:00:00Z"}]
    old = make_investigation_result(
        result_id="R-OLD-A1",
        alert_id="ALT-FINAL-A1",
        agent_id="WEB",
        status="INCONCLUSIVE",
        findings=["Benign scanner probe"],
        evidence=evidence,
    )
    new = make_investigation_result(
        result_id="R-NEW-A1",
        alert_id="ALT-FINAL-A1",
        agent_id="WEB",
        findings=["Confirmed SQL injection"],
        evidence=evidence,
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-A1",
        results=[old, new],
        outcomes=[
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=0, result_id="R-OLD-A1",
            ),
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=1, result_id="R-NEW-A1",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert [f.findings for f in findings] == [
        ["Confirmed SQL injection"],
        ["Benign scanner probe"],
    ]
    assert findings[0].finding_id != findings[1].finding_id
    assert [ref.evidence_id for ref in findings[0].evidence_refs] == [
        "EV-IDENTICAL"
    ]
    assert [ref.evidence_id for ref in findings[1].evidence_refs] == [
        "EV-IDENTICAL"
    ]


def test_repeated_same_finding_across_rounds_dedupes_evidence_and_keeps_origins() -> None:
    alert = make_alert(alert_id="ALT-FINAL-B1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    old = make_investigation_result(
        result_id="R-ROUND-0",
        alert_id="ALT-FINAL-B1",
        agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[
            {"event_id": "EV-1", "timestamp": "2026-11-20T10:00:00Z"},
        ],
    )
    new = make_investigation_result(
        result_id="R-ROUND-1",
        alert_id="ALT-FINAL-B1",
        agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[
            {"event_id": "EV-1", "timestamp": "2026-11-20T10:00:00Z"},
            {"event_id": "EV-2", "timestamp": "2026-11-20T10:01:00Z"},
        ],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-B1",
        results=[old, new],
        outcomes=[
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=0, result_id="R-ROUND-0",
            ),
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=1, result_id="R-ROUND-1",
                source_result_id="R-PARENT",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    finding = findings[0]
    ref_ids = [ref.evidence_id for ref in finding.evidence_refs]
    assert sorted(ref_ids) == ["EV-1", "EV-2"]
    assert len(ref_ids) == len(set(ref_ids))
    ev1_origins = finding.details["evidence_provenance"]["EV-1"]
    assert {origin["result_id"] for origin in ev1_origins} == {
        "R-ROUND-0",
        "R-ROUND-1",
    }
    assert {origin["orchestrator_round"] for origin in ev1_origins} == {0, 1}
    assert all(origin["agent_id"] == "WEB" for origin in ev1_origins)
    assert any(
        origin.get("source_result_id") == "R-PARENT"
        for origin in ev1_origins
    )
    provenance_result_ids = {
        entry["result_id"]
        for entry in finding.details["merged_result_provenance"]
    }
    assert provenance_result_ids == {"R-ROUND-0", "R-ROUND-1"}


def test_repeated_evidence_retains_original_result_and_round_attribution() -> None:
    alert = make_alert(alert_id="ALT-FINAL-B2")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    old = make_investigation_result(
        result_id="R-ORIGIN-ATTRIB",
        alert_id="ALT-FINAL-B2",
        agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[
            {"event_id": "EV-REPEAT", "timestamp": "2026-11-20T10:00:00Z"},
        ],
    )
    new = make_investigation_result(
        result_id="R-LATER-ATTRIB",
        alert_id="ALT-FINAL-B2",
        agent_id="WEB",
        findings=["Confirmed SQLi"],
        evidence=[
            {"event_id": "EV-REPEAT", "timestamp": "2026-11-20T10:00:00Z"},
        ],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-B2",
        results=[old, new],
        outcomes=[
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=0, result_id="R-ORIGIN-ATTRIB",
                source_result_id="R-UPSTREAM-ORIGINAL",
            ),
            _outcome(
                task_key=slot, agent_key="web", agent_id="WEB",
                round_number=1, result_id="R-LATER-ATTRIB",
                source_result_id="R-UPSTREAM-LATER",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    ref = findings[0].evidence_refs[0]
    # Original evidence attribution is never overwritten by the later round.
    assert ref.evidence_id == "EV-REPEAT"
    assert ref.result_id == "R-ORIGIN-ATTRIB"
    assert ref.orchestrator_round == 0
    assert ref.source_result_id == "R-UPSTREAM-ORIGINAL"
    origins = findings[0].details["evidence_provenance"]["EV-REPEAT"]
    assert {
        (
            origin["result_id"],
            origin["source_result_id"],
            origin["orchestrator_round"],
        )
        for origin in origins
    } == {
        ("R-ORIGIN-ATTRIB", "R-UPSTREAM-ORIGINAL", 0),
        ("R-LATER-ATTRIB", "R-UPSTREAM-LATER", 1),
    }


def test_same_investigation_id_replay_is_consistent_and_duplicate_free(
    tmp_path: Path,
) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-D1",
        results=[
            make_investigation_result(
                result_id="R-D1",
                alert_id="ALT-FINAL-D1",
                agent_id="WEB",
                findings=["Confirmed SQLi"],
                evidence=[
                    {"event_id": "EV-D1", "timestamp": "2026-11-20T10:00:00Z"}
                ],
            )
        ],
    )
    llm = ScriptedLLMClient([_create_incident_llm("Investigation Association")])
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-FINAL-D1")

    first = correlate_orchestrator_output(
        orch, deps, alert=alert, investigation_id="INV-FINAL-ONE"
    )
    second = correlate_orchestrator_output(
        orch, deps, alert=alert, investigation_id="INV-FINAL-ONE"
    )

    assert first.status == "COMPLETED"
    assert second.status == "IDEMPOTENT_REPLAY"
    assert first.investigation_id == second.investigation_id == "INV-FINAL-ONE"

    key = compute_orchestrator_idempotency_key(orch, "INV-FINAL-ONE")
    stored = asyncio.run(deps.repository.get_correlation_run(key))
    assert stored is not None
    assert stored.investigation_id == "INV-FINAL-ONE"
    assert stored.correlation_run_id == first.correlation_run_id
    assert second.correlation_run_id == stored.correlation_run_id
    assert len(llm.calls) == 1
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    assert len(asyncio.run(deps.repository.list_findings())) == 1


def test_different_investigation_ids_preserve_both_run_associations(
    tmp_path: Path,
) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-D1B",
        results=[
            make_investigation_result(
                result_id="R-D1B",
                alert_id="ALT-FINAL-D1B",
                agent_id="WEB",
                findings=["Confirmed SQLi"],
                evidence=[
                    {"event_id": "EV-D1B", "timestamp": "2026-11-20T10:00:00Z"}
                ],
            )
        ],
    )
    llm = ScriptedLLMClient(
        [
            _create_incident_llm("Investigation One"),
            _create_incident_llm("Investigation Two"),
        ]
    )
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-FINAL-D1B")

    first = correlate_orchestrator_output(
        orch, deps, alert=alert, investigation_id="INV-FINAL-ONE"
    )
    second = correlate_orchestrator_output(
        orch, deps, alert=alert, investigation_id="INV-FINAL-TWO"
    )

    assert first.status == "COMPLETED"
    assert second.status == "COMPLETED"
    assert first.investigation_id == "INV-FINAL-ONE"
    assert second.investigation_id == "INV-FINAL-TWO"

    key_one = compute_orchestrator_idempotency_key(orch, "INV-FINAL-ONE")
    key_two = compute_orchestrator_idempotency_key(orch, "INV-FINAL-TWO")
    assert key_one != key_two
    stored_one = asyncio.run(deps.repository.get_correlation_run(key_one))
    stored_two = asyncio.run(deps.repository.get_correlation_run(key_two))
    assert stored_one is not None and stored_two is not None
    assert stored_one.investigation_id == "INV-FINAL-ONE"
    assert stored_two.investigation_id == "INV-FINAL-TWO"
    assert stored_one.correlation_run_id == first.correlation_run_id
    assert stored_two.correlation_run_id == second.correlation_run_id
    # Neither association overwrote the other; findings/incidents stay
    # content-idempotent (no duplicates) while provenance keeps both origins.
    stored_findings = asyncio.run(deps.repository.list_findings())
    assert len(stored_findings) == 1
    assert stored_findings[0].details["investigation_id"] == "INV-FINAL-TWO"
    provenance_invs = {
        entry.get("investigation_id")
        for entry in stored_findings[0].details.get(
            "merged_result_provenance", []
        )
    }
    assert {"INV-FINAL-ONE", "INV-FINAL-TWO"} <= provenance_invs
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
    assert len(llm.calls) == 2


def test_superseded_rounds_with_same_finding_retain_every_evidence_occurrence(
    tmp_path: Path,
) -> None:
    alert = make_alert(alert_id="ALT-FINAL-F1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    round0 = make_investigation_result(
        result_id="R-F1-0",
        alert_id="ALT-FINAL-F1",
        agent_id="WEB",
        findings=["Finding A"],
        evidence=[
            {"event_id": "EV-OLD-0", "timestamp": "2026-11-20T10:00:00Z"}
        ],
    )
    round1 = make_investigation_result(
        result_id="R-F1-1",
        alert_id="ALT-FINAL-F1",
        agent_id="WEB",
        findings=["Finding A"],
        evidence=[
            {"event_id": "EV-OLD-1", "timestamp": "2026-11-20T10:01:00Z"}
        ],
    )
    round2 = make_investigation_result(
        result_id="R-F1-2",
        alert_id="ALT-FINAL-F1",
        agent_id="WEB",
        findings=["Finding B"],
        evidence=[
            {"event_id": "EV-NEW-2", "timestamp": "2026-11-20T10:02:00Z"}
        ],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F1",
        results=[round0, round1, round2],
        outcomes=[
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-F1-0",
                source_result_id="R-SRC-0",
            ),
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=1,
                result_id="R-F1-1",
                source_result_id="R-SRC-1",
            ),
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=2,
                result_id="R-F1-2",
                source_result_id="R-SRC-2",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )
    by_text = {tuple(f.findings): f for f in findings}
    assert set(by_text) == {("Finding B",), ("Finding A",)}
    finding_a = by_text[("Finding A",)]
    finding_b = by_text[("Finding B",)]
    assert sorted(ref.evidence_id for ref in finding_a.evidence_refs) == [
        "EV-OLD-0",
        "EV-OLD-1",
    ]
    assert [ref.evidence_id for ref in finding_b.evidence_refs] == ["EV-NEW-2"]
    origins_a = finding_a.details["evidence_provenance"]
    assert {
        (
            origin["result_id"],
            origin["source_result_id"],
            origin["orchestrator_round"],
            origin["agent_id"],
        )
        for origin in origins_a["EV-OLD-0"]
    } == {("R-F1-0", "R-SRC-0", 0, "WEB")}
    assert {
        (
            origin["result_id"],
            origin["source_result_id"],
            origin["orchestrator_round"],
            origin["agent_id"],
        )
        for origin in origins_a["EV-OLD-1"]
    } == {("R-F1-1", "R-SRC-1", 1, "WEB")}
    # Old evidence is not attributed to the latest authoritative result.
    assert finding_b.details["orchestrator_round"] == 2
    winner_provenance = finding_b.details.get("evidence_provenance", {})
    assert "EV-OLD-0" not in winner_provenance
    assert "EV-OLD-1" not in winner_provenance

    # Repository persistence keeps both historical evidence occurrences and
    # their provenance on the retained finding.
    repo = make_correlator_deps(tmp_path).repository
    for finding in findings:
        asyncio.run(repo.save_finding(finding))
    stored = asyncio.run(repo.list_findings())
    stored_a = next(f for f in stored if f.findings == ["Finding A"])
    assert sorted(ref.evidence_id for ref in stored_a.evidence_refs) == [
        "EV-OLD-0",
        "EV-OLD-1",
    ]
    stored_origins = stored_a.details["evidence_provenance"]
    assert {
        (origin["result_id"], origin["orchestrator_round"])
        for origin in stored_origins["EV-OLD-0"]
    } == {("R-F1-0", 0)}
    assert {
        (origin["result_id"], origin["orchestrator_round"])
        for origin in stored_origins["EV-OLD-1"]
    } == {("R-F1-1", 1)}


def test_more_than_two_superseded_occurrences_are_all_retained() -> None:
    alert = make_alert(alert_id="ALT-FINAL-F1B")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    superseded = [
        make_investigation_result(
            result_id=f"R-F1B-{round_number}",
            alert_id="ALT-FINAL-F1B",
            agent_id="WEB",
            findings=["Repeated finding"],
            evidence=[
                {
                    "event_id": f"EV-F1B-{round_number}",
                    "timestamp": f"2026-11-20T10:0{round_number}:00Z",
                }
            ],
        )
        for round_number in range(3)
    ]
    winner = make_investigation_result(
        result_id="R-F1B-WIN",
        alert_id="ALT-FINAL-F1B",
        agent_id="WEB",
        findings=["Authoritative finding"],
        evidence=[{"event_id": "EV-F1B-WIN"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F1B",
        results=[*superseded, winner],
        outcomes=[
            *[
                _outcome(
                    task_key=slot,
                    agent_key="web",
                    agent_id="WEB",
                    round_number=round_number,
                    result_id=f"R-F1B-{round_number}",
                )
                for round_number in range(3)
            ],
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=3,
                result_id="R-F1B-WIN",
            ),
        ],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )
    repeated = next(f for f in findings if f.findings == ["Repeated finding"])
    assert sorted(ref.evidence_id for ref in repeated.evidence_refs) == [
        "EV-F1B-0",
        "EV-F1B-1",
        "EV-F1B-2",
    ]
    assert {
        origin["orchestrator_round"]
        for ref in repeated.evidence_refs
        for origin in repeated.details["evidence_provenance"][ref.evidence_id]
    } == {0, 1, 2}


def test_same_result_id_same_task_round_ambiguity_is_not_latest_wins() -> None:
    alert = make_alert(alert_id="ALT-FINAL-F2")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    round0 = make_investigation_result(
        result_id="R-SAME-ROUND",
        alert_id="ALT-FINAL-F2",
        agent_id="WEB",
        findings=["Round zero finding"],
        evidence=[{"event_id": "EV-SAME-ROUND-0"}],
    )
    round1 = make_investigation_result(
        result_id="R-SAME-ROUND",
        alert_id="ALT-FINAL-F2",
        agent_id="WEB",
        findings=["Round one finding"],
        evidence=[{"event_id": "EV-SAME-ROUND-1"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F2",
        results=[round0, round1],
        outcomes=[
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-SAME-ROUND",
            ),
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=1,
                result_id="R-SAME-ROUND",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    by_text = {tuple(f.findings): f for f in findings}
    assert set(by_text) == {
        ("Round zero finding",),
        ("Round one finding",),
    }
    assert [
        ref.evidence_id
        for ref in by_text[("Round zero finding",)].evidence_refs
    ] == ["EV-SAME-ROUND-0"]
    assert [
        ref.evidence_id
        for ref in by_text[("Round one finding",)].evidence_refs
    ] == ["EV-SAME-ROUND-1"]
    assert all("orchestrator_round" not in f.details for f in findings)
    assert all(
        ref.orchestrator_round is None
        for f in findings
        for ref in f.evidence_refs
    )
    assert any(
        "R-SAME-ROUND" in warning
        and "ambiguous outcome mapping" in warning
        and "different rounds" in warning
        for warning in ctx.validation_warnings
    )


def test_unique_result_ids_across_rounds_still_map_correctly() -> None:
    alert = make_alert(alert_id="ALT-FINAL-F2B")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    round0 = make_investigation_result(
        result_id="R-UNIQUE-0",
        alert_id="ALT-FINAL-F2B",
        agent_id="WEB",
        findings=["Unique round zero"],
        evidence=[{"event_id": "EV-UNIQUE-0"}],
    )
    round1 = make_investigation_result(
        result_id="R-UNIQUE-1",
        alert_id="ALT-FINAL-F2B",
        agent_id="WEB",
        findings=["Unique round one"],
        evidence=[{"event_id": "EV-UNIQUE-1"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F2B",
        results=[round0, round1],
        outcomes=[
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-UNIQUE-0",
            ),
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=1,
                result_id="R-UNIQUE-1",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )
    by_text = {tuple(f.findings): f for f in findings}
    assert by_text[("Unique round zero",)].details["orchestrator_round"] == 0
    assert by_text[("Unique round one",)].details["orchestrator_round"] == 1
    assert by_text[("Unique round zero",)].evidence_refs[0].orchestrator_round == 0
    assert by_text[("Unique round one",)].evidence_refs[0].orchestrator_round == 1
    assert not any(
        "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )


def test_same_result_id_different_agents_tasks_maps_unambiguously() -> None:
    alert = make_alert(alert_id="ALT-FINAL-F2C")
    web_slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    network_slot = "network|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    web_result = make_investigation_result(
        result_id="R-SHARED-AGENTS",
        alert_id="ALT-FINAL-F2C",
        agent_id="WEB",
        findings=["Web finding"],
        evidence=[{"event_id": "EV-WEB-AGENT"}],
    )
    network_result = make_investigation_result(
        result_id="R-SHARED-AGENTS",
        alert_id="ALT-FINAL-F2C",
        agent_id="network_agent",
        findings=["Network finding"],
        evidence=[{"event_id": "EV-NET-AGENT"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F2C",
        results=[web_result, network_result],
        outcomes=[
            _outcome(
                task_key=network_slot,
                agent_key="network",
                agent_id="network_agent",
                round_number=1,
                result_id="R-SHARED-AGENTS",
            ),
            _outcome(
                task_key=web_slot,
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-SHARED-AGENTS",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )
    by_agent = {f.agent_id: f for f in findings}
    assert set(by_agent) == {"WEB", "network_agent"}
    assert by_agent["WEB"].details["orchestrator_round"] == 0
    assert by_agent["network_agent"].details["orchestrator_round"] == 1
    assert by_agent["WEB"].evidence_refs[0].orchestrator_round == 0
    assert by_agent["network_agent"].evidence_refs[0].orchestrator_round == 1
    assert not any(
        "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )


def test_declared_round_resolves_same_task_ambiguity() -> None:
    alert = make_alert(alert_id="ALT-FINAL-F2D")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    round0 = make_investigation_result(
        result_id="R-DECLARED",
        alert_id="ALT-FINAL-F2D",
        agent_id="WEB",
        findings=["Declared round zero"],
        evidence=[{"event_id": "EV-DECLARED-0"}],
        details={"orchestrator_round": 0},
    )
    round1 = make_investigation_result(
        result_id="R-DECLARED",
        alert_id="ALT-FINAL-F2D",
        agent_id="WEB",
        findings=["Declared round one"],
        evidence=[{"event_id": "EV-DECLARED-1"}],
        details={"orchestrator_round": 1},
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F2D",
        results=[round0, round1],
        outcomes=[
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-DECLARED",
            ),
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=1,
                result_id="R-DECLARED",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )
    by_text = {tuple(f.findings): f for f in findings}
    assert by_text[("Declared round zero",)].details["orchestrator_round"] == 0
    assert by_text[("Declared round one",)].details["orchestrator_round"] == 1
    assert not any(
        "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )


def test_identical_payload_same_result_id_retry_uses_latest_round() -> None:
    """A single byte-identical payload across retry outcomes keeps the valid
    deterministic latest-round attribution; only *distinct* same-ID payloads
    are quarantined."""
    alert = make_alert(alert_id="ALT-FINAL-F2E")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    result = make_investigation_result(
        result_id="R-IDENTICAL-RETRY",
        alert_id="ALT-FINAL-F2E",
        agent_id="WEB",
        findings=["Stable repeated payload"],
        evidence=[{"event_id": "EV-IDENTICAL-RETRY"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-F2E",
        results=[result],
        outcomes=[
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-IDENTICAL-RETRY",
            ),
            _outcome(
                task_key=slot,
                agent_key="web",
                agent_id="WEB",
                round_number=1,
                result_id="R-IDENTICAL-RETRY",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    assert findings[0].findings == ["Stable repeated payload"]
    assert findings[0].details["orchestrator_round"] == 1
    assert findings[0].evidence_refs[0].orchestrator_round == 1
    assert not any(
        "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )


def test_no_investigation_id_is_never_fabricated_and_replay_stays_consistent(
    tmp_path: Path,
) -> None:
    orch = make_orchestrator_result(
        alert_id="ALT-FINAL-D2",
        results=[
            make_investigation_result(
                result_id="R-D2",
                alert_id="ALT-FINAL-D2",
                agent_id="WEB",
                findings=["Confirmed SQLi"],
                evidence=[
                    {"event_id": "EV-D2", "timestamp": "2026-11-20T10:00:00Z"}
                ],
            )
        ],
    )
    llm = ScriptedLLMClient([_create_incident_llm("No Investigation ID")])
    deps = make_correlator_deps(tmp_path, groq_client=llm)
    alert = make_alert(alert_id="ALT-FINAL-D2")

    first = correlate_orchestrator_output(orch, deps, alert=alert)
    second = correlate_orchestrator_output(orch, deps, alert=alert)

    assert first.status == "COMPLETED"
    assert first.investigation_id is None
    assert second.status == "IDEMPOTENT_REPLAY"
    assert second.investigation_id is None
    key = compute_orchestrator_idempotency_key(orch)
    stored = asyncio.run(deps.repository.get_correlation_run(key))
    assert stored is not None
    assert stored.investigation_id is None
    assert second.correlation_run_id == stored.correlation_run_id
    findings = asyncio.run(deps.repository.list_findings())
    assert len(findings) == 1
    assert "investigation_id" not in findings[0].details
    assert len(llm.calls) == 1
    assert len(asyncio.run(deps.repository.list_incidents())) == 1
