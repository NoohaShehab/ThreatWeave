"""Regression tests for final audit Issue C (composite result identity/snapshots)."""
from __future__ import annotations

from app.modules.correlation.tests.helpers import (
    make_alert,
    make_investigation_result,
)
from app.modules.orchestration.graph import _build_orchestrator_result
from app.modules.orchestration.models import (
    AgentExecutionRecord,
    build_superseded_snapshots,
    match_results_to_outcomes,
    select_authoritative_results,
    select_authoritative_results_detailed,
)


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


def test_duplicate_result_ids_distinct_outcomes_are_matched_not_overwritten() -> None:
    alert = make_alert(alert_id="ALT-FINAL-C1")
    web_slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    net_slot = "network|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    web_result = make_investigation_result(
        result_id="R-SHARED",
        alert_id="ALT-FINAL-C1",
        agent_id="WEB",
        findings=["Web interpretation"],
        evidence=[{"event_id": "EV-WEB"}],
    )
    network_result = make_investigation_result(
        result_id="R-SHARED",
        alert_id="ALT-FINAL-C1",
        agent_id="network_agent",
        findings=["Network interpretation"],
        evidence=[{"event_id": "EV-NET"}],
    )
    outcomes = [
        _outcome(
            task_key=web_slot, agent_key="web", agent_id="WEB",
            round_number=0, result_id="R-SHARED",
        ),
        _outcome(
            task_key=net_slot, agent_key="network", agent_id="network_agent",
            round_number=0, result_id="R-SHARED",
        ),
    ]

    authoritative, _superseded = select_authoritative_results(
        [web_result, network_result], outcomes
    )
    assert [r.findings for r in authoritative] == [
        ["Web interpretation"],
        ["Network interpretation"],
    ]

    matches, diagnostics = match_results_to_outcomes(
        [web_result, network_result], outcomes
    )
    assert diagnostics == {}
    assert matches[0][0] == 0
    assert matches[1][0] == 1

    # Genuinely ambiguous duplicates (same ID + same agent, distinct slots,
    # no round/lineage discriminator) are quarantined and both preserved,
    # never resolved by silently picking first/last.
    ambiguous_a = web_result.model_copy(update={"findings": ["Slot A"]})
    ambiguous_b = web_result.model_copy(update={"findings": ["Slot B"]})
    ambiguous_outcomes = [
        _outcome(
            task_key=web_slot, agent_key="web", agent_id="WEB",
            round_number=0, result_id="R-AMBIG",
        ),
        _outcome(
            task_key=net_slot, agent_key="web", agent_id="WEB",
            round_number=0, result_id="R-AMBIG",
        ),
    ]
    ambiguous_results = [
        ambiguous_a.model_copy(update={"result_id": "R-AMBIG"}),
        ambiguous_b.model_copy(update={"result_id": "R-AMBIG"}),
    ]
    amb_matches, amb_diags = match_results_to_outcomes(
        ambiguous_results, ambiguous_outcomes
    )
    assert amb_matches == {}
    assert len(amb_diags) == 2
    amb_authoritative, amb_superseded = select_authoritative_results(
        ambiguous_results, ambiguous_outcomes
    )
    assert [r.findings for r in amb_authoritative] == [["Slot A"], ["Slot B"]]
    assert amb_superseded == {}


def test_snapshot_matching_handles_duplicate_winner_result_ids_safely() -> None:
    alert = make_alert(alert_id="ALT-FINAL-C2")
    web_slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    net_slot = "network|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    web_old = make_investigation_result(
        result_id="R-WEB-OLD", alert_id="ALT-FINAL-C2", agent_id="WEB",
        findings=["Web old"], evidence=[{"event_id": "EV-WEB-OLD"}],
    )
    web_new = make_investigation_result(
        result_id="R-DUP", alert_id="ALT-FINAL-C2", agent_id="WEB",
        findings=["Web new"], evidence=[{"event_id": "EV-WEB-NEW"}],
    )
    net_old = make_investigation_result(
        result_id="R-NET-OLD", alert_id="ALT-FINAL-C2", agent_id="network_agent",
        findings=["Network old"], evidence=[{"event_id": "EV-NET-OLD"}],
    )
    net_new = make_investigation_result(
        result_id="R-DUP", alert_id="ALT-FINAL-C2", agent_id="network_agent",
        findings=["Network new"], evidence=[{"event_id": "EV-NET-NEW"}],
    )
    all_results = [web_old, web_new, net_old, net_new]
    outcomes = [
        _outcome(
            task_key=web_slot, agent_key="web", agent_id="WEB",
            round_number=0, result_id="R-WEB-OLD",
        ),
        _outcome(
            task_key=web_slot, agent_key="web", agent_id="WEB",
            round_number=1, result_id="R-DUP",
        ),
        _outcome(
            task_key=net_slot, agent_key="network", agent_id="network_agent",
            round_number=0, result_id="R-NET-OLD",
        ),
        _outcome(
            task_key=net_slot, agent_key="network", agent_id="network_agent",
            round_number=1, result_id="R-DUP",
        ),
    ]

    built = _build_orchestrator_result(
        alert,
        {
            "results": all_results,
            "outcomes": outcomes,
            "retry_required": False,
            "current_round": 1,
            "followup_decisions": [],
            "llm_events": [],
        },
    )
    assert len(built.results) == 2
    assert all(r.result_id == "R-DUP" for r in built.results)
    by_findings = {tuple(r.findings): r for r in built.results}
    web_win = by_findings[("Web new",)]
    net_win = by_findings[("Network new",)]
    assert [
        snap["result_id"]
        for snap in web_win.details["superseded_result_snapshots"]
    ] == ["R-WEB-OLD"]
    assert [
        snap["result_id"]
        for snap in net_win.details["superseded_result_snapshots"]
    ] == ["R-NET-OLD"]

    # Public selection/snapshot helpers also keep duplicate-ID winners apart.
    authoritative, superseded = select_authoritative_results(
        all_results, outcomes
    )
    assert [r.findings for r in authoritative] == [
        ["Web new"],
        ["Network new"],
    ]
    selection = select_authoritative_results_detailed(all_results, outcomes)
    assert len(selection.authoritative_indices) == 2
    snapshots = build_superseded_snapshots(all_results, outcomes, superseded)
    snapshot_sets = sorted(
        tuple(snap["result_id"] for snap in snaps)
        for snaps in snapshots.values()
    )
    assert snapshot_sets == [("R-NET-OLD",), ("R-WEB-OLD",)]
    for snaps in snapshots.values():
        assert len(snaps) == 1


def test_authoritative_selection_and_followup_lineage_policy_intact() -> None:
    root_slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    follow_slot = "web|sqli|198.51.100.10|10.0.0.21|web-02|t1|"
    root = make_investigation_result(
        result_id="R-ROOT", alert_id="ALT-FINAL-C3", agent_id="WEB",
        findings=["Root finding"], evidence=[{"event_id": "EV-ROOT"}],
    )
    follow = make_investigation_result(
        result_id="R-FOLLOW", alert_id="ALT-FINAL-C3", agent_id="WEB",
        findings=["Follow-up finding"], evidence=[{"event_id": "EV-FOLLOW"}],
        details={
            "source_result_id": "R-ROOT",
            "followup_from_result_id": "R-ROOT",
            "followup_round": 1,
        },
    )
    failed_follow = make_investigation_result(
        result_id="R-FOLLOW-FAIL", alert_id="ALT-FINAL-C3", agent_id="WEB",
        status="FAILED", findings=[], evidence=[],
    )
    outcomes = [
        _outcome(
            task_key=root_slot, agent_key="web", agent_id="WEB",
            round_number=0, result_id="R-ROOT",
        ),
        _outcome(
            task_key=follow_slot, agent_key="web", agent_id="WEB",
            round_number=1, result_id="R-FOLLOW",
            source_result_id="R-ROOT",
        ),
        _outcome(
            task_key=follow_slot, agent_key="web", agent_id="WEB",
            round_number=2, result_id="R-FOLLOW-FAIL",
            execution_status="FAILED", source_result_id="R-FOLLOW",
        ),
    ]

    authoritative, superseded = select_authoritative_results(
        [root, follow, failed_follow], outcomes
    )
    assert [r.result_id for r in authoritative] == ["R-ROOT", "R-FOLLOW"]
    # A failed follow-up retry does not erase the completed follow-up result.
    assert superseded == {"R-FOLLOW": ["R-FOLLOW-FAIL"]}

    # Follow-up lineage disambiguates duplicate result IDs across outcomes.
    lineage_outcomes = [
        _outcome(
            task_key=root_slot, agent_key="web", agent_id="WEB",
            round_number=0, result_id="R-LINEAGE", source_result_id="R-A",
        ),
        _outcome(
            task_key=follow_slot, agent_key="web", agent_id="WEB",
            round_number=1, result_id="R-LINEAGE", source_result_id="R-B",
        ),
    ]
    lineage_result = follow.model_copy(
        update={
            "result_id": "R-LINEAGE",
            "details": {
                "source_result_id": "R-B",
                "followup_from_result_id": "R-B",
            },
        }
    )
    matches, diagnostics = match_results_to_outcomes(
        [lineage_result], lineage_outcomes
    )
    assert diagnostics == {}
    assert matches[0][0] == 1
    assert matches[0][1].source_result_id == "R-B"
