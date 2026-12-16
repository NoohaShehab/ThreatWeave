"""Regression tests for the post-review data-integrity fixes.

Covers:
1. Loss-aware finding resave merge (no data loss, deterministic/bounded).
2. FAILED/non-usable agent results never become authoritative findings.
3. Volatile follow-up lineage IDs excluded from idempotency fingerprints while
   provenance remains persisted.
4. Unambiguous result-to-outcome matching with quarantine for truly ambiguous
   provenance.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from app.modules.correlation.repositories.base import merge_finding_resave
from app.modules.correlation.repositories.postgres_repository import (
    PostgresFindingsRepository,
)
from app.modules.correlation.schemas.findings import (
    CorrelatorInput,
    EntitySummary,
    EvidenceReference,
    NormalizedFinding,
)
from app.modules.correlation.services.extraction_service import (
    compute_orchestrator_idempotency_key,
    extract_normalized_findings,
)
from app.modules.correlation.tests.helpers import (
    make_alert,
    make_correlator_deps,
    make_investigation_result,
    make_orchestrator_result,
)
from app.modules.correlation.tests.test_postgres_repository import (
    FakeConnection,
    FakePool,
)
from app.modules.orchestration.models import AgentExecutionRecord


def _outcome(
    *,
    task_key: str = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
    agent_key: str = "web",
    agent_id: str = "WEB",
    round_number: int = 0,
    result_id: str | None = None,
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


# ---------------------------------------------------------------------------
# Issue 1: merge_finding_resave must not lose data
# ---------------------------------------------------------------------------


def _rich_finding() -> NormalizedFinding:
    ts = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
    return NormalizedFinding(
        finding_id="FND-RESAVE-LOSS",
        alert_id="ALT-LOSS-1",
        result_id="R-OLD",
        agent_id="WEB",
        agent_key="web",
        orchestrator_status="COMPLETED",
        result_status="COMPLETED",
        alert_type="SQL_INJECTION",
        rule_id="RULE-1",
        rule_type="SQLI",
        severity="HIGH",
        event_time=ts,
        event_time_source="alert",
        ingestion_time=ts,
        clock_skew_note="old note",
        findings=["Finding A"],
        evidence_refs=[
            EvidenceReference(
                evidence_id="EV-1",
                agent_id="WEB",
                alert_id="ALT-LOSS-1",
                result_id="R-OLD",
                summary="old evidence",
            )
        ],
        entities=EntitySummary(
            source_ips=["198.51.100.10"],
            hosts=["web-01"],
            ports=[80],
        ),
        confidence=0.9,
        agent_recommended_actions=["Action A"],
        missing_evidence=["missing A"],
        limitations=["limitation A"],
        details={
            "custom": "old",
            "nested": {"keep": "yes", "conflict": "old"},
            "tags": ["t1"],
            "merged_result_ids": ["R-OLD"],
            "merged_confidence_values": [
                {"result_id": "R-OLD", "confidence": 0.9}
            ],
            "merged_result_provenance": [
                {
                    "result_id": "R-OLD",
                    "alert_id": "ALT-LOSS-1",
                    "agent_id": "WEB",
                    "result_status": "COMPLETED",
                    "confidence": 0.9,
                }
            ],
        },
        idempotency_key="idem-old",
    )


def _sparse_resave() -> NormalizedFinding:
    later = datetime(2026, 11, 21, 10, 0, tzinfo=timezone.utc)
    return NormalizedFinding(
        finding_id="FND-RESAVE-LOSS",
        alert_id="ALT-LOSS-1",
        result_id="R-NEW",
        agent_id="WEB",
        agent_key=None,
        orchestrator_status="FAILED",
        result_status="FAILED",
        alert_type=None,
        rule_id=None,
        rule_type=None,
        severity=None,
        event_time=None,
        event_time_source="missing",
        ingestion_time=later,
        clock_skew_note=None,
        findings=["Finding B"],
        evidence_refs=[
            EvidenceReference(
                evidence_id="EV-2",
                agent_id="WEB",
                alert_id="ALT-LOSS-1",
                result_id="R-NEW",
                summary="new evidence",
            )
        ],
        entities=EntitySummary(
            destination_ips=["203.0.113.50"],
            hosts=["web-02"],
        ),
        confidence=0.2,
        agent_recommended_actions=["Action B"],
        missing_evidence=["missing B"],
        limitations=["limitation B"],
        details={
            "custom": "new",
            "nested": {"conflict": "new", "added": "value"},
            "tags": ["t2"],
            "extra": 1,
            "merged_confidence_values": [
                {"result_id": "R-NEW", "confidence": 0.2}
            ],
        },
        idempotency_key="",
    )


def test_merge_finding_resave_is_loss_aware_and_deterministic() -> None:
    existing = _rich_finding()
    incoming = _sparse_resave()

    merged = merge_finding_resave(existing, incoming)

    # Collection fields and entities are unioned, never replaced.
    assert merged.findings == ["Finding A", "Finding B"]
    assert merged.agent_recommended_actions == ["Action A", "Action B"]
    assert merged.missing_evidence == ["missing A", "missing B"]
    assert merged.limitations == ["limitation A", "limitation B"]
    assert merged.entities.source_ips == ["198.51.100.10"]
    assert merged.entities.destination_ips == ["203.0.113.50"]
    assert merged.entities.hosts == ["web-01", "web-02"]
    assert merged.entities.ports == [80]
    assert {ref.evidence_id for ref in merged.evidence_refs} == {"EV-1", "EV-2"}

    # Confidence keeps the strongest value and full history.
    assert merged.confidence == 0.9
    assert merged.details["confidence_conflict"] is True
    assert {
        item["confidence"]
        for item in merged.details["merged_confidence_values"]
    } == {0.9, 0.2}

    # Established metadata/status is never lost or downgraded.
    assert merged.orchestrator_status == "COMPLETED"
    assert merged.result_status == "COMPLETED"
    assert merged.alert_type == "SQL_INJECTION"
    assert merged.rule_id == "RULE-1"
    assert merged.severity == "HIGH"
    assert merged.agent_key == "web"
    assert merged.event_time == existing.event_time
    assert merged.event_time_source == "alert"
    assert merged.ingestion_time == existing.ingestion_time
    assert merged.clock_skew_note == "old note"
    assert merged.idempotency_key == "idem-old"

    # Details merge recursively, union collections and record conflicts.
    assert merged.details["custom"] == "new"
    assert merged.details["nested"] == {
        "keep": "yes",
        "conflict": "new",
        "added": "value",
    }
    assert merged.details["tags"] == ["t1", "t2"]
    assert merged.details["extra"] == 1
    conflict_fields = {
        c["field"] for c in merged.details["merged_detail_conflicts"]
    }
    assert {"custom", "nested.conflict"} <= conflict_fields
    assert merged.details["merged_result_ids"] == ["R-OLD", "R-NEW"]
    assert {
        p["result_id"] for p in merged.details["merged_result_provenance"]
    } == {"R-OLD", "R-NEW"}

    # Repeated re-save of the same incoming payload must be bounded/stable.
    again = merge_finding_resave(merged, incoming)
    assert again.model_dump(mode="json") == merged.model_dump(mode="json")


def test_merge_finding_resave_parity_mock_and_postgres(tmp_path: Path) -> None:
    existing = _rich_finding()
    incoming = _sparse_resave()

    mock_repo = make_correlator_deps(tmp_path).repository
    asyncio.run(mock_repo.save_finding(existing))
    stored_mock = asyncio.run(mock_repo.save_finding(incoming))
    assert stored_mock.findings == ["Finding A", "Finding B"]
    assert stored_mock.confidence == 0.9
    assert stored_mock.details["custom"] == "new"
    assert stored_mock.details["nested"]["keep"] == "yes"
    assert {ref.evidence_id for ref in stored_mock.evidence_refs} == {
        "EV-1",
        "EV-2",
    }

    existing_row = existing.model_dump(mode="json")
    for key in (
        "findings",
        "evidence_refs",
        "entities",
        "agent_recommended_actions",
        "missing_evidence",
        "limitations",
        "details",
    ):
        existing_row[key] = json.dumps(existing_row[key])
    conn = FakeConnection(finding_row=existing_row)
    pg_repo = PostgresFindingsRepository(pool=FakePool(conn))
    stored_pg = asyncio.run(pg_repo.save_finding(incoming))
    assert stored_pg.findings == ["Finding A", "Finding B"]
    assert stored_pg.confidence == 0.9
    assert stored_pg.details["custom"] == "new"
    assert stored_pg.details["nested"]["keep"] == "yes"
    assert {ref.evidence_id for ref in stored_pg.evidence_refs} == {
        "EV-1",
        "EV-2",
    }
    # Upsert received the merged payload, not the sparse incoming payload.
    sql, args = conn.statements[-1]
    assert "INSERT INTO correlation_findings" in sql
    assert json.loads(args[15]) == ["Finding A", "Finding B"]
    assert args[18] == 0.9


# ---------------------------------------------------------------------------
# Issue 2: FAILED/non-usable results never become authoritative findings
# ---------------------------------------------------------------------------


def test_failed_and_unknown_status_results_are_not_authoritative() -> None:
    alert = make_alert(alert_id="ALT-FAIL-1")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    failed = make_investigation_result(
        result_id="R-FAILED",
        alert_id="ALT-FAIL-1",
        agent_id="WEB",
        status="FAILED",
        findings=["Failed agent error text must not become a finding"],
        evidence=[{"event_id": "EV-FAIL"}],
    )
    unknown = make_investigation_result(
        result_id="R-UNKNOWN",
        alert_id="ALT-FAIL-1",
        agent_id="WEB",
        status="SOMETHING_ELSE",
        findings=["Unknown status text must not become a finding"],
        evidence=[{"event_id": "EV-UNKNOWN"}],
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FAIL-1",
        results=[failed, unknown],
        outcomes=[
            _outcome(
                task_key=slot,
                result_id="R-FAILED",
                execution_status="FAILED",
            ),
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t1|",
                result_id="R-UNKNOWN",
                execution_status="FAILED",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    # No authoritative finding carries failed/unknown agent content; only the
    # honest orchestrator-level synthetic finding remains, with diagnostics.
    assert all(
        "Failed agent error text" not in text
        for f in findings
        for text in f.findings
    )
    assert all(
        "Unknown status text" not in text
        for f in findings
        for text in f.findings
    )
    assert any(
        "R-FAILED" in warning and "non-usable result status" in warning
        for warning in ctx.validation_warnings
    )
    assert any(
        "R-UNKNOWN" in warning and "non-usable result status" in warning
        for warning in ctx.validation_warnings
    )
    # Full execution history remains available for diagnostics.
    assert [o.result_id for o in ctx.outcomes] == ["R-FAILED", "R-UNKNOWN"]


def test_failed_snapshot_is_not_retained() -> None:
    alert = make_alert(alert_id="ALT-FAIL-2")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"
    winner = make_investigation_result(
        result_id="R-WIN",
        alert_id="ALT-FAIL-2",
        agent_id="WEB",
        findings=["Authoritative completed finding"],
        evidence=[{"event_id": "EV-WIN", "timestamp": "2026-11-20T10:00:00Z"}],
        details={
            "superseded_result_snapshots": [
                {
                    "result_id": "R-SNAP-FAILED",
                    "alert_id": "ALT-FAIL-2",
                    "round_number": 0,
                    "agent_id": "WEB",
                    "agent_key": "web",
                    "status": "FAILED",
                    "findings": ["Failed snapshot finding must be dropped"],
                    "evidence": [{"event_id": "EV-SNAP-FAIL"}],
                    "confidence": 0.1,
                    "recommended_actions": [],
                    "details": {},
                }
            ]
        },
    )
    orch = make_orchestrator_result(
        alert_id="ALT-FAIL-2",
        results=[winner],
        outcomes=[_outcome(task_key=slot, round_number=1, result_id="R-WIN")],
    )

    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert [f.result_id for f in findings] == ["R-WIN"]
    assert all(
        "Failed snapshot finding must be dropped" not in text
        for f in findings
        for text in f.findings
    )
    assert all("EV-SNAP-FAIL" not in {r.evidence_id for r in f.evidence_refs} for f in findings)


# ---------------------------------------------------------------------------
# Issue 3: volatile follow-up lineage IDs must not change idempotency keys
# ---------------------------------------------------------------------------


def test_idempotency_key_ignores_volatile_followup_lineage_ids() -> None:
    alert = make_alert(alert_id="ALT-LINEAGE-IDEM")
    slot = "web|sqli|198.51.100.10|10.0.0.20|web-01|t0|"

    def _orch(result_id: str, lineage: str):
        result = make_investigation_result(
            result_id=result_id,
            alert_id="ALT-LINEAGE-IDEM",
            agent_id="WEB",
            findings=["Follow-up confirmed SQLi"],
            evidence=[{"event_id": "EV-SAME", "timestamp": "2026-11-20T10:00:00Z"}],
            details={
                "source_result_id": lineage,
                "followup_from_result_id": lineage,
                "nested": {"source_result_id": lineage, "host": "web-01"},
            },
        )
        return make_orchestrator_result(
            alert_id="ALT-LINEAGE-IDEM",
            results=[result],
            outcomes=[
                _outcome(
                    task_key=slot,
                    round_number=1,
                    result_id=result_id,
                    source_result_id=lineage,
                )
            ],
        )

    first = _orch("R-FOLLOW-1", "R-ORIGIN-A")
    second = _orch("R-FOLLOW-2", "R-ORIGIN-B")

    assert compute_orchestrator_idempotency_key(first) == (
        compute_orchestrator_idempotency_key(second)
    )

    # Meaningful content differences still fingerprint differently.
    changed = make_orchestrator_result(
        alert_id="ALT-LINEAGE-IDEM",
        results=[
            make_investigation_result(
                result_id="R-FOLLOW-3",
                alert_id="ALT-LINEAGE-IDEM",
                agent_id="WEB",
                findings=["Different finding content"],
                evidence=[{"event_id": "EV-SAME", "timestamp": "2026-11-20T10:00:00Z"}],
                details={
                    "source_result_id": "R-ORIGIN-C",
                    "followup_from_result_id": "R-ORIGIN-C",
                },
            )
        ],
        outcomes=[
            _outcome(
                task_key=slot,
                round_number=1,
                result_id="R-FOLLOW-3",
                source_result_id="R-ORIGIN-C",
            )
        ],
    )
    assert compute_orchestrator_idempotency_key(changed) != (
        compute_orchestrator_idempotency_key(first)
    )

    # Provenance is retained in stored findings even though it is excluded
    # from the idempotency fingerprint.
    findings, _ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=second, alert=alert)
    )
    assert findings[0].details["source_result_id"] == "R-ORIGIN-B"
    assert findings[0].details["followup_from_result_id"] == "R-ORIGIN-B"
    assert findings[0].evidence_refs[0].source_result_id == "R-ORIGIN-B"


# ---------------------------------------------------------------------------
# Issue 4: unambiguous result-to-outcome matching
# ---------------------------------------------------------------------------


def test_ambiguous_outcome_mapping_is_quarantined_with_diagnostic() -> None:
    alert = make_alert(alert_id="ALT-AMBIG-1")
    result = make_investigation_result(
        result_id="R-AMBIG",
        alert_id="ALT-AMBIG-1",
        agent_id="WEB",
        findings=["Ambiguous provenance finding"],
        evidence=[{"event_id": "EV-AMBIG"}],
        details={},
    )
    orch = make_orchestrator_result(
        alert_id="ALT-AMBIG-1",
        results=[result],
        outcomes=[
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                round_number=0,
                result_id="R-AMBIG",
                source_result_id="R-ORIGIN-A",
            ),
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t1|",
                round_number=1,
                result_id="R-AMBIG",
                source_result_id="R-ORIGIN-B",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert all(
        "Ambiguous provenance finding" not in text
        for f in findings
        for text in f.findings
    )
    assert any(
        "R-AMBIG" in warning and "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )


def test_colliding_result_id_across_distinct_task_slots_is_quarantined() -> None:
    alert = make_alert(alert_id="ALT-AMBIG-SLOTS")
    result = make_investigation_result(
        result_id="R-SLOT-COLLISION",
        alert_id="ALT-AMBIG-SLOTS",
        agent_id="WEB",
        findings=["Slot-ambiguous finding"],
        evidence=[{"event_id": "EV-SLOT"}],
        details={},
    )
    orch = make_orchestrator_result(
        alert_id="ALT-AMBIG-SLOTS",
        results=[result],
        outcomes=[
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                round_number=0,
                result_id="R-SLOT-COLLISION",
            ),
            _outcome(
                task_key="web|xss|198.51.100.10|10.0.0.20|web-02|t1|",
                round_number=1,
                result_id="R-SLOT-COLLISION",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert all(
        "Slot-ambiguous finding" not in text
        for f in findings
        for text in f.findings
    )
    assert any(
        "R-SLOT-COLLISION" in warning
        and "ambiguous outcome mapping" in warning
        and "task_keys=" in warning
        for warning in ctx.validation_warnings
    )


def test_outcome_matching_disambiguates_by_agent_identity_not_last_write() -> None:
    alert = make_alert(alert_id="ALT-AMBIG-2")
    web_result = make_investigation_result(
        result_id="R-SHARED-ID",
        alert_id="ALT-AMBIG-2",
        agent_id="WEB",
        findings=["Web interpretation"],
        evidence=[{"event_id": "EV-WEB"}],
    )
    net_result = make_investigation_result(
        result_id="R-SHARED-ID",
        alert_id="ALT-AMBIG-2",
        agent_id="network_agent",
        findings=["Network interpretation"],
        evidence=[{"event_id": "EV-NET"}],
    )
    # Web outcome is listed LAST to catch the old last-write-wins mapping.
    orch = make_orchestrator_result(
        alert_id="ALT-AMBIG-2",
        results=[web_result, net_result],
        outcomes=[
            _outcome(
                task_key="network|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="network",
                agent_id="network_agent",
                round_number=1,
                result_id="R-SHARED-ID",
            ),
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                agent_key="web",
                agent_id="WEB",
                round_number=0,
                result_id="R-SHARED-ID",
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
    assert not any(
        "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )


def test_outcome_matching_disambiguates_followup_lineage() -> None:
    alert = make_alert(alert_id="ALT-AMBIG-3")
    result = make_investigation_result(
        result_id="R-LINEAGE",
        alert_id="ALT-AMBIG-3",
        agent_id="WEB",
        findings=["Lineage-specific finding"],
        evidence=[{"event_id": "EV-LINEAGE"}],
        details={"source_result_id": "R-ORIGIN-B"},
    )
    orch = make_orchestrator_result(
        alert_id="ALT-AMBIG-3",
        results=[result],
        outcomes=[
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t0|",
                round_number=0,
                result_id="R-LINEAGE",
                source_result_id="R-ORIGIN-A",
            ),
            _outcome(
                task_key="web|sqli|198.51.100.10|10.0.0.20|web-01|t1|",
                round_number=1,
                result_id="R-LINEAGE",
                source_result_id="R-ORIGIN-B",
            ),
        ],
    )

    findings, ctx, _key = extract_normalized_findings(
        CorrelatorInput(orchestrator_result=orch, alert=alert)
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.details["orchestrator_round"] == 1
    assert finding.details["source_result_id"] == "R-ORIGIN-B"
    assert not any(
        "ambiguous outcome mapping" in warning
        for warning in ctx.validation_warnings
    )
