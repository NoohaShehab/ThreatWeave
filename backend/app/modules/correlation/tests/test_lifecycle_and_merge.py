"""Tests for Incident schema (no status) and Complete Merge Lifecycle."""
from __future__ import annotations
import asyncio

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.main import app
from app.modules.correlation.repositories.base import CorrelationRepositoryError
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.router import get_findings_repository
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.relationships import MergeRecommendation
from app.modules.correlation.schemas.reports import DraftIncidentDecision
from app.modules.correlation.services.incident_service import IncidentPersistenceService
from app.modules.correlation.services.report_service import render_incident_markdown


def _make_finding(fid: str, aid: str = "ALERT-1") -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=fid,
        alert_id=aid,
        agent_id="web_agent",
        result_status="COMPLETED",
        orchestrator_status="COMPLETED",
        confidence=0.9,
        findings=[f"Observed suspicious activity {fid}"],
        evidence_refs=[],
        event_time=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
    )


def _make_incident(inc_id: str, finding_ids: list[str]) -> IncidentRecord:
    return IncidentRecord(
        incident_id=inc_id,
        title=f"Incident {inc_id}",
        severity="HIGH",
        confidence=0.85,
        alert_ids=["ALERT-1"],
        finding_ids=finding_ids,
        agent_sources=["web_agent"],
        summary=f"Summary for {inc_id}",
    )


def test_incident_has_no_status_field_or_serialization() -> None:
    inc = _make_incident("INC-NO-STATUS", ["F-1"])
    assert not hasattr(inc, "status")
    dumped = inc.model_dump()
    assert "status" not in dumped
    assert "status" not in IncidentRecord.model_fields
    assert "status" not in DraftIncidentDecision.model_fields

    md = render_incident_markdown(inc, [_make_finding("F-1")])
    assert "Incident Status" not in md


def test_complete_merge_lifecycle_and_idempotency(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    f1 = _make_finding("F-1", "A-1")
    f2 = _make_finding("F-2", "A-2")
    asyncio.run(repo.save_finding(f1))
    asyncio.run(repo.save_finding(f2))

    asyncio.run(repo.create_incident(_make_incident("INC-CANON", ["F-1"])))
    asyncio.run(repo.create_incident(_make_incident("INC-SRC", ["F-2"])))

    proposal = MergeRecommendation(
        merge_id="MERGE-1",
        canonical_incident_id="INC-CANON",
        source_incident_ids=["INC-SRC"],
        status="PENDING_REVIEW",
        reasoning="Same attacker IP and session",
    )
    asyncio.run(repo.save_merge_recommendation(proposal))
    svc = IncidentPersistenceService(repo)

    # Cannot execute before approval
    with pytest.raises(CorrelationRepositoryError, match="APPROVED"):
        asyncio.run(svc.execute_merge(merge_id="MERGE-1"))

    # Approve and execute
    approved = asyncio.run(svc.approve_merge_recommendation(
        merge_id="MERGE-1",
        approved_by="soc_lead",
        reason="Confirmed same campaign",
        execute=True,
    ))
    assert approved.status == "EXECUTED"

    canon_after = asyncio.run(repo.get_incident("INC-CANON"))
    src_after = asyncio.run(repo.get_incident("INC-SRC"))
    assert canon_after is not None and src_after is not None
    assert src_after.merged_into_incident_id == "INC-CANON"
    assert "INC-SRC" in canon_after.merged_source_incident_ids
    assert set(canon_after.finding_ids) == {"F-1", "F-2"}
    assert asyncio.run(repo.get_finding("F-2")).incident_id == "INC-CANON"  # type: ignore[union-attr]

    # Idempotent re-execution does not duplicate
    canon_again = asyncio.run(svc.execute_merge(merge_id="MERGE-1"))
    assert canon_again.finding_ids == canon_after.finding_ids

    # Report reflects merge relationship without status
    md_src = render_incident_markdown(src_after, [])
    assert "INC-CANON" in md_src
    assert "Incident Status" not in md_src


def test_merge_rejection_and_validation_guards(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "store.json")
    asyncio.run(repo.create_incident(_make_incident("INC-1", ["F-1"])))
    asyncio.run(repo.create_incident(_make_incident("INC-2", ["F-2"])))
    svc = IncidentPersistenceService(repo)

    # Reject flow
    asyncio.run(repo.save_merge_recommendation(
        MergeRecommendation(
            merge_id="MERGE-REJ",
            canonical_incident_id="INC-1",
            source_incident_ids=["INC-2"],
            reasoning="Weak link",
        )
    ))
    rejected = asyncio.run(svc.reject_merge_recommendation(
        merge_id="MERGE-REJ",
        reason="Different threat actors",
        rejected_by="analyst1",
    ))
    assert rejected.status == "REJECTED"
    with pytest.raises(CorrelationRepositoryError, match="APPROVED"):
        asyncio.run(svc.execute_merge(merge_id="MERGE-REJ"))

    # Self-merge rejected
    asyncio.run(repo.save_merge_recommendation(
        MergeRecommendation(
            merge_id="MERGE-SELF",
            canonical_incident_id="INC-1",
            source_incident_ids=["INC-1"],
            reasoning="Self",
        )
    ))
    with pytest.raises(CorrelationRepositoryError, match="itself"):
        asyncio.run(svc.approve_merge_recommendation(merge_id="MERGE-SELF"))


def test_fastapi_merge_endpoints_and_removed_lifecycle_routes(tmp_path: Path) -> None:
    repo = MockFindingsRepository(file_path=tmp_path / "api_store.json")
    asyncio.run(repo.save_finding(_make_finding("F-1")))
    asyncio.run(repo.save_finding(_make_finding("F-2")))
    asyncio.run(repo.create_incident(_make_incident("INC-1", ["F-1"])))
    asyncio.run(repo.create_incident(_make_incident("INC-2", ["F-2"])))
    asyncio.run(repo.save_merge_recommendation(
        MergeRecommendation(
            merge_id="MERGE-API",
            canonical_incident_id="INC-1",
            source_incident_ids=["INC-2"],
            reasoning="Same campaign",
        )
    ))

    app.dependency_overrides[get_findings_repository] = lambda: repo
    try:
        client = TestClient(app)
        # Close/reopen endpoints must not exist
        assert client.post("/correlation/incidents/INC-1/close", json={"reason": "x"}).status_code == 404
        assert client.post("/correlation/incidents/INC-1/reopen", json={"reason": "x"}).status_code == 404

        resp = client.post(
            "/correlation/merges/MERGE-API/approve",
            json={"reason": "Approved", "actor": "analyst_ui", "execute": True},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "EXECUTED"
    finally:
        app.dependency_overrides.clear()


def test_merge_approval_without_execute_does_not_merge_by_default(tmp_path: Path) -> None:
    """Approval alone (no explicit execute) must leave incidents unmerged."""
    repo = MockFindingsRepository(file_path=tmp_path / "api_store2.json")
    asyncio.run(repo.create_incident(_make_incident("INC-1", ["F-1"])))
    asyncio.run(repo.create_incident(_make_incident("INC-2", ["F-2"])))
    asyncio.run(repo.save_merge_recommendation(
        MergeRecommendation(
            merge_id="MERGE-API-2",
            canonical_incident_id="INC-1",
            source_incident_ids=["INC-2"],
            reasoning="Same campaign",
        )
    ))

    app.dependency_overrides[get_findings_repository] = lambda: repo
    try:
        client = TestClient(app)
        resp = client.post(
            "/correlation/merges/MERGE-API-2/approve",
            json={"reason": "Approved only", "actor": "analyst_ui"},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "APPROVED"
    finally:
        app.dependency_overrides.clear()

    src = asyncio.run(repo.get_incident("INC-2"))
    assert src is not None
    assert src.merged_into_incident_id is None


def test_compact_incident_detail_without_status_or_closed_refs() -> None:
    from app.modules.correlation.tools.search_tools import _compact_incident_detail

    inc = _make_incident("INC-DETAIL", ["F-1"])
    assert not hasattr(inc, "status")
    assert not hasattr(inc, "related_closed_incident_ids")

    detail = _compact_incident_detail(inc)
    assert detail["incident_id"] == "INC-DETAIL"
    assert detail["title"] == "Incident INC-DETAIL"
    assert detail["severity"] == "HIGH"
    assert detail["alert_ids"] == ["ALERT-1"]
    assert detail["finding_ids"] == ["F-1"]
    assert "status" not in detail
    assert "related_closed_incident_ids" not in detail
