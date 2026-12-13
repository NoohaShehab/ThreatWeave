"""Tests for FindingsRepository abstraction, MockFindingsRepository, Postgres placeholder, and corruption handling."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import pytest

from app.modules.correlation.repositories import (
    CorrelationRepositoryError,
    FindingsRepository,
    MockFindingsRepository,
    PostgresFindingsRepository,
    create_findings_repository,
)
from app.modules.correlation.schemas.findings import EntitySummary, EvidenceReference, NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord


def _sample_finding(fid: str = "FND-1", alert_id: str = "ALT-1") -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=fid,
        alert_id=alert_id,
        result_id=f"RES-{fid}",
        agent_id="WEB",
        orchestrator_status="COMPLETED",
        event_time=datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc),
        event_time_source="alert",
        findings=["SQL injection attempt"],
        evidence_refs=[
            EvidenceReference(
                evidence_id=f"EV-{fid}",
                agent_id="WEB",
                alert_id=alert_id,
                summary="HTTP POST /login",
            )
        ],
        entities=EntitySummary(source_ips=["198.51.100.10"], hosts=["web-01"]),
        confidence=0.85,
    )


def test_repository_factory_and_postgres_placeholder(tmp_path: Path, monkeypatch) -> None:
    """Factory resolves mock by default and returns Postgres placeholder when configured."""
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    repo = create_findings_repository(mock_file_path=tmp_path / "store.json")
    assert isinstance(repo, MockFindingsRepository)
    assert isinstance(repo, FindingsRepository)

    pg_repo = create_findings_repository(storage_backend="postgres", postgres_dsn="postgresql://localhost/tw")
    assert isinstance(pg_repo, PostgresFindingsRepository)
    with pytest.raises(NotImplementedError):
        pg_repo.list_incidents()

    with pytest.raises(CorrelationRepositoryError, match="Unsupported CORRELATION_STORAGE"):
        create_findings_repository(storage_backend="sqlite")


def test_mock_repository_missing_empty_malformed_and_corrupted_records(tmp_path: Path) -> None:
    """Mock repository handles missing file, empty file, malformed JSON, and corrupted records."""
    missing_path = tmp_path / "does_not_exist.json"
    repo_missing = MockFindingsRepository(file_path=missing_path)
    assert repo_missing.list_findings() == []
    assert repo_missing.list_incidents() == []

    empty_path = tmp_path / "empty.json"
    empty_path.write_text("   ", encoding="utf-8")
    assert MockFindingsRepository(file_path=empty_path).list_findings() == []

    bad_json_path = tmp_path / "bad.json"
    bad_json_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(CorrelationRepositoryError, match="Malformed JSON"):
        MockFindingsRepository(file_path=bad_json_path).list_findings()

    non_dict_path = tmp_path / "list.json"
    non_dict_path.write_text("[]", encoding="utf-8")
    with pytest.raises(CorrelationRepositoryError, match="JSON object"):
        MockFindingsRepository(file_path=non_dict_path).list_findings()

    corrupted_rec_path = tmp_path / "corrupted_record.json"
    valid_f = _sample_finding("FND-GOOD", "ALT-GOOD").model_dump(mode="json")
    corrupted_rec_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "next_incident_seq": 2,
                "findings": {
                    "FND-BAD": {"broken": True},
                    "FND-GOOD": valid_f,
                },
                "incidents": {
                    "INC-BAD": {"missing_required": True},
                },
            }
        ),
        encoding="utf-8",
    )
    repo_corrupt = MockFindingsRepository(file_path=corrupted_rec_path)
    findings = repo_corrupt.list_findings()
    assert [f.finding_id for f in findings] == ["FND-GOOD"]
    assert repo_corrupt.list_incidents() == []
    assert len(repo_corrupt.data_quality_warnings) >= 2


def test_mock_repository_crud_search_and_thread_safety(tmp_path: Path) -> None:
    """Mock repository supports full CRUD, evidence lookup, duplicate guards, and concurrent writes."""
    store_path = tmp_path / "concurrent.json"
    repo = MockFindingsRepository(file_path=store_path)

    f1 = _sample_finding("FND-1", "ALT-1")
    repo.save_finding(f1)
    assert repo.get_finding("FND-1") is not None
    assert len(repo.get_evidence_details(finding_id="FND-1")) == 1
    assert len(repo.get_evidence_details(evidence_id="EV-FND-1")) == 1

    inc_id = repo.allocate_incident_id()
    assert inc_id == "INC-0001"
    inc = IncidentRecord(incident_id=inc_id, title="Test Inc", summary="Summary", finding_ids=["FND-1"], alert_ids=["ALT-1"])
    repo.create_incident(inc)

    with pytest.raises(CorrelationRepositoryError, match="already exists"):
        repo.create_incident(inc)
    with pytest.raises(CorrelationRepositoryError, match="missing incident"):
        repo.update_incident(inc.model_copy(update={"incident_id": "INC-9999"}))

    # Concurrent saves must not corrupt JSON store
    def _write_worker(i: int) -> None:
        repo.save_finding(_sample_finding(f"FND-CONC-{i}", f"ALT-CONC-{i}"))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_write_worker, range(10)))

    assert len(repo.list_findings()) == 11
    assert len(repo.search_previous_findings(entities=["198.51.100.10"], limit=5)) == 5
