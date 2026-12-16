"""Tests for FindingsRepository abstraction, MockFindingsRepository, Postgres placeholder, and corruption handling."""
from __future__ import annotations
import asyncio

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


def test_repository_factory_and_postgres_pool_requirement(tmp_path: Path, monkeypatch) -> None:
    """Factory resolves mock by default; postgres requires the shared pool."""
    from types import SimpleNamespace

    from app.modules.correlation.repositories import factory as factory_mod

    # Isolate from any DATABASE_URL present in the developer .env: mock is
    # only available in non-durable development/test mode.
    monkeypatch.setattr(
        factory_mod,
        "get_settings",
        lambda: SimpleNamespace(is_production=False, durable_enabled=False),
    )
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    repo = create_findings_repository(mock_file_path=tmp_path / "store.json")
    assert isinstance(repo, MockFindingsRepository)
    assert isinstance(repo, FindingsRepository)

    pg_repo = create_findings_repository(
        storage_backend="postgres", postgres_pool=object()
    )
    assert isinstance(pg_repo, PostgresFindingsRepository)
    with pytest.raises(CorrelationRepositoryError):
        asyncio.run(pg_repo.list_incidents())

    # No silent mock fallback when postgres is selected without a pool.
    monkeypatch.setattr("app.core.db.get_pool", lambda: None)
    with pytest.raises(CorrelationRepositoryError, match="shared PostgreSQL pool"):
        create_findings_repository(storage_backend="postgres")

    with pytest.raises(CorrelationRepositoryError, match="Unsupported CORRELATION_STORAGE"):
        create_findings_repository(storage_backend="sqlite")


def test_mock_repository_missing_empty_malformed_and_corrupted_records(tmp_path: Path) -> None:
    """Mock repository handles missing file, empty file, malformed JSON, and corrupted records."""
    missing_path = tmp_path / "does_not_exist.json"
    repo_missing = MockFindingsRepository(file_path=missing_path)
    assert asyncio.run(repo_missing.list_findings()) == []
    assert asyncio.run(repo_missing.list_incidents()) == []

    empty_path = tmp_path / "empty.json"
    empty_path.write_text("   ", encoding="utf-8")
    assert asyncio.run(MockFindingsRepository(file_path=empty_path).list_findings()) == []

    bad_json_path = tmp_path / "bad.json"
    bad_json_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(CorrelationRepositoryError, match="Malformed JSON"):
        asyncio.run(MockFindingsRepository(file_path=bad_json_path).list_findings())

    non_dict_path = tmp_path / "list.json"
    non_dict_path.write_text("[]", encoding="utf-8")
    with pytest.raises(CorrelationRepositoryError, match="JSON object"):
        asyncio.run(MockFindingsRepository(file_path=non_dict_path).list_findings())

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
    findings = asyncio.run(repo_corrupt.list_findings())
    assert [f.finding_id for f in findings] == ["FND-GOOD"]
    assert asyncio.run(repo_corrupt.list_incidents()) == []
    assert len(repo_corrupt.data_quality_warnings) >= 2


def test_mock_repository_crud_search_and_thread_safety(tmp_path: Path) -> None:
    """Mock repository supports full CRUD, evidence lookup, duplicate guards, and concurrent writes."""
    store_path = tmp_path / "concurrent.json"
    repo = MockFindingsRepository(file_path=store_path)

    f1 = _sample_finding("FND-1", "ALT-1")
    asyncio.run(repo.save_finding(f1))
    assert asyncio.run(repo.get_finding("FND-1")) is not None
    assert len(asyncio.run(repo.get_evidence_details(finding_id="FND-1"))) == 1
    assert len(asyncio.run(repo.get_evidence_details(evidence_id="EV-FND-1"))) == 1

    inc_id = asyncio.run(repo.allocate_incident_id())
    assert inc_id == "INC-0001"
    inc = IncidentRecord(incident_id=inc_id, title="Test Inc", summary="Summary", finding_ids=["FND-1"], alert_ids=["ALT-1"])
    asyncio.run(repo.create_incident(inc))

    with pytest.raises(CorrelationRepositoryError, match="already exists"):
        asyncio.run(repo.create_incident(inc))
    with pytest.raises(CorrelationRepositoryError, match="missing incident"):
        asyncio.run(repo.update_incident(inc.model_copy(update={"incident_id": "INC-9999"})))

    # Concurrent saves must not corrupt JSON store
    def _write_worker(i: int) -> None:
        asyncio.run(repo.save_finding(_sample_finding(f"FND-CONC-{i}", f"ALT-CONC-{i}")))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_write_worker, range(10)))

    assert len(asyncio.run(repo.list_findings())) == 11
    assert len(asyncio.run(repo.search_previous_findings(entities=["198.51.100.10"], limit=5))) == 5


def test_factory_production_fail_closed(monkeypatch) -> None:
    """Production/durable modes must never silently select mock storage."""
    from types import SimpleNamespace

    from app.modules.correlation.repositories import factory as factory_mod

    def _settings(is_production: bool, durable: bool):
        return SimpleNamespace(is_production=is_production, durable_enabled=durable)

    # Production without DATABASE_URL: fail closed even if mock requested.
    monkeypatch.setattr(factory_mod, "get_settings", lambda: _settings(True, False))
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    with pytest.raises(CorrelationRepositoryError, match="DATABASE_URL"):
        factory_mod.create_findings_repository()

    # Production with DATABASE_URL but no explicit postgres selection: fail.
    monkeypatch.setattr(factory_mod, "get_settings", lambda: _settings(True, True))
    monkeypatch.delenv("CORRELATION_STORAGE", raising=False)
    with pytest.raises(CorrelationRepositoryError, match="CORRELATION_STORAGE=postgres"):
        factory_mod.create_findings_repository()

    # Durable (non-prod env) with explicit mock: fail closed.
    monkeypatch.setattr(factory_mod, "get_settings", lambda: _settings(False, True))
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    with pytest.raises(CorrelationRepositoryError, match="durable mode requires postgres"):
        factory_mod.create_findings_repository()

    # Durable with postgres selected but no pool: fail, never mock fallback.
    monkeypatch.setattr(factory_mod, "get_settings", lambda: _settings(False, True))
    monkeypatch.setattr("app.core.db.get_pool", lambda: None)
    with pytest.raises(CorrelationRepositoryError, match="shared PostgreSQL pool"):
        factory_mod.create_findings_repository(storage_backend="postgres")

    # Explicit mock remains available in non-durable dev/test mode.
    monkeypatch.setattr(factory_mod, "get_settings", lambda: _settings(False, False))
    monkeypatch.setenv("CORRELATION_STORAGE", "mock")
    assert isinstance(factory_mod.create_findings_repository(), MockFindingsRepository)
