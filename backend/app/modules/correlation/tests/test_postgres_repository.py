"""Unit tests for PostgresFindingsRepository using a recording fake pool.

No live PostgreSQL is required (see tests/integration for live round-trips).
The fake connection records SQL/params and returns canned rows keyed by
query shape, so parameter mapping, transaction behaviour, and error
translation are verified without a database.
"""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import pytest

from app.modules.correlation.repositories.base import CorrelationRepositoryError
from app.modules.correlation.repositories.postgres_repository import (
    PostgresFindingsRepository,
)
from app.modules.correlation.schemas.findings import (
    EntitySummary,
    EvidenceReference,
    NormalizedFinding,
)
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.reports import CorrelationResult


def _run(coro):
    return asyncio.run(coro)


class FakeTx:
    def __init__(self, conn: "FakeConnection") -> None:
        self._conn = conn

    async def __aenter__(self):
        self._conn.transactions.append("begin")
        return self._conn

    async def __aexit__(self, exc_type, *args):
        self._conn.transactions.append("rollback" if exc_type else "commit")
        return False


class FakeAcquire:
    def __init__(self, conn: "FakeConnection") -> None:
        self._conn = conn

    async def __aenter__(self):
        return self._conn

    async def __aexit__(self, *args):
        return False


class FakeConnection:
    def __init__(
        self,
        *,
        finding_row: dict[str, Any] | None = None,
        incident_row: dict[str, Any] | None = None,
        incident_exists: bool = False,
        run_row: dict[str, Any] | None = None,
        merge_row: dict[str, Any] | None = None,
        rows: list[dict[str, Any]] | None = None,
        nextval_start: int = 7,
        fail_on: str | None = None,
    ) -> None:
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.transactions: list[str] = []
        self.finding_row = finding_row
        self.incident_row = incident_row
        self.incident_exists = incident_exists
        self.run_row = run_row
        self.merge_row = merge_row
        self.rows = rows or []
        self._nextval = nextval_start
        self.fail_on = fail_on

    def transaction(self) -> FakeTx:
        return FakeTx(self)

    async def execute(self, query: str, *args: Any) -> str:
        self.statements.append((query, args))
        if self.fail_on and self.fail_on in query:
            raise RuntimeError("boom")
        return "OK"

    async def fetchrow(self, query: str, *args: Any) -> Any:
        self.statements.append((query, args))
        if "FROM correlation_runs" in query:
            return self.run_row
        if "FROM merge_recommendations" in query:
            return self.merge_row
        if "correlation_findings" in query:
            return self.finding_row
        if "FROM incidents" in query:
            if "SELECT incident_id FROM incidents" in query:
                return (
                    {"incident_id": args[0]} if self.incident_exists else None
                )
            return self.incident_row
        return None

    async def fetch(self, query: str, *args: Any) -> Any:
        self.statements.append((query, args))
        if "merge_recommendation_sources" in query:
            return [{"incident_id": "INC-0002"}]
        return list(self.rows)

    async def fetchval(self, query: str, *args: Any) -> Any:
        self.statements.append((query, args))
        if "nextval" in query:
            value = self._nextval
            self._nextval += 1
            return value
        return None


class FakePool:
    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    def acquire(self) -> FakeAcquire:
        return FakeAcquire(self.connection)


def _sample_finding(fid: str = "FND-1") -> NormalizedFinding:
    ts = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
    return NormalizedFinding(
        finding_id=fid,
        alert_id="ALT-1",
        result_id=f"RES-{fid}",
        agent_id="WEB",
        orchestrator_status="COMPLETED",
        event_time=ts,
        event_time_source="alert",
        ingestion_time=ts,
        findings=["SQL injection attempt"],
        evidence_refs=[
            EvidenceReference(
                evidence_id=f"EV-{fid}", agent_id="WEB", alert_id="ALT-1",
                timestamp=ts, summary="HTTP POST /login",
            )
        ],
        entities=EntitySummary(source_ips=["198.51.100.10"], hosts=["web-01"]),
        confidence=0.85,
        idempotency_key="idem-1",
    )


def _finding_row(finding: NormalizedFinding) -> dict[str, Any]:
    dumped = finding.model_dump(mode="json")
    row = dict(dumped)
    for key in ("findings", "evidence_refs", "entities", "agent_recommended_actions",
                "missing_evidence", "limitations", "details"):
        row[key] = json.dumps(row[key])
    return row


def _make_repo(**conn_kwargs):
    conn = FakeConnection(**conn_kwargs)
    return PostgresFindingsRepository(pool=FakePool(conn)), conn


def test_save_finding_upserts_with_json_params() -> None:
    repo, conn = _make_repo()
    finding = _sample_finding()
    saved = _run(repo.save_finding(finding))
    assert saved is finding
    sql, args = conn.statements[-1]
    assert "INSERT INTO correlation_findings" in sql
    assert "ON CONFLICT (finding_id) DO UPDATE" in sql
    assert args[0] == "FND-1"
    assert json.loads(args[17])["source_ips"] == ["198.51.100.10"]
    assert conn.transactions == ["begin", "commit"]


def test_save_finding_failure_rolls_back_transaction() -> None:
    repo, conn = _make_repo(fail_on="INSERT INTO correlation_findings")
    with pytest.raises(CorrelationRepositoryError, match="save_finding failed"):
        _run(repo.save_finding(_sample_finding()))
    assert conn.transactions == ["begin", "rollback"]


def test_get_finding_maps_row_and_missing_returns_none() -> None:
    finding = _sample_finding()
    repo, _conn = _make_repo(finding_row=_finding_row(finding))
    got = _run(repo.get_finding("FND-1"))
    assert got is not None
    assert got.finding_id == "FND-1"
    assert got.entities.source_ips == ["198.51.100.10"]
    assert got.evidence_refs[0].evidence_id == "EV-FND-1"

    repo_missing, _ = _make_repo(finding_row=None)
    assert _run(repo_missing.get_finding("NOPE")) is None


def test_allocate_incident_id_uses_sequence() -> None:
    repo, conn = _make_repo(nextval_start=7)
    assert _run(repo.allocate_incident_id()) == "INC-0007"
    assert any("nextval" in q for q, _ in conn.statements)


def test_create_incident_writes_links_and_audit_in_transaction() -> None:
    repo, conn = _make_repo()
    from app.modules.correlation.schemas.incidents import IncidentAuditEntry

    incident = IncidentRecord(
        incident_id="INC-0001", title="T", summary="S",
        finding_ids=["FND-1"], alert_ids=["ALT-1"],
        audit_history=[
            IncidentAuditEntry(action="CREATED", reason="created", alert_ids=["ALT-1"], finding_ids=["FND-1"])
        ],
    )
    created = _run(repo.create_incident(incident))
    assert created.incident_id == "INC-0001"
    sql_text = "\n".join(q for q, _ in conn.statements)
    assert "INSERT INTO incidents" in sql_text
    assert "INSERT INTO incident_findings" in sql_text
    assert "INSERT INTO incident_audit" in sql_text
    assert conn.transactions[-2:] == ["begin", "commit"]


def test_create_incident_duplicate_raises() -> None:
    repo, _conn = _make_repo(incident_exists=True)
    incident = IncidentRecord(
        incident_id="INC-0001", title="T", summary="S", finding_ids=["FND-1"]
    )
    with pytest.raises(CorrelationRepositoryError, match="already exists"):
        _run(repo.create_incident(incident))


def test_update_incident_missing_raises() -> None:
    repo, _conn = _make_repo(incident_exists=False)
    incident = IncidentRecord(
        incident_id="INC-9999", title="T", summary="S", finding_ids=[]
    )
    with pytest.raises(CorrelationRepositoryError, match="missing incident"):
        _run(repo.update_incident(incident))


def test_search_previous_findings_filters_entities_and_limit() -> None:
    f1 = _sample_finding("FND-1")
    f2 = _sample_finding("FND-2").model_copy(
        update={"entities": EntitySummary(source_ips=["203.0.113.9"])}
    )
    repo, conn = _make_repo(rows=[_finding_row(f1), _finding_row(f2)])
    results = _run(
        repo.search_previous_findings(entities=["198.51.100.10"], limit=5)
    )
    assert [f.finding_id for f in results] == ["FND-1"]
    assert any("correlation_findings" in q for q, _ in conn.statements)


def test_correlation_run_round_trip_shape() -> None:
    result = CorrelationResult(
        correlation_run_id="CORR-1", alert_id="ALT-1", status="COMPLETED",
        created_incident_ids=["INC-0001"],
    )
    repo, conn = _make_repo(run_row={"result": json.dumps(result.model_dump(mode="json"))})
    _run(repo.save_correlation_run("idem-1", result))
    sql, args = conn.statements[-1]
    assert "INSERT INTO correlation_runs" in sql
    assert args[0] == "idem-1"
    got = _run(repo.get_correlation_run("idem-1"))
    assert got is not None
    assert got.created_incident_ids == ["INC-0001"]


def test_get_merge_recommendation_includes_sources() -> None:
    merge_row = {
        "merge_id": "MRG-1", "canonical_incident_id": "INC-0001",
        "status": "PENDING_REVIEW", "reasoning": "same host",
        "supporting_evidence": json.dumps(["EV-1"]),
        "contradicting_evidence": json.dumps([]),
        "created_at": datetime(2026, 11, 20, tzinfo=timezone.utc),
        "decided_by": None, "decided_at": None, "decision_reason": None,
        "executed_at": None,
    }
    repo, _conn = _make_repo(merge_row=merge_row)
    got = _run(repo.get_merge_recommendation("MRG-1"))
    assert got is not None
    assert got.source_incident_ids == ["INC-0002"]
    assert got.status == "PENDING_REVIEW"


def test_pool_required_no_second_pool() -> None:
    with pytest.raises(CorrelationRepositoryError, match="shared asyncpg pool"):
        PostgresFindingsRepository()


def test_correlation_lock_acquires_and_releases() -> None:
    repo, conn = _make_repo()

    async def _run_lock():
        async with repo.correlation_lock("CORR-IDEM-1"):
            await repo.save_finding(_sample_finding())

    _run(_run_lock())
    sqls = [q for q, _args in conn.statements]
    lock_idx = next(i for i, q in enumerate(sqls) if "pg_advisory_lock" in q)
    unlock_idx = next(i for i, q in enumerate(sqls) if "pg_advisory_unlock" in q)
    insert_idx = next(i for i, q in enumerate(sqls) if "INSERT INTO correlation_findings" in q)
    assert lock_idx < insert_idx < unlock_idx


@asynccontextmanager
async def _unused():  # pragma: no cover - keeps asynccontextmanager import honest
    yield
