"""Live PostgreSQL Correlator round-trip tests.

Skipped unless TEST_DATABASE_URL is set. Uses only the test database
(truncates correlation tables created by CREATE_DB.sql); never touches a
shared development database unless TEST_DATABASE_URL points at it.
"""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone

import pytest

from app.core import db as db_module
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


pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL"),
    reason="TEST_DATABASE_URL is not configured",
)


def _run(coro):
    return asyncio.run(coro)


async def _fresh_pool():
    dsn = os.environ["TEST_DATABASE_URL"]
    pool = await db_module.init_db_pool(dsn)
    await db_module.apply_schema(pool)
    async with pool.acquire() as connection:
        await connection.execute(
            "TRUNCATE correlation_runs, incident_audit, "
            "merge_recommendation_sources, merge_recommendations, "
            "incident_recommendations, uncertain_relationships, "
            "finding_relationships, incident_findings, incidents, "
            "correlation_findings RESTART IDENTITY CASCADE"
        )
    return pool


def _finding(fid: str = "FND-LIVE-1") -> NormalizedFinding:
    ts = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
    return NormalizedFinding(
        finding_id=fid,
        alert_id="ALT-LIVE-1",
        result_id=f"RES-{fid}",
        agent_id="WEB",
        orchestrator_status="COMPLETED",
        event_time=ts,
        event_time_source="alert",
        ingestion_time=ts,
        findings=["live finding"],
        evidence_refs=[
            EvidenceReference(
                evidence_id=f"EV-{fid}", agent_id="WEB", alert_id="ALT-LIVE-1",
                timestamp=ts, summary="live evidence",
            )
        ],
        entities=EntitySummary(source_ips=["198.51.100.10"], hosts=["web-01"]),
        confidence=0.9,
        idempotency_key="idem-live-1",
    )


def test_postgres_correlation_round_trip() -> None:
    async def _flow():
        pool = await _fresh_pool()
        try:
            repo = PostgresFindingsRepository(pool)
            finding = _finding()
            await repo.save_finding(finding)
            await repo.save_finding(finding)  # idempotent upsert
            assert len(await repo.list_findings()) == 1
            got = await repo.get_finding("FND-LIVE-1")
            assert got is not None and got.entities.hosts == ["web-01"]

            first_id, second_id = await asyncio.gather(
                repo.allocate_incident_id(), repo.allocate_incident_id()
            )
            assert first_id != second_id

            incident = IncidentRecord(
                incident_id=first_id,
                title="Live Incident",
                summary="live",
                finding_ids=["FND-LIVE-1"],
                alert_ids=["ALT-LIVE-1"],
            )
            await repo.create_incident(incident)
            with pytest.raises(Exception, match="already exists"):
                await repo.create_incident(incident)
            stored_inc = await repo.get_incident(first_id)
            assert stored_inc is not None
            assert stored_inc.finding_ids == ["FND-LIVE-1"]

            result = CorrelationResult(
                correlation_run_id="CORR-LIVE-1",
                alert_id="ALT-LIVE-1",
                status="COMPLETED",
                created_incident_ids=[first_id],
            )
            await repo.save_correlation_run("idem-live-1", result)
            replay = await repo.get_correlation_run("idem-live-1")
            assert replay is not None
            assert replay.created_incident_ids == [first_id]
            return first_id, second_id
        finally:
            await db_module.close_db_pool()

    first_id, second_id = _run(_flow())
    assert first_id.startswith("INC-")
    assert second_id.startswith("INC-")
