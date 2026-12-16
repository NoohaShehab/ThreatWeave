"""PostgreSQL integration tests (skipped unless TEST_DATABASE_URL is set).

Run with:
    TEST_DATABASE_URL=postgresql://threatweave:threatweave@localhost:5432/threatweave \\
        .venv/bin/python -m pytest tests/integration -q
"""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.core import db as db_module
from app.modules.persistence.repository import PersistenceRepository
from app.modules.users.repository import UserRepository
from app.modules.users.service import seed_initial_admin
from app.core.config import Settings
from app.schemas.alerts import AlertSchema, Source, Target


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
            "correlation_findings, reports, investigations, alerts "
            "RESTART IDENTITY CASCADE"
        )
    return pool


def _alert(alert_id: str) -> AlertSchema:
    return AlertSchema(
        alert_id=alert_id,
        rule_id="rule-1",
        rule_type="sigma",
        alert_type="ssh_bruteforce",
        severity="high",
        timestamp=datetime.now(timezone.utc),
        source=Source(ip="10.0.0.5"),
        target=Target(asset="web-01"),
        evidence=[{"event_id": "evt-1"}],
        details={},
    )


def test_schema_is_idempotent_against_live_database() -> None:
    async def _run_flow():
        pool = await _fresh_pool()
        try:
            await db_module.apply_schema(pool)
            await db_module.verify_schema(pool)
        finally:
            await db_module.close_db_pool()

    _run(_run_flow())


def test_concurrent_duplicates_increment_exactly() -> None:
    async def _run_flow():
        pool = await _fresh_pool()
        repository = PersistenceRepository(pool)
        try:
            await repository.create_alert_with_investigation(
                _alert("ALT-concurrent"),
                investigation_id="INV-concurrent",
                dedup_key="dedup-concurrent",
            )
            await asyncio.gather(
                *(
                    repository.increment_duplicate(
                        "INV-concurrent", f"ALT-dup-{index}"
                    )
                    for index in range(5)
                )
            )
            alerts, total = await repository.list_alerts(1, 10)
            return alerts, total
        finally:
            await db_module.close_db_pool()

    alerts, total = _run(_run_flow())

    assert total == 1
    assert alerts[0].duplicate_count == 6
    assert alerts[0].target == "web-01"


def test_thousand_duplicate_burst_has_no_lost_increments() -> None:
    async def _run_flow():
        pool = await _fresh_pool()
        repository = PersistenceRepository(pool)
        try:
            await repository.create_alert_with_investigation(
                _alert("ALT-burst"),
                investigation_id="INV-burst",
                dedup_key="dedup-burst",
            )
            await asyncio.gather(
                *(
                    repository.increment_duplicate(
                        "INV-burst", f"ALT-burst-{index}"
                    )
                    for index in range(1000)
                )
            )
            alerts, total = await repository.list_alerts(1, 10)
            totals = await repository.alert_totals()
            record = await repository.get_investigation("INV-burst")
            return alerts, total, totals, record
        finally:
            await db_module.close_db_pool()

    alerts, total, totals, record = _run(_run_flow())

    assert total == 1
    assert alerts[0].duplicate_count == 1001
    assert totals.duplicates_collapsed == 1000
    assert record is not None
    assert len(record.alert_ids) == 1001
    assert len(set(record.alert_ids)) == 1001


def test_repeated_alert_identity_reuses_existing_investigation() -> None:
    async def _run_flow():
        pool = await _fresh_pool()
        repository = PersistenceRepository(pool)
        try:
            first = await repository.create_alert_with_investigation(
                _alert("ALT-same"),
                investigation_id="INV-a",
                dedup_key="k1",
            )
            second = await repository.create_alert_with_investigation(
                _alert("ALT-same"),
                investigation_id="INV-b",
                dedup_key="k2",
            )
            async with pool.acquire() as connection:
                alerts = await connection.fetchval(
                    "SELECT count(*) FROM alerts WHERE alert_id = 'ALT-same'"
                )
                investigations = await connection.fetchval(
                    "SELECT count(*) FROM investigations "
                    "WHERE alert_id = 'ALT-same'"
                )
            return first, second, alerts, investigations
        finally:
            await db_module.close_db_pool()

    first, second, alerts, investigations = _run(_run_flow())

    assert first == "INV-a"
    assert second == "INV-a"
    assert alerts == 1
    assert investigations == 1


def test_report_round_trip() -> None:
    async def _run_flow():
        pool = await _fresh_pool()
        repository = PersistenceRepository(pool)
        try:
            await repository.create_alert_with_investigation(
                _alert("ALT-report"),
                investigation_id="INV-report",
                dedup_key="dedup-report",
            )
            await repository.update_investigation_status("INV-report", "completed")
            report = {
                "results": [{"summary": "ok", "confidence": 0.75}],
                "findings": [{"title": "SSH brute force"}],
                "evidence": [{"event_id": "evt-1"}],
                "outcomes": [{"agent": "os_agent"}],
                "llm_events": [],
                "recommended_actions": [{"action": "Review"}],
            }
            await repository.upsert_report("INV-report", "completed", report)
            await repository.upsert_report("INV-report", "completed", report)
            stored = await repository.get_report("INV-report")
            record = await repository.get_investigation("INV-report")
            return stored, record
        finally:
            await db_module.close_db_pool()

    stored, record = _run(_run_flow())

    assert stored is not None
    assert stored.confidence == 0.75
    assert stored.evidence == [{"event_id": "evt-1"}]
    assert record is not None
    assert record.status == "completed"
    assert record.alert_ids == ["ALT-report"]


def test_admin_seed_is_idempotent_in_database() -> None:
    # Use a unique throwaway username and delete it afterwards: the test must
    # never truncate the users table or leave a stray account next to the
    # administrator seeded from .env.
    username = f"seed-probe-{uuid4().hex[:8]}"

    async def _run_flow():
        pool = await _fresh_pool()
        repository = UserRepository(pool)
        settings = Settings(
            database_url=os.environ["TEST_DATABASE_URL"],
            admin_username=username,
            admin_password="seed-password",
            admin_full_name="Seed Probe",
        )
        try:
            first = await seed_initial_admin(repository, settings)
            second = await seed_initial_admin(repository, settings)
            row = await repository.get_by_username(username)
            return first, second, row
        finally:
            async with pool.acquire() as connection:
                await connection.execute(
                    "DELETE FROM users WHERE username = $1", username
                )
            await db_module.close_db_pool()

    first, second, row = _run(_run_flow())

    assert first is True
    assert second is False
    assert row is not None
    assert row.role == "admin"
