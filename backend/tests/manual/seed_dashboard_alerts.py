"""Seed 10,000 alerts and time the dashboard read path.

Usage:
    DATABASE_URL=postgresql://threatweave:threatweave@localhost:5432/threatweave \
        .venv/bin/python -m tests.manual.seed_dashboard_alerts
"""

from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timedelta, timezone

import asyncpg

from app.core import db as db_module
from app.modules.persistence.repository import PersistenceRepository

ROW_COUNT = 10_000
PAGE_SIZE = 50
TARGET_MILLISECONDS = 3_000


async def seed(pool: asyncpg.Pool, count: int) -> None:
    base = datetime.now(timezone.utc)
    severities = ["critical", "high", "medium", "low", "info"]
    alert_types = [
        "ssh_bruteforce",
        "port_scan",
        "lateral_movement",
        "possible_exfiltration",
        "unusual_traffic",
    ]

    async with pool.acquire() as connection:
        async with connection.transaction():
            for start in range(0, count, 500):
                rows = []
                for index in range(start, min(start + 500, count)):
                    seen = base - timedelta(seconds=index)
                    rows.append(
                        (
                            f"ALT-SEED-{index:06d}",
                            f"rule-{index % 25}",
                            "sigma",
                            alert_types[index % len(alert_types)],
                            severities[index % len(severities)],
                            f"10.0.{index % 255}.{(index * 7) % 255}",
                            f"10.1.{index % 255}.{(index * 3) % 255}",
                            f"asset-{index % 40}",
                            seen,
                            "[]",
                            "{}",
                            1 + (index % 5),
                            seen,
                            seen,
                            f"INV-SEED-{index:06d}",
                            f"dedup-{index:06d}",
                            "completed",
                        )
                    )
                await connection.executemany(
                    "INSERT INTO alerts ("
                    "alert_id, rule_id, rule_type, alert_type, severity, "
                    "source_ip, target_ip, target_asset, event_timestamp, "
                    "evidence, details, duplicate_count, first_seen_at, "
                    "last_seen_at) VALUES "
                    "($1,$2,$3,$4,$5,$6::inet,$7::inet,$8,$9,$10::jsonb,"
                    "$11::jsonb,$12,$13,$14) "
                    "ON CONFLICT (alert_id) DO NOTHING",
                    [row[:14] for row in rows],
                )
                await connection.executemany(
                    "INSERT INTO investigations ("
                    "investigation_id, alert_id, dedup_key, status, "
                    "linked_alert_ids, created_at, updated_at, completed_at) "
                    "VALUES ($1,$2,$3,$4,'{}'::text[],$5,$5,$5) "
                    "ON CONFLICT (investigation_id) DO NOTHING",
                    [
                        (row[14], row[0], row[15], row[16], row[8])
                        for row in rows
                    ],
                )


async def main() -> None:
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn:
        raise SystemExit("DATABASE_URL must be set")

    pool = await db_module.init_db_pool(dsn)
    try:
        await db_module.apply_schema(pool)
        await db_module.verify_schema(pool)

        started = time.perf_counter()
        await seed(pool, ROW_COUNT)
        seed_seconds = time.perf_counter() - started

        repository = PersistenceRepository(pool)
        started = time.perf_counter()
        items, total = await repository.list_alerts(1, PAGE_SIZE)
        totals = await repository.alert_totals()
        read_ms = (time.perf_counter() - started) * 1000

        print(f"Seeded {ROW_COUNT} alerts in {seed_seconds:.2f}s")
        print(f"GET /alerts page 1 → {len(items)} rows of {total} in {read_ms:.0f} ms")
        print(
            "Totals: "
            f"{totals.alerts} alerts, {totals.duplicates_collapsed} duplicates, "
            f"{totals.completed} completed"
        )
        if read_ms > TARGET_MILLISECONDS:
            raise SystemExit(
                f"FAIL: dashboard read took {read_ms:.0f} ms "
                f"(target {TARGET_MILLISECONDS} ms)"
            )
        print(f"PASS: read path under {TARGET_MILLISECONDS} ms")
    finally:
        await db_module.close_db_pool()


if __name__ == "__main__":
    asyncio.run(main())
