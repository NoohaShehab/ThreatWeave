"""Durable dashboard persistence: alerts, investigations, and reports."""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from typing import Any

import asyncpg

from app.core.db import get_pool
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.dashboard import AlertRow, AlertTotals, ReportPayload
from app.schemas.queue import InvestigationRecord, InvestigationStatus


TERMINAL_STATUSES = ("completed", "partial", "failed")


_INSERT_ALERT_SQL = (
    "INSERT INTO alerts ("
    "alert_id, rule_id, rule_type, alert_type, severity, "
    "source_ip, target_ip, target_asset, event_timestamp, "
    "evidence, details, duplicate_count, first_seen_at, last_seen_at"
    ") VALUES ($1,$2,$3,$4,$5,$6::inet,$7::inet,$8,$9,"
    "$10::jsonb,$11::jsonb,1,$12,$12) "
    "ON CONFLICT (alert_id) DO NOTHING"
)

_INSERT_INVESTIGATION_SQL = (
    "INSERT INTO investigations ("
    "investigation_id, alert_id, dedup_key, status, "
    "linked_alert_ids, created_at, updated_at"
    ") VALUES ($1,$2,$3,'queued','{}'::text[],$4,$4) "
    "ON CONFLICT DO NOTHING"
)

_UPDATE_STATUS_SQL = (
    "UPDATE investigations SET status = $2, "
    "updated_at = $3::timestamptz, "
    "completed_at = CASE WHEN $4::boolean "
    "THEN COALESCE(completed_at, $3::timestamptz) "
    "ELSE completed_at END, "
    "error = COALESCE($5, error) "
    "WHERE investigation_id = $1"
)

_UPSERT_REPORT_SQL = (
    "INSERT INTO reports ("
    "investigation_id, status, results, findings, evidence, "
    "confidence, outcomes, llm_events, recommended_actions"
    ") VALUES ($1,$2,$3::jsonb,$4::jsonb,$5::jsonb,$6,$7::jsonb,"
    "$8::jsonb,$9::jsonb) "
    "ON CONFLICT (investigation_id) DO UPDATE SET "
    "status = EXCLUDED.status, results = EXCLUDED.results, "
    "findings = EXCLUDED.findings, evidence = EXCLUDED.evidence, "
    "confidence = EXCLUDED.confidence, outcomes = EXCLUDED.outcomes, "
    "llm_events = EXCLUDED.llm_events, "
    "recommended_actions = EXCLUDED.recommended_actions"
)


def _json_load(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value


def _target_label(target_asset: str | None, target_ip: Any) -> str | None:
    if target_asset:
        return target_asset
    if target_ip is not None:
        return str(target_ip)
    return "unknown"


def clamp_page(page: int, total: int, page_size: int) -> int:
    """Return the requested page bounded to the last available page."""

    total_pages = math.ceil(total / page_size) if total else 1
    return min(max(page, 1), total_pages)


def _row_primary_alert(row: Any) -> AlertSchema:
    return AlertSchema(
        alert_id=row["alert_id"],
        rule_id=row["rule_id"],
        rule_type=row["rule_type"],
        alert_type=row["alert_type"],
        severity=row["severity"],
        timestamp=row["event_timestamp"],
        source=Source(ip=str(row["source_ip"])),
        target=Target(
            ip=str(row["target_ip"]) if row["target_ip"] is not None else None,
            asset=row["target_asset"],
        ),
        evidence=_json_load(row["evidence"], []),
        details=_json_load(row["details"], {}),
    )


def _row_to_investigation(row: Any) -> InvestigationRecord:
    primary = _row_primary_alert(row)
    linked = list(row["linked_alert_ids"] or [])
    raw_report = row.get("report_payload") if hasattr(row, "get") else None
    report = _json_load(raw_report, None) if raw_report is not None else None
    return InvestigationRecord(
        investigation_id=row["investigation_id"],
        dedup_key=row["dedup_key"],
        status=row["status"],
        alert_ids=[primary.alert_id, *linked],
        primary_alert=primary,
        progress=[],
        report=report,
        error=row["error"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        completed_at=row["completed_at"],
    )


class PersistenceRepository:
    """Parameterised SQL for the durable dashboard records."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    # ---------------------------------------------------------------- writes

    async def create_alert_with_investigation(
        self,
        alert: AlertSchema,
        *,
        investigation_id: str,
        dedup_key: str,
        created_at: datetime | None = None,
    ) -> str:
        """Insert the alert and its queued investigation, reusing an existing one.

        Returns the investigation that owns the alert. When the same alert
        identity already owns an investigation (a re-ingested or retried
        alert), the existing record is returned instead of raising.
        """

        now = created_at or datetime.now(timezone.utc)
        payload = alert.model_dump(mode="json")
        target_ip = (
            str(alert.target.ip) if alert.target.ip is not None else None
        )
        async with self._pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute(
                    _INSERT_ALERT_SQL,
                    alert.alert_id,
                    alert.rule_id,
                    alert.rule_type,
                    alert.alert_type,
                    alert.severity,
                    str(alert.source.ip),
                    target_ip,
                    alert.target.asset,
                    alert.timestamp,
                    json.dumps(payload["evidence"]),
                    json.dumps(payload["details"]),
                    now,
                )
                await connection.execute(
                    _INSERT_INVESTIGATION_SQL,
                    investigation_id,
                    alert.alert_id,
                    dedup_key,
                    now,
                )
                owner = await connection.fetchval(
                    "SELECT investigation_id FROM investigations "
                    "WHERE alert_id = $1",
                    alert.alert_id,
                )
        return str(owner) if owner is not None else investigation_id

    async def increment_duplicate(
        self,
        investigation_id: str,
        alert_id: str,
        *,
        seen_at: datetime | None = None,
    ) -> int | None:
        """Increment the primary alert count and link the duplicate atomically."""

        now = seen_at or datetime.now(timezone.utc)
        async with self._pool.acquire() as connection:
            async with connection.transaction():
                count = await connection.fetchval(
                    "UPDATE alerts SET duplicate_count = duplicate_count + 1, "
                    "last_seen_at = $2::timestamptz "
                    "WHERE alert_id = ("
                    "  SELECT alert_id FROM investigations WHERE investigation_id = $1"
                    ") RETURNING duplicate_count",
                    investigation_id,
                    now,
                )
                await connection.execute(
                    "UPDATE investigations SET "
                    "linked_alert_ids = CASE "
                    "  WHEN $2::text = ANY(linked_alert_ids) "
                    "  THEN linked_alert_ids "
                    "  ELSE array_append(linked_alert_ids, $2::text) END, "
                    "updated_at = $3::timestamptz "
                    "WHERE investigation_id = $1",
                    investigation_id,
                    alert_id,
                    now,
                )
        return int(count) if count is not None else None

    async def update_investigation_status(
        self,
        investigation_id: str,
        status: InvestigationStatus,
        *,
        error: str | None = None,
        updated_at: datetime | None = None,
    ) -> None:
        now = updated_at or datetime.now(timezone.utc)
        terminal = status in TERMINAL_STATUSES
        async with self._pool.acquire() as connection:
            await connection.execute(
                _UPDATE_STATUS_SQL,
                investigation_id,
                status,
                now,
                terminal,
                error,
            )

    async def upsert_report(
        self,
        investigation_id: str,
        status: InvestigationStatus,
        report: dict[str, Any],
    ) -> None:
        payload = _report_columns(investigation_id, status, report)
        async with self._pool.acquire() as connection:
            await connection.execute(_UPSERT_REPORT_SQL, *payload)

    async def finish_investigation(
        self,
        investigation_id: str,
        status: InvestigationStatus,
        report: dict[str, Any],
        *,
        error: str | None = None,
        updated_at: datetime | None = None,
    ) -> None:
        """Persist a terminal status and its report row in one transaction."""

        now = updated_at or datetime.now(timezone.utc)
        terminal = status in TERMINAL_STATUSES
        payload = _report_columns(investigation_id, status, report)
        async with self._pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute(
                    _UPDATE_STATUS_SQL,
                    investigation_id,
                    status,
                    now,
                    terminal,
                    error,
                )
                await connection.execute(_UPSERT_REPORT_SQL, *payload)

    # ----------------------------------------------------------------- reads

    async def list_alerts(
        self,
        page: int,
        page_size: int,
    ) -> tuple[list[AlertRow], int]:
        async with self._pool.acquire() as connection:
            total = int(
                await connection.fetchval("SELECT count(*) FROM alerts") or 0
            )
            page = clamp_page(page, total, page_size)
            offset = (page - 1) * page_size
            rows = await connection.fetch(
                "SELECT a.alert_id, a.alert_type, a.severity, a.source_ip, "
                "a.target_asset, a.target_ip, a.event_timestamp, "
                "a.duplicate_count, i.investigation_id, i.status, r.confidence "
                "FROM alerts a "
                "LEFT JOIN investigations i ON i.alert_id = a.alert_id "
                "LEFT JOIN reports r ON r.investigation_id = i.investigation_id "
                "ORDER BY a.event_timestamp DESC, a.alert_id DESC "
                "LIMIT $1 OFFSET $2",
                page_size,
                offset,
            )
        items = [
            AlertRow(
                alert_id=row["alert_id"],
                alert_type=row["alert_type"],
                severity=row["severity"],
                source_ip=str(row["source_ip"]),
                target=_target_label(row["target_asset"], row["target_ip"]),
                event_timestamp=row["event_timestamp"],
                duplicate_count=row["duplicate_count"],
                investigation_id=row["investigation_id"],
                status=row["status"],
                confidence=row["confidence"],
            )
            for row in rows
        ]
        return items, total

    async def alert_totals(self) -> AlertTotals:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT "
                "(SELECT count(*) FROM alerts) AS alerts, "
                "(SELECT COALESCE(sum(duplicate_count), 0) - count(*) "
                " FROM alerts) AS duplicates_collapsed, "
                "(SELECT count(*) FROM investigations "
                " WHERE status IN ('queued','running')) AS in_progress, "
                "(SELECT count(*) FROM investigations "
                " WHERE status = 'completed') AS completed, "
                "(SELECT count(*) FROM investigations "
                " WHERE status = 'failed') AS failed"
            )
        return AlertTotals(
            alerts=int(row["alerts"]),
            duplicates_collapsed=int(row["duplicates_collapsed"]),
            in_progress=int(row["in_progress"]),
            completed=int(row["completed"]),
            failed=int(row["failed"]),
        )

    async def list_investigations(
        self,
        page: int,
        page_size: int,
    ) -> tuple[list[InvestigationRecord], int]:
        offset = (page - 1) * page_size
        async with self._pool.acquire() as connection:
            total = int(
                await connection.fetchval(
                    "SELECT count(*) FROM investigations"
                )
                or 0
            )
            rows = await connection.fetch(
                f"SELECT i.*, {_ALERT_COLUMNS} "
                "FROM investigations i "
                "JOIN alerts a ON a.alert_id = i.alert_id "
                "ORDER BY i.created_at DESC, i.investigation_id DESC "
                "LIMIT $1 OFFSET $2",
                page_size,
                offset,
            )
        return [_row_to_investigation(row) for row in rows], total

    async def get_investigation(
        self,
        investigation_id: str,
    ) -> InvestigationRecord | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                f"SELECT i.*, {_ALERT_COLUMNS}, "
                "r.report_id, r.status AS report_status, "
                "r.results AS report_results, r.findings AS report_findings, "
                "r.evidence AS report_evidence, "
                "r.confidence AS report_confidence, "
                "r.outcomes AS report_outcomes, "
                "r.llm_events AS report_llm_events, "
                "r.recommended_actions AS report_recommended_actions, "
                "r.created_at AS report_created_at "
                "FROM investigations i "
                "JOIN alerts a ON a.alert_id = i.alert_id "
                "LEFT JOIN reports r ON r.investigation_id = i.investigation_id "
                "WHERE i.investigation_id = $1",
                investigation_id,
            )
        if row is None:
            return None
        return _row_to_investigation(_with_report_payload(row))

    async def get_report(self, investigation_id: str) -> ReportPayload | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT i.investigation_id, i.alert_id, i.status AS investigation_status, "
                "r.status AS report_status, r.results, r.findings, r.evidence, "
                "r.confidence, r.outcomes, r.llm_events, r.recommended_actions, "
                "r.created_at "
                "FROM investigations i "
                "LEFT JOIN reports r ON r.investigation_id = i.investigation_id "
                "WHERE i.investigation_id = $1",
                investigation_id,
            )
        if row is None or row["report_status"] is None:
            return None
        return ReportPayload(
            investigation_id=row["investigation_id"],
            alert_id=row["alert_id"],
            status=row["report_status"],
            confidence=row["confidence"],
            results=_json_load(row["results"], {}),
            findings=_json_load(row["findings"], []),
            evidence=_json_load(row["evidence"], []),
            outcomes=_json_load(row["outcomes"], []),
            llm_events=_json_load(row["llm_events"], []),
            recommended_actions=_json_load(row["recommended_actions"], []),
            created_at=row["created_at"],
        )

    async def get_investigation_status(
        self,
        investigation_id: str,
    ) -> str | None:
        async with self._pool.acquire() as connection:
            return await connection.fetchval(
                "SELECT status FROM investigations WHERE investigation_id = $1",
                investigation_id,
            )


def _dump(value: Any) -> Any:
    return value


_ALERT_COLUMNS = (
    "a.alert_id, a.rule_id, a.rule_type, a.alert_type, a.severity, "
    "a.source_ip, a.target_ip, a.target_asset, a.event_timestamp, "
    "a.evidence, a.details"
)


def _with_report_payload(row: Any) -> dict[str, Any]:
    data = dict(row)
    if data.get("report_id") is not None:
        data["report_payload"] = {
            "status": data.get("report_status") or data.get("status"),
            "results": _json_load(data.get("report_results"), {}),
            "findings": _json_load(data.get("report_findings"), []),
            "evidence": _json_load(data.get("report_evidence"), []),
            "confidence": data.get("report_confidence"),
            "outcomes": _json_load(data.get("report_outcomes"), []),
            "llm_events": _json_load(data.get("report_llm_events"), []),
            "recommended_actions": _json_load(
                data.get("report_recommended_actions"), []
            ),
            "created_at": data.get("report_created_at"),
        }
    return data


def _report_columns(
    investigation_id: str,
    status: InvestigationStatus,
    report: dict[str, Any],
) -> tuple[Any, ...]:
    confidence = _confidence(report)
    return (
        investigation_id,
        status,
        json.dumps(_dump(report.get("results", {}))),
        json.dumps(_dump(_first_agent_list(report, "findings"))),
        json.dumps(_dump(_first_agent_list(report, "evidence"))),
        confidence,
        json.dumps(_dump(report.get("outcomes", []))),
        json.dumps(_dump(report.get("llm_events", []))),
        json.dumps(_dump(_recommended_actions(report))),
    )


def _agent_results(report: dict[str, Any]) -> list[dict[str, Any]]:
    results = report.get("results")
    if not isinstance(results, list):
        return []
    return [item for item in results if isinstance(item, dict)]


def _first_agent_list(report: dict[str, Any], key: str) -> list[Any]:
    for item in _agent_results(report):
        values = item.get(key)
        if isinstance(values, list) and values:
            return values
    direct = report.get(key)
    if isinstance(direct, list):
        return direct
    return []


def _recommended_actions(report: dict[str, Any]) -> list[Any]:
    actions: list[Any] = []
    for item in _agent_results(report):
        values = item.get("recommended_actions")
        if isinstance(values, list):
            actions.extend(values)
    direct = report.get("recommended_actions")
    if isinstance(direct, list):
        actions.extend(direct)
    return actions


def _confidence(report: dict[str, Any]) -> float | None:
    direct = report.get("confidence")
    if isinstance(direct, (int, float)):
        return float(direct)
    scores = [
        float(item["confidence"])
        for item in _agent_results(report)
        if isinstance(item.get("confidence"), (int, float))
    ]
    if scores:
        return max(scores)
    return None


async def get_persistence_repository() -> PersistenceRepository | None:
    """Return a repository when PostgreSQL is configured, else None."""

    pool = get_pool()
    return PersistenceRepository(pool) if pool is not None else None


__all__ = [
    "PersistenceRepository",
    "clamp_page",
    "get_persistence_repository",
]
