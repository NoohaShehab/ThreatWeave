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
from app.schemas.incidents import (
    IncidentDetail,
    IncidentSummary,
    LinkedInvestigationSummary,
)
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
                    "  SELECT alert_id FROM investigations "
                    "  WHERE investigation_id = $1 "
                    "    AND alert_id <> $3::text "
                    "    AND NOT ($3::text = ANY(linked_alert_ids)) "
                    "  FOR UPDATE"
                    ") RETURNING duplicate_count",
                    investigation_id,
                    now,
                    alert_id,
                )
                if count is None:
                    existing_count = await connection.fetchval(
                        "SELECT a.duplicate_count "
                        "FROM investigations i "
                        "JOIN alerts a ON a.alert_id = i.alert_id "
                        "WHERE i.investigation_id = $1",
                        investigation_id,
                    )
                    return int(existing_count) if existing_count is not None else None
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
        return int(count)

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
        *,
        severity: str | None = None,
        alert_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        search: str | None = None,
    ) -> tuple[list[AlertRow], int]:
        where_clauses: list[str] = []
        params: list[Any] = []

        if severity and severity.strip() and severity.strip().lower() != "all":
            params.append(severity.strip().lower())
            where_clauses.append(f"LOWER(a.severity) = ${len(params)}")
        if alert_type and alert_type.strip():
            params.append(f"%{alert_type.strip()}%")
            where_clauses.append(f"a.alert_type ILIKE ${len(params)}")
        if start_time is not None:
            params.append(start_time)
            where_clauses.append(f"a.event_timestamp >= ${len(params)}")
        if end_time is not None:
            params.append(end_time)
            where_clauses.append(f"a.event_timestamp <= ${len(params)}")
        if search and search.strip():
            params.append(f"%{search.strip()}%")
            idx = len(params)
            where_clauses.append(
                f"(a.alert_id ILIKE ${idx} "
                f"OR a.alert_type ILIKE ${idx} "
                f"OR a.source_ip::text ILIKE ${idx} "
                f"OR COALESCE(a.target_asset, '') ILIKE ${idx} "
                f"OR COALESCE(a.target_ip::text, '') ILIKE ${idx} "
                f"OR COALESCE(a.details->>'rule_title', '') ILIKE ${idx})"
            )

        where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        async with self._pool.acquire() as connection:
            total = int(
                await connection.fetchval(
                    f"SELECT count(*) FROM alerts a{where_sql}",
                    *params,
                )
                or 0
            )
            page = clamp_page(page, total, page_size)
            offset = (page - 1) * page_size
            limit_idx = len(params) + 1
            offset_idx = len(params) + 2
            rows = await connection.fetch(
                "SELECT a.alert_id, a.rule_id, a.alert_type, a.severity, a.source_ip, "
                "a.target_asset, a.target_ip, a.event_timestamp, a.details, "
                "a.duplicate_count, i.investigation_id, i.status, r.confidence "
                "FROM alerts a "
                "LEFT JOIN investigations i ON i.alert_id = a.alert_id "
                "LEFT JOIN reports r ON r.investigation_id = i.investigation_id"
                f"{where_sql} "
                "ORDER BY a.event_timestamp DESC, a.alert_id DESC "
                f"LIMIT ${limit_idx} OFFSET ${offset_idx}",
                *params,
                page_size,
                offset,
            )
        items = [_row_to_alert_row(row) for row in rows]
        return items, total

    async def get_alert_enrichments(
        self,
        alert_ids: list[str],
    ) -> dict[str, dict[str, Any]]:
        """Look up investigation status, confidence, and duplicate counts for alert IDs."""

        if not alert_ids:
            return {}
        async with self._pool.acquire() as connection:
            rows = await connection.fetch(
                "SELECT a.alert_id, a.duplicate_count, i.investigation_id, "
                "i.status, r.confidence "
                "FROM alerts a "
                "LEFT JOIN investigations i ON i.alert_id = a.alert_id "
                "LEFT JOIN reports r ON r.investigation_id = i.investigation_id "
                "WHERE a.alert_id = ANY($1::text[])",
                alert_ids,
            )
        return {
            str(row["alert_id"]): {
                "duplicate_count": int(row["duplicate_count"] or 1),
                "investigation_id": row["investigation_id"],
                "status": row["status"],
                "confidence": row["confidence"],
            }
            for row in rows
        }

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
        *,
        status: str | None = None,
        search: str | None = None,
    ) -> tuple[list[InvestigationRecord], int]:
        where_clauses: list[str] = []
        params: list[Any] = []

        if status and status.strip() and status.strip().lower() != "all":
            params.append(status.strip().lower())
            where_clauses.append(f"LOWER(i.status) = ${len(params)}")
        if search and search.strip():
            params.append(f"%{search.strip()}%")
            idx = len(params)
            where_clauses.append(
                f"(i.investigation_id ILIKE ${idx} "
                f"OR i.dedup_key ILIKE ${idx} "
                f"OR i.alert_id ILIKE ${idx} "
                f"OR i.linked_alert_ids::text ILIKE ${idx} "
                f"OR a.rule_id ILIKE ${idx} "
                f"OR a.alert_type ILIKE ${idx} "
                f"OR a.source_ip::text ILIKE ${idx} "
                f"OR COALESCE(a.target_asset, '') ILIKE ${idx} "
                f"OR a.details::text ILIKE ${idx})"
            )

        where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        async with self._pool.acquire() as connection:
            total = int(
                await connection.fetchval(
                    "SELECT count(*) FROM investigations i "
                    "JOIN alerts a ON a.alert_id = i.alert_id"
                    f"{where_sql}",
                    *params,
                )
                or 0
            )
            page = clamp_page(page, total, page_size)
            offset = (page - 1) * page_size
            limit_idx = len(params) + 1
            offset_idx = len(params) + 2
            rows = await connection.fetch(
                f"SELECT i.*, {_ALERT_COLUMNS} "
                "FROM investigations i "
                "JOIN alerts a ON a.alert_id = i.alert_id"
                f"{where_sql} "
                "ORDER BY i.created_at DESC, i.investigation_id DESC "
                f"LIMIT ${limit_idx} OFFSET ${offset_idx}",
                *params,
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

    # -------------------------------------------------------------- incidents

    async def upsert_incident(
        self,
        incident: dict[str, Any],
    ) -> None:
        """Persist or update an incident in main's PostgreSQL incidents table."""

        now = datetime.now(timezone.utc)
        created_at = incident.get("created_at") or now
        updated_at = incident.get("updated_at") or now
        report_payload = dict(incident.get("report") or incident.get("details") or {})
        if incident.get("status"):
            report_payload.setdefault(
                "analyst_status", str(incident["status"]).upper()
            )
        async with self._pool.acquire() as connection:
            await connection.execute(
                "INSERT INTO incidents ("
                "incident_id, title, severity, confidence, confidence_rationale, "
                "alert_ids, finding_ids, agent_sources, first_observed_time, "
                "last_observed_time, created_at, updated_at, summary, "
                "confirmed_facts, hypotheses, cross_agent_analysis, "
                "impact_assessment, unconfirmed_impact, missing_information, "
                "rejected_candidates, historical_context_used, attack_chain, "
                "timeline, relationship_assessments, uncertain_relationships, "
                "recommended_actions, report, audit_history"
                ") VALUES ("
                "$1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,"
                "$11,$12,$13,$14::jsonb,$15::jsonb,$16,$17,$18::jsonb,"
                "$19::jsonb,$20::jsonb,$21,$22::jsonb,$23::jsonb,$24::jsonb,"
                "$25::jsonb,$26::jsonb,$27::jsonb,$28::jsonb"
                ") ON CONFLICT (incident_id) DO UPDATE SET "
                "title = EXCLUDED.title, summary = EXCLUDED.summary, "
                "severity = EXCLUDED.severity, "
                "confidence = EXCLUDED.confidence, "
                "confidence_rationale = EXCLUDED.confidence_rationale, "
                "alert_ids = EXCLUDED.alert_ids, "
                "finding_ids = EXCLUDED.finding_ids, "
                "agent_sources = EXCLUDED.agent_sources, "
                "confirmed_facts = EXCLUDED.confirmed_facts, "
                "hypotheses = EXCLUDED.hypotheses, "
                "cross_agent_analysis = EXCLUDED.cross_agent_analysis, "
                "impact_assessment = EXCLUDED.impact_assessment, "
                "unconfirmed_impact = EXCLUDED.unconfirmed_impact, "
                "missing_information = EXCLUDED.missing_information, "
                "attack_chain = EXCLUDED.attack_chain, "
                "timeline = EXCLUDED.timeline, "
                "relationship_assessments = EXCLUDED.relationship_assessments, "
                "recommended_actions = EXCLUDED.recommended_actions, "
                "report = EXCLUDED.report, "
                "audit_history = EXCLUDED.audit_history, "
                "first_observed_time = EXCLUDED.first_observed_time, "
                "last_observed_time = EXCLUDED.last_observed_time, "
                "updated_at = EXCLUDED.updated_at",
                incident["incident_id"],
                incident["title"],
                str(incident.get("severity", "MEDIUM")).upper(),
                float(incident.get("confidence", 0.5)),
                incident.get("confidence_rationale", ""),
                json.dumps(list(incident.get("alert_ids") or [])),
                json.dumps(list(incident.get("finding_ids") or [])),
                json.dumps(list(incident.get("agent_sources") or [])),
                incident.get("first_observed_time"),
                incident.get("last_observed_time"),
                created_at,
                updated_at,
                incident.get("summary", ""),
                json.dumps(incident.get("confirmed_facts") or []),
                json.dumps(incident.get("hypotheses") or []),
                incident.get("cross_agent_analysis", ""),
                incident.get("impact_assessment", ""),
                json.dumps(incident.get("unconfirmed_impact") or []),
                json.dumps(incident.get("missing_information") or []),
                json.dumps(incident.get("rejected_candidates") or []),
                incident.get("historical_context_used", ""),
                json.dumps(incident.get("attack_chain") or []),
                json.dumps(incident.get("timeline") or []),
                json.dumps(
                    incident.get("relationship_assessments")
                    or incident.get("evidence")
                    or []
                ),
                json.dumps(incident.get("uncertain_relationships") or []),
                json.dumps(incident.get("recommended_actions") or []),
                json.dumps(report_payload),
                json.dumps(incident.get("audit_history") or []),
            )

    async def list_incidents(
        self,
        page: int,
        page_size: int,
        *,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
    ) -> tuple[list[IncidentSummary], int]:
        where_clauses: list[str] = []
        params: list[Any] = []

        if status and status.strip() and status.strip().lower() != "all":
            params.append(status.strip().upper())
            where_clauses.append(
                "(CASE WHEN inc.merged_into_incident_id IS NOT NULL THEN 'MERGED' "
                "ELSE COALESCE(inc.report->>'analyst_status', 'OPEN') END) "
                f"= ${len(params)}"
            )
        if severity and severity.strip() and severity.strip().lower() != "all":
            params.append(severity.strip().upper())
            where_clauses.append(f"UPPER(inc.severity) = ${len(params)}")
        if search and search.strip():
            params.append(f"%{search.strip()}%")
            idx = len(params)
            where_clauses.append(
                f"(inc.incident_id ILIKE ${idx} "
                f"OR inc.title ILIKE ${idx} "
                f"OR inc.summary ILIKE ${idx} "
                f"OR inc.alert_ids::text ILIKE ${idx})"
            )

        where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        async with self._pool.acquire() as connection:
            total = int(
                await connection.fetchval(
                    f"SELECT count(*) FROM incidents inc{where_sql}",
                    *params,
                )
                or 0
            )
            page = clamp_page(page, total, page_size)
            offset = (page - 1) * page_size
            limit_idx = len(params) + 1
            offset_idx = len(params) + 2
            rows = await connection.fetch(
                "SELECT inc.incident_id, inc.title, inc.summary, inc.severity, "
                "inc.confidence, inc.alert_ids, inc.finding_ids, "
                "inc.agent_sources, inc.first_observed_time, "
                "inc.last_observed_time, inc.created_at, inc.updated_at, "
                "inc.report, inc.merged_into_incident_id, "
                "COALESCE((SELECT array_agg(DISTINCT inv.investigation_id) "
                "  FROM investigations inv "
                "  WHERE inv.alert_id = ANY("
                "    ARRAY(SELECT jsonb_array_elements_text(COALESCE(inc.alert_ids, '[]'::jsonb)))"
                "  )), '{}'::text[]) AS resolved_investigation_ids "
                "FROM incidents inc"
                f"{where_sql} "
                "ORDER BY inc.updated_at DESC, inc.incident_id DESC "
                f"LIMIT ${limit_idx} OFFSET ${offset_idx}",
                *params,
                page_size,
                offset,
            )

        return [_row_to_incident_summary(row) for row in rows], total

    async def get_incident(self, incident_id: str) -> IncidentDetail | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT * FROM incidents WHERE incident_id = $1",
                incident_id,
            )
            if row is None:
                return None

            alert_ids = [str(item) for item in _json_load(row["alert_ids"], [])]

            alert_rows = []
            if alert_ids:
                alert_rows = await connection.fetch(
                    "SELECT a.alert_id, a.rule_id, a.alert_type, a.severity, a.source_ip, "
                    "a.target_asset, a.target_ip, a.event_timestamp, a.details, "
                    "a.duplicate_count, i.investigation_id, i.status, r.confidence "
                    "FROM alerts a "
                    "LEFT JOIN investigations i ON i.alert_id = a.alert_id "
                    "LEFT JOIN reports r ON r.investigation_id = i.investigation_id "
                    "WHERE a.alert_id = ANY($1::text[]) "
                    "ORDER BY a.event_timestamp DESC",
                    alert_ids,
                )

            inv_rows = []
            if alert_ids:
                inv_rows = await connection.fetch(
                    "SELECT i.investigation_id, i.alert_id, i.status, i.created_at, "
                    "i.completed_at, r.confidence, r.findings, r.recommended_actions "
                    "FROM investigations i "
                    "LEFT JOIN reports r ON r.investigation_id = i.investigation_id "
                    "WHERE i.alert_id = ANY($1::text[]) "
                    "ORDER BY i.created_at DESC",
                    alert_ids,
                )

        linked_alerts = [_row_to_alert_row(item) for item in alert_rows]
        linked_investigations = [
            LinkedInvestigationSummary(
                investigation_id=item["investigation_id"],
                alert_id=item["alert_id"],
                status=item["status"],
                confidence=item["confidence"],
                findings=_json_load(item["findings"], []),
                recommended_actions=_json_load(item["recommended_actions"], []),
                created_at=item["created_at"],
                completed_at=item["completed_at"],
            )
            for item in inv_rows
        ]
        return _row_to_incident_detail(
            row,
            linked_alerts=linked_alerts,
            linked_investigations=linked_investigations,
        )

    async def update_incident_status(
        self,
        incident_id: str,
        new_status: str,
        *,
        actor_username: str,
        reason: str | None = None,
    ) -> IncidentDetail | None:
        now = datetime.now(timezone.utc)
        normalized_status = new_status.strip().upper()

        async with self._pool.acquire() as connection:
            async with connection.transaction():
                existing = await connection.fetchrow(
                    "SELECT report, audit_history, merged_into_incident_id "
                    "FROM incidents WHERE incident_id = $1 FOR UPDATE",
                    incident_id,
                )
                if existing is None:
                    return None

                report_data = _json_load(existing["report"], {})
                if not isinstance(report_data, dict):
                    report_data = {}
                previous_status = (
                    "MERGED"
                    if existing["merged_into_incident_id"] is not None
                    else str(report_data.get("analyst_status") or "OPEN").upper()
                )
                report_data["analyst_status"] = normalized_status

                audit_history = list(_json_load(existing["audit_history"], []))
                if normalized_status == "CLOSED":
                    action_name = "CLOSED"
                elif previous_status == "CLOSED" and normalized_status != "CLOSED":
                    action_name = "REOPENED"
                else:
                    action_name = "UPDATED"

                audit_entry = {
                    "timestamp": now.isoformat(),
                    "action": action_name,
                    "reason": (reason or "").strip()
                    or f"Status changed from {previous_status} to {normalized_status} by {actor_username}.",
                    "alert_ids": [],
                    "finding_ids": [],
                    "details": {
                        "previous_status": previous_status,
                        "new_status": normalized_status,
                        "updated_by": actor_username,
                    },
                }
                audit_history.append(audit_entry)

                await connection.execute(
                    "UPDATE incidents "
                    "SET report = $2::jsonb, updated_at = $3::timestamptz, "
                    "audit_history = $4::jsonb "
                    "WHERE incident_id = $1",
                    incident_id,
                    json.dumps(report_data),
                    now,
                    json.dumps(audit_history),
                )

        return await self.get_incident(incident_id)


def _dump(value: Any) -> Any:
    return value


def _row_to_alert_row(row: Any) -> AlertRow:
    details = _json_load(row.get("details") if hasattr(row, "get") else row["details"], {})
    if not isinstance(details, dict):
        details = {}
    rule_id = row.get("rule_id") if hasattr(row, "get") else None
    return AlertRow(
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
        rule_id=rule_id,
        rule_title=details.get("rule_title") if isinstance(details.get("rule_title"), str) else None,
        target_ip=str(row["target_ip"]) if row["target_ip"] is not None else None,
        target_asset=row["target_asset"],
        description=details.get("description") if isinstance(details.get("description"), str) else None,
    )


def _merge_str_lists(*lists: Any) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for items in lists:
        if not items:
            continue
        for item in items:
            text = str(item)
            if text and text not in seen:
                seen.add(text)
                merged.append(text)
    return merged


def _incident_status_from_row(row: Any) -> str:
    merged_into = (
        row.get("merged_into_incident_id")
        if hasattr(row, "get")
        else row["merged_into_incident_id"]
    )
    if merged_into is not None:
        return "MERGED"
    report_data = _json_load(
        row.get("report") if hasattr(row, "get") else row["report"], {}
    )
    if isinstance(report_data, dict):
        analyst_status = report_data.get("analyst_status")
        if isinstance(analyst_status, str) and analyst_status.strip():
            return analyst_status.strip().upper()
    return "OPEN"


def _row_to_incident_summary(row: Any) -> IncidentSummary:
    alert_ids = [str(item) for item in _json_load(row["alert_ids"], [])]
    resolved_inv_ids = (
        list(row["resolved_investigation_ids"] or [])
        if hasattr(row, "get") and row.get("resolved_investigation_ids") is not None
        else []
    )
    investigation_ids = _merge_str_lists(resolved_inv_ids)
    finding_ids = [str(item) for item in _json_load(row["finding_ids"], [])]
    agent_sources = [str(item) for item in _json_load(row["agent_sources"], [])]
    return IncidentSummary(
        incident_id=row["incident_id"],
        title=row["title"],
        summary=row["summary"] or "",
        severity=row["severity"],
        status=_incident_status_from_row(row),  # type: ignore[arg-type]
        confidence=float(row["confidence"] if row["confidence"] is not None else 0.5),
        alert_ids=alert_ids,
        investigation_ids=investigation_ids,
        finding_ids=finding_ids,
        linked_alerts_count=len(alert_ids),
        linked_investigations_count=len(investigation_ids) or len(finding_ids),
        agent_sources=agent_sources,
        first_observed_time=row["first_observed_time"],
        last_observed_time=row["last_observed_time"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_incident_detail(
    row: Any,
    *,
    linked_alerts: list[AlertRow],
    linked_investigations: list[LinkedInvestigationSummary],
) -> IncidentDetail:
    alert_ids = [str(item) for item in _json_load(row["alert_ids"], [])]
    investigation_ids = _merge_str_lists(
        [inv.investigation_id for inv in linked_investigations],
    )
    finding_ids = [str(item) for item in _json_load(row["finding_ids"], [])]
    agent_sources = [str(item) for item in _json_load(row["agent_sources"], [])]
    report_data = _json_load(row["report"], {})
    if not isinstance(report_data, dict):
        report_data = {}
    return IncidentDetail(
        incident_id=row["incident_id"],
        title=row["title"],
        summary=row["summary"] or "",
        severity=row["severity"],
        status=_incident_status_from_row(row),  # type: ignore[arg-type]
        confidence=float(row["confidence"] if row["confidence"] is not None else 0.5),
        confidence_rationale=row["confidence_rationale"] or "",
        alert_ids=alert_ids,
        investigation_ids=investigation_ids,
        finding_ids=finding_ids,
        linked_alerts_count=len(alert_ids),
        linked_investigations_count=len(linked_investigations) or len(investigation_ids) or len(finding_ids),
        agent_sources=agent_sources,
        first_observed_time=row["first_observed_time"],
        last_observed_time=row["last_observed_time"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        confirmed_facts=_json_load(row["confirmed_facts"], []),
        hypotheses=_json_load(row["hypotheses"], []),
        cross_agent_analysis=row["cross_agent_analysis"] or "",
        impact_assessment=row["impact_assessment"] or "",
        unconfirmed_impact=_json_load(row["unconfirmed_impact"], []),
        missing_information=_json_load(row["missing_information"], []),
        attack_chain=_json_load(row["attack_chain"], []),
        timeline=_json_load(row["timeline"], []),
        evidence=_json_load(row["relationship_assessments"], []),
        recommended_actions=_json_load(row["recommended_actions"], []),
        audit_history=_json_load(row["audit_history"], []),
        details=report_data,
        linked_alerts=linked_alerts,
        linked_investigations=linked_investigations,
    )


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
