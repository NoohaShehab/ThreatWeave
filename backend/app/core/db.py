"""PostgreSQL pool lifecycle, schema bootstrap, and schema verification."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import asyncpg


logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = PROJECT_ROOT / "CREATE_DB.sql"

EXPECTED_COLUMNS: dict[str, set[str]] = {
    "users": {
        "id",
        "username",
        "password_hash",
        "full_name",
        "role",
        "status",
        "created_at",
        "updated_at",
    },
    "alerts": {
        "alert_id",
        "rule_id",
        "rule_type",
        "alert_type",
        "severity",
        "source_ip",
        "target_ip",
        "target_asset",
        "event_timestamp",
        "evidence",
        "details",
        "duplicate_count",
        "first_seen_at",
        "last_seen_at",
    },
    "investigations": {
        "investigation_id",
        "alert_id",
        "dedup_key",
        "status",
        "linked_alert_ids",
        "error",
        "created_at",
        "updated_at",
        "completed_at",
    },
    "reports": {
        "report_id",
        "investigation_id",
        "status",
        "results",
        "findings",
        "evidence",
        "confidence",
        "outcomes",
        "llm_events",
        "recommended_actions",
        "created_at",
    },
    "action_executions": {
        "execution_id",
        "incident_id",
        "action_id",
        "action_type",
        "target",
        "approval_status",
        "approved_by",
        "decision_reason",
        "mode",
        "tool_calls",
        "summary",
        "error",
        "rollback",
        "created_at",
        "updated_at",
        },
    "correlation_findings": {
        "finding_id", "alert_id", "result_id", "agent_id", "agent_key",
        "orchestrator_status", "result_status", "alert_type", "rule_id",
        "rule_type", "severity", "event_time", "event_time_source",
        "ingestion_time", "clock_skew_note", "findings", "evidence_refs",
        "entities", "confidence", "agent_recommended_actions",
        "missing_evidence", "limitations", "details", "idempotency_key",
        "incident_id", "correlation_status",
    },
    "incidents": {
        "incident_id", "title", "severity", "confidence",
        "confidence_rationale", "alert_ids", "finding_ids", "agent_sources",
        "first_observed_time", "last_observed_time", "created_at",
        "updated_at", "summary", "confirmed_facts", "hypotheses",
        "cross_agent_analysis", "impact_assessment", "unconfirmed_impact",
        "missing_information", "rejected_candidates",
        "historical_context_used", "attack_chain", "timeline",
        "relationship_assessments", "uncertain_relationships",
        "recommended_actions", "report", "audit_history",
        "merged_into_incident_id", "merged_source_incident_ids",
    },
    "incident_findings": {"incident_id", "finding_id", "linked_at"},
    "finding_relationships": {
        "relationship_id", "source_finding_id", "target_finding_id",
        "target_incident_id", "status", "relationship_type", "reasoning",
        "supporting_evidence", "contradicting_evidence",
        "shared_entities_contextual", "missing_information", "confidence",
        "assessed_at",
    },
    "uncertain_relationships": {
        "uncertainty_id", "finding_id", "candidate_incident_id",
        "candidate_finding_id", "reason_for_uncertainty",
        "supporting_evidence", "contradicting_evidence", "needed_evidence",
        "recorded_at",
    },
    "incident_recommendations": {
        "action_id", "incident_id", "action_type", "name", "description",
        "target", "reason", "supporting_evidence", "expected_benefit",
        "risks", "prerequisites", "confidence", "approval_status",
        "approved_by", "decision_reason", "decided_at", "created_at",
    },
    "merge_recommendations": {
        "merge_id", "canonical_incident_id", "status", "reasoning",
        "supporting_evidence", "contradicting_evidence", "created_at",
        "decided_by", "decided_at", "decision_reason", "executed_at",
    },
    "merge_recommendation_sources": {"merge_id", "incident_id"},
    "incident_audit": {
        "audit_id", "incident_id", "action", "reason", "alert_ids",
        "finding_ids", "details", "entry_timestamp",
    },
    "correlation_runs": {
        "idempotency_key", "correlation_run_id", "alert_id", "status",
        "result", "created_at",
    },
}

EXPECTED_INDEXES: set[str] = {
    "idx_users_role",
    "idx_alerts_event_timestamp",
    "idx_alerts_severity",
    "idx_alerts_alert_type",
    "idx_investigations_created_at",
    "idx_investigations_status",
    "idx_action_executions_incident_id",
    "idx_action_executions_status",
    "idx_corr_findings_event_time",
    "idx_corr_findings_ingestion_time",
    "idx_corr_findings_alert_id",
    "idx_corr_findings_incident_id",
    "idx_incidents_last_observed",
    "idx_incident_findings_finding",
    "idx_finding_relationships_source",
    "idx_finding_relationships_target_incident",
    "idx_uncertain_finding",
    "idx_recommendations_incident",
    "idx_recommendations_status",
    "idx_merge_canonical",
    "idx_incident_audit_incident",
    "idx_correlation_runs_alert",
}

# Columns declared NOT NULL in CREATE_DB.sql (nullable columns are omitted).
EXPECTED_NOT_NULL: dict[str, set[str]] = {
    "users": {
        "id",
        "username",
        "password_hash",
        "full_name",
        "role",
        "status",
        "created_at",
        "updated_at",
    },
    "alerts": {
        "alert_id",
        "rule_id",
        "rule_type",
        "alert_type",
        "severity",
        "source_ip",
        "event_timestamp",
        "evidence",
        "details",
        "duplicate_count",
        "first_seen_at",
        "last_seen_at",
    },
    "investigations": {
        "investigation_id",
        "alert_id",
        "dedup_key",
        "status",
        "linked_alert_ids",
        "created_at",
        "updated_at",
    },
    "reports": {
        "report_id",
        "investigation_id",
        "status",
        "results",
        "findings",
        "evidence",
        "outcomes",
        "llm_events",
        "recommended_actions",
        "created_at",
    },
    "action_executions": {
        "execution_id",
        "incident_id",
        "action_id",
        "action_type",
        "target",
        "approval_status",
        "mode",
        "tool_calls",
        "summary",
        "created_at",
        "updated_at",},
        
    "correlation_findings": {
        "finding_id", "alert_id", "agent_id", "orchestrator_status",
        "result_status", "event_time_source", "ingestion_time", "findings",
        "evidence_refs", "entities", "confidence",
        "agent_recommended_actions", "missing_evidence", "limitations",
        "details", "idempotency_key", "correlation_status",
    },
    "incidents": {
        "incident_id", "title", "severity", "confidence",
        "confidence_rationale", "alert_ids", "finding_ids", "agent_sources",
        "created_at", "updated_at", "summary", "confirmed_facts",
        "hypotheses", "cross_agent_analysis", "impact_assessment",
        "unconfirmed_impact", "missing_information", "rejected_candidates",
        "historical_context_used", "attack_chain", "timeline",
        "relationship_assessments", "uncertain_relationships",
        "recommended_actions", "report", "audit_history",
        "merged_source_incident_ids",
    },
    "incident_findings": {"incident_id", "finding_id", "linked_at"},
    "finding_relationships": {
        "relationship_id", "source_finding_id", "status",
        "relationship_type", "reasoning", "supporting_evidence",
        "contradicting_evidence", "shared_entities_contextual",
        "missing_information", "confidence", "assessed_at",
    },
    "uncertain_relationships": {
        "uncertainty_id", "finding_id", "reason_for_uncertainty",
        "supporting_evidence", "contradicting_evidence", "needed_evidence",
        "recorded_at",
    },
    "incident_recommendations": {
        "action_id", "incident_id", "action_type", "name", "description",
        "target", "reason", "supporting_evidence", "expected_benefit",
        "risks", "prerequisites", "confidence", "approval_status",
        "created_at",
    },
    "merge_recommendations": {
        "merge_id", "canonical_incident_id", "status", "reasoning",
        "supporting_evidence", "contradicting_evidence", "created_at",
    },
    "merge_recommendation_sources": {"merge_id", "incident_id"},
    "incident_audit": {
        "audit_id", "incident_id", "action", "reason", "alert_ids",
        "finding_ids", "details", "entry_timestamp",
    },
    "correlation_runs": {
        "idempotency_key", "correlation_run_id", "alert_id", "status",
        "result", "created_at",
    },
}

# Minimum constraint counts per table, keyed by pg_constraint.contype:
# p = primary key, u = unique, f = foreign key, c = check.
EXPECTED_CONSTRAINTS: dict[str, dict[str, int]] = {
    "users": {"p": 1, "u": 1, "c": 4},
    "alerts": {"p": 1, "c": 1},
    "investigations": {"p": 1, "u": 1, "f": 1, "c": 1},
    "reports": {"p": 1, "u": 1, "f": 1, "c": 2},
    "action_executions": {"p": 1, "u": 1, "c": 2},
    "correlation_findings": {"p": 1, "c": 3},
    "incidents": {"p": 1, "f": 1, "c": 2},
    "incident_findings": {"p": 1, "f": 2},
    "finding_relationships": {"p": 1, "f": 3, "c": 3},
    "uncertain_relationships": {"p": 1, "f": 3},
    "incident_recommendations": {"p": 1, "f": 1, "c": 3},
    "merge_recommendations": {"p": 1, "f": 1, "c": 1},
    "merge_recommendation_sources": {"p": 1, "f": 2},
    "incident_audit": {"p": 1, "f": 1, "c": 1},
    "correlation_runs": {"p": 1},
}

CONSTRAINT_LABELS: dict[str, str] = {
    "p": "primary key",
    "u": "unique",
    "f": "foreign key",
    "c": "check",
}

_pool: asyncpg.Pool | None = None


async def init_db_pool(
    dsn: str | None = None,
    *,
    min_size: int = 1,
    max_size: int = 10,
) -> asyncpg.Pool:
    """Create the shared asyncpg pool (idempotent)."""

    global _pool

    if _pool is not None:
        return _pool

    from app.core.config import get_settings

    target = dsn or get_settings().database_url
    if not target.strip():
        raise RuntimeError(
            "DATABASE_URL is not configured; durable persistence is disabled"
        )

    _pool = await asyncpg.create_pool(
        dsn=target,
        min_size=min_size,
        max_size=max_size,
    )
    return _pool


async def close_db_pool() -> None:
    """Close the shared pool if one exists."""

    global _pool

    if _pool is not None:
        await _pool.close()
        _pool = None


def get_pool() -> asyncpg.Pool | None:
    """Return the shared pool, or None when durability is not configured."""

    return _pool


def _require_pool(pool: asyncpg.Pool | None = None) -> asyncpg.Pool:
    resolved = pool or _pool
    if resolved is None:
        raise RuntimeError("PostgreSQL pool is not initialised")
    return resolved


@asynccontextmanager
async def transaction(
    pool: asyncpg.Pool | None = None,
) -> AsyncIterator[asyncpg.Connection]:
    """Yield a connection inside a transaction, committing on success."""

    async with _require_pool(pool).acquire() as connection:
        async with connection.transaction():
            yield connection


async def apply_schema(pool: asyncpg.Pool | None = None) -> None:
    """Execute CREATE_DB.sql (idempotent) against the target database."""

    script = SCHEMA_PATH.read_text(encoding="utf-8")
    async with _require_pool(pool).acquire() as connection:
        await connection.execute(script)
    logger.info("Applied durable schema from %s", SCHEMA_PATH.name)


async def verify_schema(pool: asyncpg.Pool | None = None) -> None:
    """Fail fast when the live schema does not match the expected shape."""

    async with _require_pool(pool).acquire() as connection:
        column_rows = await connection.fetch(
            "SELECT table_name, column_name, is_nullable "
            "FROM information_schema.columns "
            "WHERE table_schema = current_schema()"
        )
        index_rows = await connection.fetch(
            "SELECT indexname FROM pg_indexes "
            "WHERE schemaname = current_schema()"
        )
        constraint_rows = await connection.fetch(
            "SELECT rel.relname AS table_name, con.contype AS contype "
            "FROM pg_constraint con "
            "JOIN pg_class rel ON rel.oid = con.conrelid "
            "JOIN pg_namespace ns ON ns.oid = rel.relnamespace "
            "WHERE ns.nspname = current_schema()"
        )

    found: dict[str, set[str]] = {}
    not_null: dict[str, set[str]] = {}
    for row in column_rows:
        table = _row_value(row, "table_name")
        column = _row_value(row, "column_name")
        if table is None or column is None:
            continue
        found.setdefault(str(table), set()).add(str(column))
        if str(_row_value(row, "is_nullable") or "").upper() == "NO":
            not_null.setdefault(str(table), set()).add(str(column))

    found_indexes = {
        str(value)
        for row in index_rows
        if (value := _row_value(row, "indexname")) is not None
    }

    constraint_counts: dict[str, dict[str, int]] = {}
    for row in constraint_rows:
        table = _row_value(row, "table_name")
        contype = _row_value(row, "contype")
        if table is None or contype is None:
            continue
        if isinstance(contype, (bytes, bytearray)):
            contype = contype.decode("utf-8", "ignore")
        bucket = constraint_counts.setdefault(str(table), {})
        code = str(contype)
        bucket[code] = bucket.get(code, 0) + 1

    problems: list[str] = []
    for table, expected in EXPECTED_COLUMNS.items():
        actual = found.get(table)
        if not actual:
            problems.append(f"missing table: {table}")
            continue
        missing = sorted(expected - actual)
        if missing:
            problems.append(f"{table} missing columns: {', '.join(missing)}")

        missing_not_null = sorted(EXPECTED_NOT_NULL.get(table, set()) - not_null.get(table, set()))
        if missing_not_null:
            problems.append(
                f"{table} missing NOT NULL on: {', '.join(missing_not_null)}"
            )

        for code, minimum in EXPECTED_CONSTRAINTS.get(table, {}).items():
            present = constraint_counts.get(table, {}).get(code, 0)
            if present < minimum:
                label = CONSTRAINT_LABELS.get(code, code)
                problems.append(
                    f"{table} missing {label} constraints "
                    f"(expected at least {minimum}, found {present})"
                )

    missing_indexes = sorted(EXPECTED_INDEXES - found_indexes)
    if missing_indexes:
        problems.append(f"missing indexes: {', '.join(missing_indexes)}")

    if problems:
        detail = "; ".join(problems)
        raise RuntimeError(f"Durable schema verification failed: {detail}")

    logger.info("Durable schema verified (%d tables)", len(EXPECTED_COLUMNS))


def _row_value(row: Any, key: str) -> Any:
    """Read a column from an asyncpg Record or a plain mapping (tests)."""

    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return None
