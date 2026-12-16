"""Persistence repositories for action approval and execution records."""

from __future__ import annotations

import json
from typing import Any, Protocol

import asyncpg

from app.core.db import get_pool
from app.schemas.approvals import (
    ActionExecutionRecord,
    RollbackSpec,
    ToolCallRecord,
)


class ActionExecutionRepository(Protocol):
    """Storage contract for durable action execution and audit records."""

    async def upsert(self, record: ActionExecutionRecord) -> ActionExecutionRecord: ...

    async def get(
        self, incident_id: str, action_id: str
    ) -> ActionExecutionRecord | None: ...

    async def list_for_incident(
        self, incident_id: str
    ) -> list[ActionExecutionRecord]: ...


class InMemoryActionExecutionRepository:
    """Thread/async-safe in-memory store for tests and non-Postgres local runs."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], ActionExecutionRecord] = {}

    async def upsert(self, record: ActionExecutionRecord) -> ActionExecutionRecord:
        stored = record.model_copy(deep=True)
        self._records[(record.incident_id, record.action_id)] = stored
        return stored.model_copy(deep=True)

    async def get(
        self, incident_id: str, action_id: str
    ) -> ActionExecutionRecord | None:
        record = self._records.get((incident_id, action_id))
        return record.model_copy(deep=True) if record is not None else None

    async def list_for_incident(
        self, incident_id: str
    ) -> list[ActionExecutionRecord]:
        items = [
            rec.model_copy(deep=True)
            for (inc_id, _), rec in self._records.items()
            if inc_id == incident_id
        ]
        items.sort(key=lambda item: item.created_at)
        return items


class PostgresActionExecutionRepository:
    """asyncpg-backed repository for the `action_executions` table."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def upsert(self, record: ActionExecutionRecord) -> ActionExecutionRecord:
        tool_calls_json = json.dumps(
            [tc.model_dump(mode="json") for tc in record.tool_calls]
        )
        rollback_json = (
            json.dumps(record.rollback.model_dump(mode="json"))
            if record.rollback is not None
            else None
        )
        row = await self._pool.fetchrow(
            """
            INSERT INTO action_executions (
                execution_id, incident_id, action_id, action_type, target,
                approval_status, approved_by, decision_reason, mode,
                tool_calls, summary, error, rollback, created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10::jsonb, $11, $12, $13::jsonb, $14, $15
            )
            ON CONFLICT (incident_id, action_id) DO UPDATE SET
                approval_status = EXCLUDED.approval_status,
                approved_by = EXCLUDED.approved_by,
                decision_reason = EXCLUDED.decision_reason,
                mode = EXCLUDED.mode,
                tool_calls = EXCLUDED.tool_calls,
                summary = EXCLUDED.summary,
                error = EXCLUDED.error,
                rollback = EXCLUDED.rollback,
                updated_at = EXCLUDED.updated_at
            RETURNING *
            """,
            record.execution_id,
            record.incident_id,
            record.action_id,
            record.action_type,
            record.target,
            record.approval_status,
            record.approved_by,
            record.decision_reason,
            record.mode,
            tool_calls_json,
            record.summary,
            record.error,
            rollback_json,
            record.created_at,
            record.updated_at,
        )
        return _row_to_record(row)

    async def get(
        self, incident_id: str, action_id: str
    ) -> ActionExecutionRecord | None:
        row = await self._pool.fetchrow(
            """
            SELECT * FROM action_executions
            WHERE incident_id = $1 AND action_id = $2
            """,
            incident_id,
            action_id,
        )
        return _row_to_record(row) if row is not None else None

    async def list_for_incident(
        self, incident_id: str
    ) -> list[ActionExecutionRecord]:
        rows = await self._pool.fetch(
            """
            SELECT * FROM action_executions
            WHERE incident_id = $1
            ORDER BY created_at ASC
            """,
            incident_id,
        )
        return [_row_to_record(row) for row in rows]


def _decode_json(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        return json.loads(value)
    return value


def _row_to_record(row: asyncpg.Record) -> ActionExecutionRecord:
    raw_calls = _decode_json(row["tool_calls"], [])
    raw_rollback = _decode_json(row["rollback"], None)
    return ActionExecutionRecord(
        execution_id=row["execution_id"],
        incident_id=row["incident_id"],
        action_id=row["action_id"],
        action_type=row["action_type"],
        target=row["target"],
        approval_status=row["approval_status"],
        approved_by=row["approved_by"],
        decision_reason=row["decision_reason"],
        mode=row["mode"],
        tool_calls=[ToolCallRecord.model_validate(item) for item in raw_calls],
        summary=row["summary"],
        error=row["error"],
        rollback=(
            RollbackSpec.model_validate(raw_rollback)
            if raw_rollback is not None
            else None
        ),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


_default_memory_repo = InMemoryActionExecutionRepository()


def get_action_execution_repository() -> ActionExecutionRepository:
    """Resolve the active execution repository (Postgres when configured, else memory)."""

    pool = get_pool()
    if pool is None:
        return _default_memory_repo
    return PostgresActionExecutionRepository(pool)
