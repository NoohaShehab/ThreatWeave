"""Redis-backed state store for queued and active investigations."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import WatchError

from app.schemas.queue import InvestigationRecord, InvestigationStatus


INVESTIGATION_KEY_PREFIX = "tw:investigation:"
INVESTIGATION_INDEX_KEY = "tw:investigations:index"
TERMINAL_STATUSES: frozenset[str] = frozenset({"completed", "partial", "failed"})


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def investigation_key(investigation_id: str) -> str:
    """Return the Redis key for an InvestigationRecord."""

    return f"{INVESTIGATION_KEY_PREFIX}{investigation_id}"


class InvestigationStore:
    """Atomic Redis state store for InvestigationRecord objects."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def create(self, record: InvestigationRecord) -> InvestigationRecord:
        """Persist a new InvestigationRecord and register it in the sorted index."""

        key = investigation_key(record.investigation_id)
        payload = record.model_dump_json()
        score = record.created_at.timestamp()

        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.set(key, payload, nx=True)
            pipe.zadd(
                INVESTIGATION_INDEX_KEY,
                {record.investigation_id: score},
            )
            results = await pipe.execute()

        if not results[0]:
            raise ValueError(
                f"Investigation {record.investigation_id} already exists"
            )
        return record

    async def get(self, investigation_id: str) -> InvestigationRecord | None:
        """Fetch an InvestigationRecord by ID, or None if missing."""

        raw = await self._redis.get(investigation_key(investigation_id))
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return InvestigationRecord.model_validate_json(raw)

    async def _mutate(
        self,
        investigation_id: str,
        mutator: Callable[[InvestigationRecord, datetime], InvestigationRecord],
        *,
        max_retries: int = 15,
    ) -> InvestigationRecord | None:
        """Atomically read-modify-write an InvestigationRecord via WATCH/MULTI."""

        key = investigation_key(investigation_id)
        for _ in range(max_retries):
            async with self._redis.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(key)
                    raw = await pipe.get(key)
                    if raw is None:
                        await pipe.unwatch()
                        return None
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8")
                    record = InvestigationRecord.model_validate_json(raw)
                    updated = mutator(record, _utc_now())
                    pipe.multi()
                    pipe.set(key, updated.model_dump_json())
                    await pipe.execute()
                    return updated
                except WatchError:
                    continue
        raise RuntimeError(
            f"Exceeded optimistic lock retries updating {investigation_id}"
        )

    async def append_alert(
        self,
        investigation_id: str,
        alert_id: str,
    ) -> InvestigationRecord | None:
        """Link a deduplicated alert_id to an existing investigation."""

        def _apply(
            record: InvestigationRecord,
            now: datetime,
        ) -> InvestigationRecord:
            alert_ids = list(record.alert_ids)
            if alert_id not in alert_ids:
                alert_ids.append(alert_id)
            return record.model_copy(
                update={
                    "alert_ids": alert_ids,
                    "updated_at": now,
                }
            )

        return await self._mutate(investigation_id, _apply)

    async def update_status(
        self,
        investigation_id: str,
        status: InvestigationStatus,
        *,
        error: str | None = None,
        report: dict[str, Any] | None = None,
    ) -> InvestigationRecord | None:
        """Transition investigation status and optionally persist report or error."""

        def _apply(
            record: InvestigationRecord,
            now: datetime,
        ) -> InvestigationRecord:
            updates: dict[str, Any] = {
                "status": status,
                "updated_at": now,
            }
            if status in TERMINAL_STATUSES:
                updates["completed_at"] = now
            if error is not None:
                updates["error"] = error
            if report is not None:
                updates["report"] = report
            return record.model_copy(update=updates)

        return await self._mutate(investigation_id, _apply)

    async def append_progress(
        self,
        investigation_id: str,
        step: str,
        data: dict[str, Any] | None = None,
    ) -> InvestigationRecord | None:
        """Append a structured progress entry to the investigation."""

        def _apply(
            record: InvestigationRecord,
            now: datetime,
        ) -> InvestigationRecord:
            progress = list(record.progress)
            progress.append(
                {
                    "step": step,
                    "timestamp": now.isoformat(),
                    "data": data or {},
                }
            )
            return record.model_copy(
                update={
                    "progress": progress,
                    "updated_at": now,
                }
            )

        return await self._mutate(investigation_id, _apply)

    async def save_report(
        self,
        investigation_id: str,
        report: dict[str, Any],
        *,
        status: InvestigationStatus = "completed",
    ) -> InvestigationRecord | None:
        """Store the final report dict and mark the investigation terminal."""

        return await self.update_status(
            investigation_id,
            status,
            report=report,
        )

    async def list_recent(self, limit: int = 20) -> list[InvestigationRecord]:
        """Return up to ``limit`` most recently created investigations."""

        if limit <= 0:
            return []

        ids = await self._redis.zrevrange(
            INVESTIGATION_INDEX_KEY,
            0,
            limit - 1,
        )
        if not ids:
            return []

        keys = [
            investigation_key(
                inv_id.decode("utf-8") if isinstance(inv_id, bytes) else str(inv_id)
            )
            for inv_id in ids
        ]
        raw_records = await self._redis.mget(keys)

        records: list[InvestigationRecord] = []
        for raw in raw_records:
            if raw is None:
                continue
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            records.append(InvestigationRecord.model_validate_json(raw))
        return records
