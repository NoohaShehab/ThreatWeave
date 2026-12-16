"""Alert ingestion gateway with atomic Redis burst deduplication."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any
from uuid import uuid4

from redis.asyncio import Redis
from redis.exceptions import WatchError

from app.core.config import get_settings
from app.modules.queue.events import publish_event
from app.modules.queue.store import InvestigationStore
from app.schemas.alerts import AlertSchema
from app.schemas.queue import AlertIngestionResponse, InvestigationRecord


logger = logging.getLogger(__name__)

DEDUP_KEY_PREFIX = "tw:dedup:"
SOURCE_IDEM_KEY_PREFIX = "tw:idem:es:"
_MIN_SOURCE_IDEM_TTL_SECONDS = 3600


def build_dedup_key(alert: AlertSchema) -> str:
    """Compute canonical deduplication key for an incoming alert."""

    source_ip = str(ip_address(str(alert.source.ip)))
    asset = alert.target.asset.strip().lower() if alert.target.asset else ""
    if asset:
        target = asset
    elif alert.target.ip is not None:
        target = str(ip_address(str(alert.target.ip)))
    else:
        target = "unknown"
    alert_type = alert.alert_type.strip().lower()
    return f"{DEDUP_KEY_PREFIX}{source_ip}:{target}:{alert_type}"


def _decode_redis_str(raw: Any) -> str:
    return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)


def _extract_source_alert_doc_id(alert: AlertSchema) -> str | None:
    """Return the upstream Elasticsearch alert document ID when available."""

    matched = alert.details.get("matched_fields")
    if isinstance(matched, dict):
        doc_id = matched.get("kibana_alert_doc_id")
        if isinstance(doc_id, str) and doc_id.strip():
            return doc_id.strip()
    for item in alert.evidence:
        if isinstance(item, dict):
            doc_id = item.get("kibana_alert_id")
            if isinstance(doc_id, str) and doc_id.strip():
                return doc_id.strip()
    return None


async def _refresh_dedup_ttl(
    redis: Redis,
    dedup_key: str,
    expected_inv_id: str,
    ttl: int,
    *,
    max_retries: int = 5,
) -> bool:
    """Atomically extend dedup_key TTL only if it still points to expected_inv_id."""

    for _ in range(max_retries):
        async with redis.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(dedup_key)
                current = await pipe.get(dedup_key)
                if current is None or _decode_redis_str(current) != expected_inv_id:
                    await pipe.unwatch()
                    return False
                pipe.multi()
                pipe.expire(dedup_key, ttl)
                results = await pipe.execute()
                return bool(results and results[0])
            except WatchError:
                continue
    return False


async def _delete_dedup_if_owner(
    redis: Redis,
    dedup_key: str,
    expected_inv_id: str,
    *,
    max_retries: int = 5,
) -> bool:
    """Atomically delete dedup_key only if it still points to expected_inv_id."""

    for _ in range(max_retries):
        async with redis.pipeline(transaction=True) as pipe:
            try:
                await pipe.watch(dedup_key)
                current = await pipe.get(dedup_key)
                if current is None or _decode_redis_str(current) != expected_inv_id:
                    await pipe.unwatch()
                    return False
                pipe.multi()
                pipe.delete(dedup_key)
                results = await pipe.execute()
                return bool(results and results[0])
            except WatchError:
                continue
    return False


async def _append_dedup_alert_with_retry(
    store: InvestigationStore,
    investigation_id: str,
    alert_id: str,
    *,
    attempts: int = 4,
) -> InvestigationRecord | None:
    """Append alert_id, retrying briefly if creator hasn't finished store.create."""

    for idx in range(attempts):
        record = await store.append_alert(investigation_id, alert_id)
        if record is not None:
            return record
        if idx < attempts - 1:
            await asyncio.sleep(0.01)
    return None


async def submit_alert(
    alert: AlertSchema,
    redis: Redis,
    arq_pool: Any,
    store: InvestigationStore,
    *,
    dedup_ttl_seconds: int | None = None,
    repository: Any | None = None,
) -> AlertIngestionResponse:
    """Ingest an alert, deduplicating bursts atomically before ARQ enqueue."""

    ttl = (
        dedup_ttl_seconds
        if dedup_ttl_seconds is not None
        else get_settings().alert_dedup_ttl_seconds
    )
    dedup_key = build_dedup_key(alert)
    source_doc_id = _extract_source_alert_doc_id(alert)
    idem_key = (
        f"{SOURCE_IDEM_KEY_PREFIX}{source_doc_id}"
        if source_doc_id is not None
        else None
    )
    idem_ttl = max(ttl, _MIN_SOURCE_IDEM_TTL_SECONDS)

    if idem_key is not None:
        idem_raw = await redis.get(idem_key)
        if idem_raw is not None:
            idem_inv_id = _decode_redis_str(idem_raw)
            existing_record = await store.get(idem_inv_id)
            linked = (
                existing_record.alert_ids
                if existing_record is not None
                else [alert.alert_id]
            )
            return AlertIngestionResponse(
                investigation_id=idem_inv_id,
                alert_id=alert.alert_id,
                status="deduplicated",
                deduplicated=True,
                linked_alert_ids=linked,
            )

    for _ in range(2):
        candidate_inv_id = f"INV-{uuid4().hex[:10]}"
        acquired = await redis.set(
            dedup_key,
            candidate_inv_id,
            nx=True,
            ex=ttl,
        )

        if acquired:
            now = datetime.now(timezone.utc)
            effective_inv_id = candidate_inv_id
            created = False
            try:
                if repository is not None:
                    effective_inv_id = (
                        await repository.create_alert_with_investigation(
                            alert,
                            investigation_id=candidate_inv_id,
                            dedup_key=dedup_key,
                            created_at=now,
                        )
                        or candidate_inv_id
                    )
                if effective_inv_id != candidate_inv_id:
                    # The same alert identity already owns an investigation:
                    # point the fresh dedup key at it and reuse that record.
                    await redis.set(dedup_key, effective_inv_id, ex=ttl)
                    if idem_key is not None:
                        await redis.set(idem_key, effective_inv_id, ex=idem_ttl)
                    existing_record = await store.get(effective_inv_id)
                    linked = (
                        existing_record.alert_ids
                        if existing_record is not None
                        else [alert.alert_id]
                    )
                    return AlertIngestionResponse(
                        investigation_id=effective_inv_id,
                        alert_id=alert.alert_id,
                        status="deduplicated",
                        deduplicated=True,
                        linked_alert_ids=linked,
                    )

                record = InvestigationRecord(
                    investigation_id=candidate_inv_id,
                    dedup_key=dedup_key,
                    status="queued",
                    alert_ids=[alert.alert_id],
                    primary_alert=alert,
                    created_at=now,
                    updated_at=now,
                )
                await store.create(record)
                created = True
                await arq_pool.enqueue_job(
                    "run_investigation_job",
                    candidate_inv_id,
                    alert.model_dump(mode="json"),
                    _job_id=candidate_inv_id,
                )
                if idem_key is not None:
                    await redis.set(idem_key, candidate_inv_id, ex=idem_ttl)
            except Exception as exc:
                if created:
                    await store.update_status(
                        candidate_inv_id,
                        "failed",
                        error=str(exc),
                    )
                if repository is not None:
                    try:
                        await repository.update_investigation_status(
                            candidate_inv_id,
                            "failed",
                            error=str(exc),
                        )
                    except Exception:  # pragma: no cover - best effort
                        logger.exception(
                            "Failed to mark %s failed in PostgreSQL",
                            candidate_inv_id,
                        )
                await _delete_dedup_if_owner(redis, dedup_key, candidate_inv_id)
                raise

            target_label = (
                alert.target.asset
                or (str(alert.target.ip) if alert.target.ip is not None else None)
                or "unknown"
            )
            await publish_event(
                redis,
                "investigation_queued",
                {
                    "investigation_id": candidate_inv_id,
                    "alert_id": alert.alert_id,
                    "alert_type": alert.alert_type,
                    "severity": alert.severity,
                    "dedup_key": dedup_key,
                    "source_ip": str(alert.source.ip),
                    "target": target_label,
                    "event_timestamp": alert.timestamp.isoformat(),
                    "duplicate_count": 1,
                    "status": "queued",
                },
            )
            return AlertIngestionResponse(
                investigation_id=candidate_inv_id,
                alert_id=alert.alert_id,
                status="queued",
                deduplicated=False,
                linked_alert_ids=[alert.alert_id],
            )

        existing_raw = await redis.get(dedup_key)
        if existing_raw is None:
            continue

        existing_inv_id = _decode_redis_str(existing_raw)
        existing_before = await store.get(existing_inv_id)
        if existing_before is not None and alert.alert_id in existing_before.alert_ids:
            if idem_key is not None:
                await redis.set(idem_key, existing_inv_id, ex=idem_ttl)
            return AlertIngestionResponse(
                investigation_id=existing_inv_id,
                alert_id=alert.alert_id,
                status="deduplicated",
                deduplicated=True,
                linked_alert_ids=existing_before.alert_ids,
            )

        updated = await _append_dedup_alert_with_retry(
            store,
            existing_inv_id,
            alert.alert_id,
        )
        linked_alert_ids = (
            updated.alert_ids if updated is not None else [alert.alert_id]
        )

        duplicate_count: int | None = None
        if repository is not None:
            try:
                duplicate_count = await repository.increment_duplicate(
                    existing_inv_id,
                    alert.alert_id,
                )
            except Exception:  # pragma: no cover - durable best effort
                logger.exception(
                    "Failed to persist duplicate for %s", existing_inv_id
                )

        await _refresh_dedup_ttl(redis, dedup_key, existing_inv_id, ttl)
        if idem_key is not None:
            await redis.set(idem_key, existing_inv_id, ex=idem_ttl)

        await publish_event(
            redis,
            "alert_deduplicated",
            {
                "investigation_id": existing_inv_id,
                "alert_id": alert.alert_id,
                "dedup_key": dedup_key,
                "linked_alert_ids": linked_alert_ids,
                "duplicate_count": duplicate_count,
                "alert_type": alert.alert_type,
                "severity": alert.severity,
            },
        )
        return AlertIngestionResponse(
            investigation_id=existing_inv_id,
            alert_id=alert.alert_id,
            status="deduplicated",
            deduplicated=True,
            linked_alert_ids=linked_alert_ids,
        )

    raise RuntimeError(f"Failed to resolve deduplication state for {dedup_key}")
