"""Alert ingestion and investigation status API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import (
    get_active_workers,
    get_arq_pool,
    get_queued_jobs_count,
    get_redis,
)
from app.modules.queue.ingestion import submit_alert
from app.modules.queue.store import InvestigationStore
from app.schemas.alerts import AlertSchema
from app.schemas.queue import (
    AlertIngestionResponse,
    InvestigationListResponse,
    InvestigationRecord,
    QueueStatsResponse,
)


router = APIRouter(tags=["alerts"])


def get_investigation_store(
    redis: Redis = Depends(get_redis),
) -> InvestigationStore:
    """Provide an InvestigationStore bound to the shared Redis client."""

    return InvestigationStore(redis)


@router.post(
    "/alerts",
    response_model=AlertIngestionResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def ingest_alert(
    alert: AlertSchema,
    redis: Redis = Depends(get_redis),
    arq_pool: Any = Depends(get_arq_pool),
    store: InvestigationStore = Depends(get_investigation_store),
) -> AlertIngestionResponse:
    """Ingest a security alert, deduplicate bursts, and queue investigation."""

    return await submit_alert(
        alert=alert,
        redis=redis,
        arq_pool=arq_pool,
        store=store,
    )


@router.get(
    "/investigations",
    response_model=InvestigationListResponse,
)
async def list_investigations(
    limit: int = Query(default=20, ge=1, le=100),
    redis: Redis = Depends(get_redis),
    store: InvestigationStore = Depends(get_investigation_store),
) -> InvestigationListResponse:
    """List recent investigations alongside live ARQ queue and worker telemetry."""

    investigations = await store.list_recent(limit=limit)
    active_ids, active_count = await get_active_workers(redis)
    queued_jobs = await get_queued_jobs_count(redis)

    return InvestigationListResponse(
        investigations=investigations,
        stats=QueueStatsResponse(
            queued_jobs=queued_jobs,
            active_workers=active_count,
            max_workers=get_settings().arq_max_jobs,
            active_investigation_ids=active_ids,
        ),
    )


@router.get(
    "/investigations/{investigation_id}",
    response_model=InvestigationRecord,
)
async def get_investigation(
    investigation_id: str,
    store: InvestigationStore = Depends(get_investigation_store),
) -> InvestigationRecord:
    """Retrieve full state and report for a single investigation."""

    record = await store.get(investigation_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation {investigation_id!r} not found",
        )
    return record
