"""Alert ingestion and dashboard alert endpoints."""

from __future__ import annotations

import math
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import get_arq_pool, get_redis
from app.modules.auth.dependencies import get_current_user
from app.modules.persistence.repository import (
    PersistenceRepository,
    clamp_page,
    get_persistence_repository,
)
from app.modules.queue.ingestion import submit_alert
from app.modules.queue.store import InvestigationStore
from app.schemas.alerts import AlertSchema
from app.schemas.auth import UserView
from app.schemas.dashboard import AlertTotals, AlertsPage
from app.schemas.queue import AlertIngestionResponse


router = APIRouter(tags=["alerts"])


def get_investigation_store(
    redis: Redis = Depends(get_redis),
) -> InvestigationStore:
    """Provide an InvestigationStore bound to the shared Redis client."""

    return InvestigationStore(redis)


def _require_persistence(
    repository: PersistenceRepository | None,
) -> PersistenceRepository:
    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured",
        )
    return repository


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
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> AlertIngestionResponse:
    """Ingest a security alert, deduplicate bursts, and queue investigation."""

    return await submit_alert(
        alert=alert,
        redis=redis,
        arq_pool=arq_pool,
        store=store,
        repository=repository,
    )


@router.get("/alerts/summary", response_model=AlertTotals)
async def alert_summary(
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> AlertTotals:
    """Return all-history KPI totals for the dashboard cards."""

    resolved = _require_persistence(repository)
    return await resolved.alert_totals()


@router.get("/alerts", response_model=AlertsPage)
async def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int | None = Query(default=None, ge=1, le=100),
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> AlertsPage:
    """List durable alerts newest first with totals."""

    resolved = _require_persistence(repository)
    size = page_size or get_settings().alerts_page_size
    items, total = await resolved.list_alerts(page, size)
    effective_page = clamp_page(page, total, size)
    totals = await resolved.alert_totals()
    return AlertsPage(
        items=items,
        page=effective_page,
        page_size=size,
        total_items=total,
        total_pages=math.ceil(total / size) if total else 0,
        totals=totals,
    )


__all__ = ["get_investigation_store", "router"]
