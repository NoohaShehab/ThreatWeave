"""Alert ingestion and dashboard alert endpoints."""

from __future__ import annotations

import asyncio
import logging
import math
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import get_arq_pool, get_redis
from app.infrastructure.elasticsearch.alerts_repository import (
    ElasticsearchAlertsRepository,
    get_es_alerts_repository,
)
from app.infrastructure.elasticsearch.client import ElasticsearchClientError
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
from app.schemas.dashboard import AlertRow, AlertTotals, AlertsPage
from app.schemas.queue import AlertIngestionResponse


router = APIRouter(tags=["alerts"])
logger = logging.getLogger(__name__)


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


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def _enrich_alert_row(
    item: AlertRow,
    enrichments: dict[str, dict[str, Any]],
) -> AlertRow:
    match = enrichments.get(item.alert_id)
    if match is None:
        return item
    return item.model_copy(
        update={
            "investigation_id": match.get("investigation_id", item.investigation_id),
            "status": match.get("status", item.status),
            "confidence": match.get("confidence", item.confidence),
            "duplicate_count": match.get("duplicate_count", item.duplicate_count),
        }
    )


@router.get("/alerts", response_model=AlertsPage)
async def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int | None = Query(default=None, ge=1, le=100),
    severity: str | None = Query(default=None),
    alert_type: str | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    search: str | None = Query(default=None),
    q: str | None = Query(default=None),
    _user: UserView = Depends(get_current_user),
    es_repository: ElasticsearchAlertsRepository | None = Depends(
        get_es_alerts_repository
    ),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> AlertsPage:
    """List alerts newest first with optional search/filters and KPI totals."""

    if start_time is not None and end_time is not None and start_time > end_time:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="start_time must be before or equal to end_time",
        )

    cleaned_severity = _clean_optional(severity)
    if cleaned_severity and cleaned_severity.lower() == "all":
        cleaned_severity = None
    cleaned_alert_type = _clean_optional(alert_type)
    effective_search = _clean_optional(search) or _clean_optional(q)

    size = page_size or get_settings().alerts_page_size

    if es_repository is not None:
        try:
            items, total = await asyncio.to_thread(
                es_repository.list_alerts,
                page,
                size,
                severity=cleaned_severity,
                alert_type=cleaned_alert_type,
                start_time=start_time,
                end_time=end_time,
                search=effective_search,
            )
            effective_page = clamp_page(page, total, size)
            if total > 0 and effective_page != page:
                items, total = await asyncio.to_thread(
                    es_repository.list_alerts,
                    effective_page,
                    size,
                    severity=cleaned_severity,
                    alert_type=cleaned_alert_type,
                    start_time=start_time,
                    end_time=end_time,
                    search=effective_search,
                )
        except ElasticsearchClientError as exc:
            if (
                get_settings().alerts_backend != "elasticsearch"
                and repository is not None
            ):
                logger.warning(
                    "Elasticsearch alerts query failed (%s); falling back to PostgreSQL alerts",
                    exc,
                )
                es_repository = None
            else:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Failed to query alerts from Elasticsearch: {exc}",
                ) from exc

    if es_repository is not None:
        if repository is not None:
            if items:
                enrichments = await repository.get_alert_enrichments(
                    [item.alert_id for item in items]
                )
                items = [_enrich_alert_row(item, enrichments) for item in items]
            totals = await repository.alert_totals()
        else:
            totals = AlertTotals(
                alerts=total,
                duplicates_collapsed=0,
                in_progress=0,
                completed=0,
                failed=0,
            )

        return AlertsPage(
            items=items,
            page=effective_page,
            page_size=size,
            total_items=total,
            total_pages=math.ceil(total / size) if total else 0,
            totals=totals,
        )

    resolved = _require_persistence(repository)
    has_filters = any(
        value is not None
        for value in (
            cleaned_severity,
            cleaned_alert_type,
            start_time,
            end_time,
            effective_search,
        )
    )
    if has_filters:
        items, total = await resolved.list_alerts(
            page,
            size,
            severity=cleaned_severity,
            alert_type=cleaned_alert_type,
            start_time=start_time,
            end_time=end_time,
            search=effective_search,
        )
    else:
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
