"""Investigation listing, detail, and report endpoints."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, HTTPException, Query, status
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import get_active_workers, get_queued_jobs_count, get_redis
from app.modules.auth.dependencies import get_current_user
from app.modules.persistence.repository import (
    PersistenceRepository,
    clamp_page,
    get_persistence_repository,
)
from app.modules.queue.store import InvestigationStore
from app.schemas.auth import UserView
from app.schemas.dashboard import ReportPayload
from app.schemas.queue import (
    InvestigationListResponse,
    InvestigationRecord,
    QueueStatsResponse,
)


router = APIRouter(tags=["investigations"])

TERMINAL_STATUSES = frozenset({"completed", "partial", "failed"})


def _store(redis: Redis = Depends(get_redis)) -> InvestigationStore:
    return InvestigationStore(redis)


async def _queue_stats(redis: Redis) -> QueueStatsResponse:
    active_ids, active_count = await get_active_workers(redis)
    queued_jobs = await get_queued_jobs_count(redis)
    return QueueStatsResponse(
        queued_jobs=queued_jobs,
        active_workers=active_count,
        max_workers=get_settings().arq_max_jobs,
        active_investigation_ids=active_ids,
    )


def _require_persistence(
    repository: PersistenceRepository | None,
) -> PersistenceRepository:
    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured",
        )
    return repository


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def _matches_investigation_filters(
    record: InvestigationRecord,
    *,
    status_filter: str | None,
    search: str | None,
) -> bool:
    if status_filter and status_filter.lower() != "all":
        if record.status.lower() != status_filter.lower():
            return False
    if search:
        needle = search.lower()
        alert = record.primary_alert
        haystacks = [
            record.investigation_id,
            record.dedup_key,
            *record.alert_ids,
            alert.rule_id,
            alert.alert_type,
            str(alert.source.ip),
            alert.target.asset or "",
            str(alert.target.ip) if alert.target.ip is not None else "",
            str(alert.details.get("rule_title", "")),
        ]
        if not any(needle in item.lower() for item in haystacks):
            return False
    return True


@router.get("/investigations", response_model=InvestigationListResponse)
async def list_investigations(
    page: int = Query(default=1, ge=1),
    page_size: int | None = Query(default=None, ge=1, le=100),
    investigation_status: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None),
    q: str | None = Query(default=None),
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
    redis: Redis = Depends(get_redis),
    store: InvestigationStore = Depends(_store),
) -> InvestigationListResponse:
    """List investigations from PostgreSQL (Redis fallback when unconfigured)."""

    size = page_size or get_settings().alerts_page_size
    cleaned_status = _clean_optional(investigation_status)
    if cleaned_status and cleaned_status.lower() == "all":
        cleaned_status = None
    effective_search = _clean_optional(search) or _clean_optional(q)

    if repository is None:
        all_records = await store.list_recent(limit=max(page * size, 500))
        filtered = [
            record
            for record in all_records
            if _matches_investigation_filters(
                record,
                status_filter=cleaned_status,
                search=effective_search,
            )
        ]
        total = len(filtered)
        effective_page = clamp_page(page, total, size)
        offset = (effective_page - 1) * size
        records = filtered[offset : offset + size]
    else:
        if cleaned_status is not None or effective_search is not None:
            records, total = await repository.list_investigations(
                page,
                size,
                status=cleaned_status,
                search=effective_search,
            )
        else:
            records, total = await repository.list_investigations(page, size)
        effective_page = clamp_page(page, total, size)

    return InvestigationListResponse(
        investigations=records,
        stats=await _queue_stats(redis),
        page=effective_page,
        page_size=size,
        total_items=total,
        total_pages=math.ceil(total / size) if total else 0,
    )


@router.get(
    "/investigations/{investigation_id}",
    response_model=InvestigationRecord,
)
async def get_investigation(
    investigation_id: str,
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
    store: InvestigationStore = Depends(_store),
) -> InvestigationRecord:
    """Retrieve one investigation with its stored report."""

    if repository is None:
        record = await store.get(investigation_id)
    else:
        record = await repository.get_investigation(investigation_id)

    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation {investigation_id!r} not found",
        )
    return record


@router.get(
    "/investigations/{investigation_id}/report",
    response_model=ReportPayload,
)
async def get_investigation_report(
    investigation_id: str,
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> ReportPayload:
    """Return the stored report for a terminal investigation."""

    resolved = _require_persistence(repository)
    current = await resolved.get_investigation_status(investigation_id)
    if current is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation {investigation_id!r} not found",
        )
    if current not in TERMINAL_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Investigation is still {current}",
        )

    report = await resolved.get_report(investigation_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report is not available",
        )
    return report


__all__ = ["router"]
