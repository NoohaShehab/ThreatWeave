"""Investigation listing, detail, and report endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from redis.asyncio import Redis

from app.core.config import get_settings
from app.core.redis import get_active_workers, get_queued_jobs_count, get_redis
from app.modules.auth.dependencies import get_current_user
from app.modules.persistence.repository import (
    PersistenceRepository,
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


@router.get("/investigations", response_model=InvestigationListResponse)
async def list_investigations(
    page: int = Query(default=1, ge=1),
    page_size: int | None = Query(default=None, ge=1, le=100),
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
    redis: Redis = Depends(get_redis),
    store: InvestigationStore = Depends(_store),
) -> InvestigationListResponse:
    """List investigations from PostgreSQL (Redis fallback when unconfigured)."""

    size = page_size or get_settings().alerts_page_size
    if repository is None:
        records = await store.list_recent(limit=size)
        total = len(records)
    else:
        records, total = await repository.list_investigations(page, size)

    return InvestigationListResponse(
        investigations=records,
        stats=await _queue_stats(redis),
        page=page,
        page_size=size,
        total_items=total,
        total_pages=(total + size - 1) // size if total else 0,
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
