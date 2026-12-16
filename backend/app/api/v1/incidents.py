"""PostgreSQL-backed incident listing, detail, and status update endpoints."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.config import get_settings
from app.modules.auth.dependencies import (
    get_current_user,
    require_incident_status_updater,
)
from app.modules.persistence.repository import (
    PersistenceRepository,
    clamp_page,
    get_persistence_repository,
)
from app.schemas.auth import UserView
from app.schemas.incidents import (
    IncidentDetail,
    IncidentStatusUpdate,
    IncidentsPage,
)


router = APIRouter(prefix="/incidents", tags=["incidents"])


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


@router.get("", response_model=IncidentsPage)
async def list_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int | None = Query(default=None, ge=1, le=100),
    incident_status: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    q: str | None = Query(default=None),
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> IncidentsPage:
    """List incidents persisted in PostgreSQL (read-only)."""

    resolved = _require_persistence(repository)
    size = page_size or get_settings().alerts_page_size
    cleaned_status = _clean_optional(incident_status)
    cleaned_severity = _clean_optional(severity)
    effective_search = _clean_optional(search) or _clean_optional(q)

    items, total = await resolved.list_incidents(
        page,
        size,
        status=cleaned_status,
        severity=cleaned_severity,
        search=effective_search,
    )
    effective_page = clamp_page(page, total, size)
    return IncidentsPage(
        items=items,
        page=effective_page,
        page_size=size,
        total_items=total,
        total_pages=math.ceil(total / size) if total else 0,
    )


@router.get("/{incident_id}", response_model=IncidentDetail)
async def get_incident_details(
    incident_id: str,
    _user: UserView = Depends(get_current_user),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> IncidentDetail:
    """Retrieve full incident details, linked alerts, and linked investigations."""

    resolved = _require_persistence(repository)
    incident = await resolved.get_incident(incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id!r} not found",
        )
    return incident


async def _apply_status_update(
    incident_id: str,
    payload: IncidentStatusUpdate,
    user: UserView,
    repository: PersistenceRepository | None,
) -> IncidentDetail:
    resolved = _require_persistence(repository)
    updated = await resolved.update_incident_status(
        incident_id,
        payload.status,
        actor_username=user.username,
        reason=payload.reason,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id!r} not found",
        )
    return updated


@router.patch("/{incident_id}/status", response_model=IncidentDetail)
async def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    user: UserView = Depends(require_incident_status_updater),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> IncidentDetail:
    """Update incident status in PostgreSQL (RBAC-protected)."""

    return await _apply_status_update(incident_id, payload, user, repository)


@router.patch("/{incident_id}", response_model=IncidentDetail)
async def patch_incident(
    incident_id: str,
    payload: IncidentStatusUpdate,
    user: UserView = Depends(require_incident_status_updater),
    repository: PersistenceRepository | None = Depends(
        get_persistence_repository
    ),
) -> IncidentDetail:
    """Alias endpoint for updating incident status in PostgreSQL (RBAC-protected)."""

    return await _apply_status_update(incident_id, payload, user, repository)


__all__ = ["router"]
