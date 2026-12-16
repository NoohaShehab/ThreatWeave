"""FastAPI router for analyst-controlled incident lifecycle and merge operations.

NOTE: Authentication and RBAC authorization are not yet implemented in ThreatWeave.
Caller-supplied actor fields are recorded for audit traceability with `authenticated=False`
and must not be treated as verified identities until authentication middleware is added.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.modules.correlation.repositories.base import (
    CorrelationRepositoryError,
    FindingsRepository,
)
from app.modules.correlation.repositories.factory import create_findings_repository
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.relationships import MergeRecommendation
from app.modules.correlation.services.incident_service import IncidentPersistenceService

router = APIRouter(prefix="/correlation", tags=["correlation-lifecycle"])


def get_findings_repository(request: Request) -> FindingsRepository:
    """Return the lifespan-initialised shared repository when available.

    Falls back to the centralized factory (which enforces the same
    production/durable storage policy) for direct calls in tests/tools
    that bypass the application lifespan.
    """

    repo = getattr(request.app.state, "correlation_repository", None)
    if repo is not None:
        return repo  # type: ignore[return-value]
    return create_findings_repository()


class MergeDecisionRequest(BaseModel):
    reason: str = Field(default="", description="Reason for approval or rejection.")
    actor: str | None = Field(default=None, description="Unverified caller-supplied actor name.")
    execute: bool = Field(
        default=False,
        description=(
            "Whether to execute the merge immediately on approval. Defaults "
            "to False: approval alone never merges incidents; execution "
            "requires this explicit opt-in."
        ),
    )


class MergeRejectRequest(BaseModel):
    reason: str = Field(min_length=1, description="Non-empty analyst reason.")
    actor: str | None = Field(default=None, description="Unverified caller-supplied actor name.")


def _map_repo_error(exc: CorrelationRepositoryError) -> HTTPException:
    msg = str(exc)
    if "not found" in msg.lower():
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=msg)


@router.post("/merges/{merge_id}/approve", response_model=MergeRecommendation)
async def approve_merge_endpoint(
    merge_id: str,
    body: MergeDecisionRequest,
    repo: FindingsRepository = Depends(get_findings_repository),
) -> MergeRecommendation:
    service = IncidentPersistenceService(repo)
    try:
        return await service.approve_merge_recommendation(
            merge_id=merge_id,
            approved_by=body.actor,
            reason=body.reason,
            execute=body.execute,
        )
    except CorrelationRepositoryError as exc:
        raise _map_repo_error(exc) from exc


@router.post("/merges/{merge_id}/reject", response_model=MergeRecommendation)
async def reject_merge_endpoint(
    merge_id: str,
    body: MergeRejectRequest,
    repo: FindingsRepository = Depends(get_findings_repository),
) -> MergeRecommendation:
    service = IncidentPersistenceService(repo)
    try:
        return await service.reject_merge_recommendation(
            merge_id=merge_id,
            reason=body.reason,
            rejected_by=body.actor,
        )
    except CorrelationRepositoryError as exc:
        raise _map_repo_error(exc) from exc
