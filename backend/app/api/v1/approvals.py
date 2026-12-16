"""Incident recommended-action approval, execution, and rollback endpoints."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Body, Depends, HTTPException, status

from app.core import redis as redis_module
from app.modules.approvals.service import (
    ApprovalConflictError,
    ApprovalNotFoundError,
    ApprovalService,
)
from app.modules.auth.dependencies import get_current_user
from app.modules.queue.events import publish_event
from app.schemas.approvals import (
    ActionDecisionRequest,
    ActionDecisionResponse,
    ActionRollbackRequest,
    IncidentActionsResponse,
)
from app.schemas.auth import UserView

logger = logging.getLogger(__name__)

router = APIRouter(tags=["approvals"])


def get_approval_service() -> ApprovalService:
    """FastAPI dependency returning an ApprovalService instance."""

    return ApprovalService()


async def _try_publish(event_type: str, payload: dict[str, object]) -> None:
    """Publish an SSE event when Redis is already connected; never fail the request."""

    client = redis_module._redis_client
    if client is None:
        return
    try:
        await publish_event(client, event_type, payload)
    except Exception:  # noqa: BLE001
        logger.debug("Skipping SSE publish for %s", event_type, exc_info=True)


@router.get(
    "/incidents/{incident_id}/actions",
    response_model=IncidentActionsResponse,
)
async def list_incident_actions(
    incident_id: str,
    _user: UserView = Depends(get_current_user),
    service: ApprovalService = Depends(get_approval_service),
) -> IncidentActionsResponse:
    """List recommended actions and execution records for an incident."""

    try:
        actions, executions = await service.list_incident_actions(incident_id)
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return IncidentActionsResponse(
        incident_id=incident_id,
        actions=actions,
        executions=executions,
    )


@router.post(
    "/incidents/{incident_id}/actions/{action_id}/approve",
    response_model=ActionDecisionResponse,
)
async def approve_incident_action(
    incident_id: str,
    action_id: str,
    payload: ActionDecisionRequest = Body(default_factory=ActionDecisionRequest),
    user: UserView = Depends(get_current_user),
    service: ApprovalService = Depends(get_approval_service),
) -> ActionDecisionResponse:
    """Approve a recommended action and dispatch it to the Response Agent."""

    try:
        action, execution = await service.approve_and_execute(
            incident_id=incident_id,
            action_id=action_id,
            decided_by=user.username,
            decision_reason=payload.decision_reason,
            parameters=payload.parameters,
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    event_name = (
        "action_executed"
        if execution.approval_status == "EXECUTED"
        else "action_failed"
    )
    await _try_publish(
        event_name,
        {
            "incident_id": incident_id,
            "action_id": action_id,
            "execution_id": execution.execution_id,
            "approval_status": execution.approval_status,
            "approved_by": user.username,
        },
    )
    return ActionDecisionResponse(action=action, execution=execution)


@router.post(
    "/incidents/{incident_id}/actions/{action_id}/reject",
    response_model=ActionDecisionResponse,
)
async def reject_incident_action(
    incident_id: str,
    action_id: str,
    payload: ActionDecisionRequest = Body(default_factory=ActionDecisionRequest),
    user: UserView = Depends(get_current_user),
    service: ApprovalService = Depends(get_approval_service),
) -> ActionDecisionResponse:
    """Reject a recommended action without executing it."""

    try:
        action, execution = await service.reject_action(
            incident_id=incident_id,
            action_id=action_id,
            decided_by=user.username,
            decision_reason=payload.decision_reason,
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    await _try_publish(
        "action_rejected",
        {
            "incident_id": incident_id,
            "action_id": action_id,
            "approval_status": execution.approval_status,
            "rejected_by": user.username,
        },
    )
    return ActionDecisionResponse(action=action, execution=execution)


@router.post(
    "/incidents/{incident_id}/actions/{action_id}/rollback",
    response_model=ActionDecisionResponse,
)
async def rollback_incident_action(
    incident_id: str,
    action_id: str,
    payload: ActionRollbackRequest = Body(default_factory=ActionRollbackRequest),
    user: UserView = Depends(get_current_user),
    service: ApprovalService = Depends(get_approval_service),
) -> ActionDecisionResponse:
    """Rollback a previously executed containment action."""

    try:
        action, execution = await service.rollback_action(
            incident_id=incident_id,
            action_id=action_id,
            requested_by=user.username,
            reason=payload.reason,
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    await _try_publish(
        "action_rolled_back",
        {
            "incident_id": incident_id,
            "action_id": action_id,
            "execution_id": execution.execution_id,
            "rolled_back_by": user.username,
        },
    )
    return ActionDecisionResponse(action=action, execution=execution)
