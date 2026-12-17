"""Human-in-the-loop approval service and Response Agent dispatch boundary."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4

from app.modules.approvals.repository import (
    ActionExecutionRepository,
    get_action_execution_repository,
)
from app.modules.correlation.repositories.base import (
    CorrelationRepositoryError,
    FindingsRepository,
)
from app.modules.correlation.repositories.factory import create_findings_repository
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.correlation.services.incident_service import IncidentPersistenceService
from app.schemas.approvals import (
    ActionExecutionRecord,
    ActionExecutionResult,
    RollbackSpec,
    ToolCallRecord,
)

logger = logging.getLogger(__name__)


class ApprovalNotFoundError(Exception):
    """Raised when the target incident, action, or execution does not exist."""


class ApprovalConflictError(Exception):
    """Raised when an approval state transition or rollback is invalid."""


class ResponseAgentRunner(Protocol):
    """Contract between the Approvals layer and the Response / Action Agent."""

    async def execute_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        parameters: dict[str, Any],
    ) -> ActionExecutionResult: ...

    async def rollback_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        execution: ActionExecutionRecord,
    ) -> ActionExecutionResult: ...


class StubResponseAgentRunner:
    """Phase 1 placeholder runner that simulates execution until Phase 3 is wired."""

    async def execute_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        parameters: dict[str, Any],
    ) -> ActionExecutionResult:
        tool_call = ToolCallRecord(
            tool_name=f"stub_{action.action_type.lower()}",
            arguments={"target": action.target, **parameters},
            command_preview=f"[dry_run] {action.action_type} target={action.target}",
            mode="dry_run",
            success=True,
            verified=True,
            stdout=f"Simulated execution of {action.action_type} on {action.target}",
        )
        return ActionExecutionResult(
            success=True,
            mode="dry_run",
            summary=f"Simulated {action.action_type} on {action.target}",
            tool_calls=[tool_call],
            rollback=RollbackSpec(
                supported=action.action_type == "TEMPORARY_IP_BLOCK",
                tool_name=(
                    "unblock_ip"
                    if action.action_type == "TEMPORARY_IP_BLOCK"
                    else None
                ),
                arguments={"target": action.target},
                command_preview=(
                    f"[dry_run] unblock target={action.target}"
                    if action.action_type == "TEMPORARY_IP_BLOCK"
                    else None
                ),
            ),
        )

    async def rollback_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        execution: ActionExecutionRecord,
    ) -> ActionExecutionResult:
        tool_name = (
            execution.rollback.tool_name
            if execution.rollback and execution.rollback.tool_name
            else "stub_rollback"
        )
        tool_call = ToolCallRecord(
            tool_name=tool_name,
            arguments={"target": action.target},
            command_preview=f"[dry_run] rollback {action.action_type} target={action.target}",
            mode="dry_run",
            success=True,
            verified=True,
            stdout=f"Simulated rollback of {action.action_type} on {action.target}",
        )
        return ActionExecutionResult(
            success=True,
            mode="dry_run",
            summary=f"Simulated rollback of {action.action_type} on {action.target}",
            tool_calls=[tool_call],
        )


_response_runner: ResponseAgentRunner = StubResponseAgentRunner()


def set_response_agent_runner(runner: ResponseAgentRunner | None) -> None:
    """Register the active Response Agent runner (or restore the stub when None)."""

    global _response_runner
    _response_runner = runner or StubResponseAgentRunner()


def get_response_agent_runner() -> ResponseAgentRunner:
    """Return the currently configured Response Agent runner."""

    return _response_runner


class ApprovalService:
    """Coordinates SOC analyst approvals, Action Agent dispatch, and execution state."""

    def __init__(
        self,
        *,
        findings_repository: FindingsRepository | None = None,
        execution_repository: ActionExecutionRepository | None = None,
        runner: ResponseAgentRunner | None = None,
    ) -> None:
        self._findings_repo = findings_repository or create_findings_repository()
        self._incident_service = IncidentPersistenceService(self._findings_repo)
        self._exec_repo = execution_repository or get_action_execution_repository()
        self._runner = runner or get_response_agent_runner()

    async def _require_incident(self, incident_id: str) -> IncidentRecord:
        incident = await self._findings_repo.get_incident(incident_id)
        if incident is None:
            raise ApprovalNotFoundError(f"Incident {incident_id!r} not found.")
        return incident

    async def list_incident_actions(
        self, incident_id: str
    ) -> tuple[list[RecommendedAction], list[ActionExecutionRecord]]:
        incident = await self._require_incident(incident_id)
        executions = await self._exec_repo.list_for_incident(incident_id)
        return list(incident.recommended_actions), executions

    async def _transition_approval(
        self,
        *,
        incident_id: str,
        action_id: str,
        approval_status: str,
        decided_by: str,
        decision_reason: str,
    ) -> RecommendedAction:
        try:
            return await self._incident_service.set_recommendation_approval(
                incident_id=incident_id,
                action_id=action_id,
                approval_status=approval_status,  # type: ignore[arg-type]
                decided_by=decided_by,
                decision_reason=decision_reason,
            )
        except CorrelationRepositoryError as exc:
            raise ApprovalNotFoundError(str(exc)) from exc
        except ValueError as exc:
            raise ApprovalConflictError(str(exc)) from exc

    async def approve_and_execute(
        self,
        *,
        incident_id: str,
        action_id: str,
        decided_by: str,
        decision_reason: str = "",
        parameters: dict[str, Any] | None = None,
    ) -> tuple[RecommendedAction, ActionExecutionRecord]:
        """Approve a recommended action and dispatch it to the Response Agent."""

        incident = await self._require_incident(incident_id)
        approved_action = await self._transition_approval(
            incident_id=incident_id,
            action_id=action_id,
            approval_status="APPROVED",
            decided_by=decided_by,
            decision_reason=decision_reason,
        )

        now = datetime.now(timezone.utc)
        existing = await self._exec_repo.get(incident_id, action_id)
        execution_id = (
            existing.execution_id
            if existing is not None
            else f"EXEC-{uuid4().hex[:12].upper()}"
        )
        record = ActionExecutionRecord(
            execution_id=execution_id,
            incident_id=incident_id,
            action_id=action_id,
            action_type=approved_action.action_type,
            target=approved_action.target,
            approval_status="APPROVED",
            approved_by=decided_by,
            decision_reason=decision_reason or None,
            created_at=existing.created_at if existing is not None else now,
            updated_at=now,
        )
        await self._exec_repo.upsert(record)

        try:
            result = await self._runner.execute_action(
                incident=incident,
                action=approved_action,
                parameters=parameters or {},
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "Response Agent execution failed for %s/%s",
                incident_id,
                action_id,
            )
            result = ActionExecutionResult(
                success=False,
                summary="Response Agent execution raised an unexpected error.",
                error=f"{type(exc).__name__}: {exc}",
            )

        final_status = "EXECUTED" if result.success else "FAILED"
        final_action = await self._transition_approval(
            incident_id=incident_id,
            action_id=action_id,
            approval_status=final_status,
            decided_by=decided_by,
            decision_reason=result.summary or result.error or decision_reason,
        )
        final_record = record.model_copy(
            update={
                "approval_status": final_status,
                "mode": result.mode,
                "tool_calls": result.tool_calls,
                "summary": result.summary,
                "error": result.error,
                "rollback": result.rollback,
                "updated_at": datetime.now(timezone.utc),
            }
        )
        saved_record = await self._exec_repo.upsert(final_record)
        return final_action, saved_record

    async def reject_action(
        self,
        *,
        incident_id: str,
        action_id: str,
        decided_by: str,
        decision_reason: str = "",
    ) -> tuple[RecommendedAction, ActionExecutionRecord]:
        """Reject a recommended action without invoking the Response Agent."""

        await self._require_incident(incident_id)
        rejected_action = await self._transition_approval(
            incident_id=incident_id,
            action_id=action_id,
            approval_status="REJECTED",
            decided_by=decided_by,
            decision_reason=decision_reason,
        )
        now = datetime.now(timezone.utc)
        existing = await self._exec_repo.get(incident_id, action_id)
        record = ActionExecutionRecord(
            execution_id=(
                existing.execution_id
                if existing is not None
                else f"EXEC-{uuid4().hex[:12].upper()}"
            ),
            incident_id=incident_id,
            action_id=action_id,
            action_type=rejected_action.action_type,
            target=rejected_action.target,
            approval_status="REJECTED",
            approved_by=decided_by,
            decision_reason=decision_reason or None,
            summary="Rejected by SOC analyst.",
            created_at=existing.created_at if existing is not None else now,
            updated_at=now,
        )
        saved_record = await self._exec_repo.upsert(record)
        return rejected_action, saved_record

    async def rollback_action(
        self,
        *,
        incident_id: str,
        action_id: str,
        requested_by: str,
        reason: str = "",
    ) -> tuple[RecommendedAction, ActionExecutionRecord]:
        """Execute the rollback for a previously executed containment action."""

        incident = await self._require_incident(incident_id)
        action = next(
            (a for a in incident.recommended_actions if a.action_id == action_id),
            None,
        )
        if action is None:
            raise ApprovalNotFoundError(
                f"Action {action_id!r} not found on incident {incident_id!r}."
            )

        execution = await self._exec_repo.get(incident_id, action_id)
        if execution is None:
            raise ApprovalNotFoundError(
                f"No execution record found for {incident_id}/{action_id}."
            )
        if execution.approval_status != "EXECUTED":
            raise ApprovalConflictError(
                f"Cannot rollback action in status {execution.approval_status!r}."
            )
        if execution.rollback is None or not execution.rollback.supported:
            raise ApprovalConflictError(
                f"Action {action_id!r} ({action.action_type}) does not support rollback."
            )
        if execution.rollback.rolled_back:
            raise ApprovalConflictError(
                f"Action {action_id!r} has already been rolled back."
            )

        result = await self._runner.rollback_action(
            incident=incident,
            action=action,
            execution=execution,
        )
        if not result.success:
            raise ApprovalConflictError(
                result.error or "Rollback execution failed."
            )

        updated_rollback = execution.rollback.model_copy(
            update={
                "rolled_back": True,
                "rolled_back_at": datetime.now(timezone.utc),
                "rolled_back_by": requested_by,
                "rollback_reason": reason or None,
            }
        )
        updated_record = execution.model_copy(
            update={
                "tool_calls": [*execution.tool_calls, *result.tool_calls],
                "rollback": updated_rollback,
                "summary": result.summary or execution.summary,
                "updated_at": datetime.now(timezone.utc),
            }
        )
        saved_record = await self._exec_repo.upsert(updated_record)
        return action, saved_record
