"""Unit and API tests for SOC action approvals, execution dispatch, and rollback."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.api.v1.approvals import get_approval_service
from app.main import app
from app.modules.approvals.repository import InMemoryActionExecutionRepository
from app.modules.approvals.service import ApprovalService, StubResponseAgentRunner
from app.modules.auth.dependencies import get_current_user
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.schemas.approvals import ActionExecutionResult
from app.schemas.auth import UserView


class _FailingRunner(StubResponseAgentRunner):
    async def execute_action(
        self,
        *,
        incident: IncidentRecord,
        action: RecommendedAction,
        parameters: dict[str, Any],
    ) -> ActionExecutionResult:
        return ActionExecutionResult(
            success=False,
            mode="dry_run",
            summary="Simulated firewall failure",
            error="Connection timed out",
        )


def _seed_incident(tmp_path: Path) -> MockFindingsRepository:
    repo = MockFindingsRepository(file_path=tmp_path / "correlation_store.json")
    incident = IncidentRecord(
        incident_id="INC-TEST-001",
        title="Suspicious Brute Force & Port Scan",
        status="OPEN",
        severity="HIGH",
        confidence=0.88,
        summary="Multiple failed SSH logins followed by port scan from 185.220.101.42.",
        recommended_actions=[
            RecommendedAction(
                action_id="ACT-BLOCK-1",
                incident_id="INC-TEST-001",
                action_type="TEMPORARY_IP_BLOCK",
                name="Block 185.220.101.42",
                description="Temporarily block attacker IP at perimeter firewall.",
                target="185.220.101.42",
                reason="Confirmed brute-force source.",
                confidence=0.9,
            ),
            RecommendedAction(
                action_id="ACT-MON-2",
                incident_id="INC-TEST-001",
                action_type="MONITOR_HOST",
                name="Monitor web-01",
                description="Increase telemetry collection on web-01.",
                target="web-01",
                reason="Verify no post-auth persistence.",
                confidence=0.75,
            ),
        ],
    )
    asyncio.run(repo.create_incident(incident))
    return repo


def _fake_analyst() -> UserView:
    return UserView(
        id="00000000-0000-0000-0000-000000000001",
        username="analyst1",
        full_name="SOC Analyst One",
        role="soc_analyst",
        status="active",
        created_at=datetime.now(timezone.utc),
    )


def _make_client(
    findings_repo: MockFindingsRepository,
    *,
    runner: Any = None,
) -> tuple[TestClient, InMemoryActionExecutionRepository]:
    exec_repo = InMemoryActionExecutionRepository()
    service = ApprovalService(
        findings_repository=findings_repo,
        execution_repository=exec_repo,
        runner=runner or StubResponseAgentRunner(),
    )
    app.dependency_overrides[get_current_user] = _fake_analyst
    app.dependency_overrides[get_approval_service] = lambda: service
    return TestClient(app), exec_repo


def test_list_actions_requires_auth(tmp_path: Path) -> None:
    app.dependency_overrides.clear()
    client = TestClient(app)
    response = client.get("/api/v1/incidents/INC-TEST-001/actions")
    assert response.status_code == 401


def test_approve_execute_and_rollback_flow(tmp_path: Path) -> None:
    repo = _seed_incident(tmp_path)
    client, _ = _make_client(repo)
    try:
        listed = client.get("/api/v1/incidents/INC-TEST-001/actions")
        assert listed.status_code == 200
        body = listed.json()
        assert len(body["actions"]) == 2
        assert body["actions"][0]["approval_status"] == "PENDING_APPROVAL"

        approved = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-BLOCK-1/approve",
            json={"decision_reason": "Confirmed malicious IP", "parameters": {"ttl": 3600}},
        )
        assert approved.status_code == 200
        data = approved.json()
        assert data["action"]["approval_status"] == "EXECUTED"
        assert data["action"]["approved_by"] == "analyst1"
        assert data["execution"]["approval_status"] == "EXECUTED"
        assert data["execution"]["mode"] == "dry_run"
        assert len(data["execution"]["tool_calls"]) == 1
        assert data["execution"]["rollback"]["supported"] is True

        rolled_back = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-BLOCK-1/rollback",
            json={"reason": "False positive verified"},
        )
        assert rolled_back.status_code == 200
        rb_data = rolled_back.json()
        assert rb_data["execution"]["rollback"]["rolled_back"] is True
        assert rb_data["execution"]["rollback"]["rolled_back_by"] == "analyst1"

        # Second rollback should conflict.
        duplicate_rb = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-BLOCK-1/rollback",
            json={"reason": "Again"},
        )
        assert duplicate_rb.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_reject_prevents_subsequent_approval(tmp_path: Path) -> None:
    repo = _seed_incident(tmp_path)
    client, _ = _make_client(repo)
    try:
        rejected = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-MON-2/reject",
            json={"decision_reason": "Already covered by EDR"},
        )
        assert rejected.status_code == 200
        assert rejected.json()["action"]["approval_status"] == "REJECTED"

        reapprove = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-MON-2/approve",
            json={},
        )
        assert reapprove.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_failed_execution_can_be_retried(tmp_path: Path) -> None:
    repo = _seed_incident(tmp_path)
    client, exec_repo = _make_client(repo, runner=_FailingRunner())
    try:
        failed = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-BLOCK-1/approve",
            json={"decision_reason": "First attempt"},
        )
        assert failed.status_code == 200
        assert failed.json()["action"]["approval_status"] == "FAILED"
        assert failed.json()["execution"]["error"] == "Connection timed out"

        # Swap in a healthy runner and retry (FAILED -> APPROVED -> EXECUTED).
        retry_service = ApprovalService(
            findings_repository=repo,
            execution_repository=exec_repo,
            runner=StubResponseAgentRunner(),
        )
        app.dependency_overrides[get_approval_service] = lambda: retry_service
        retried = client.post(
            "/api/v1/incidents/INC-TEST-001/actions/ACT-BLOCK-1/approve",
            json={"decision_reason": "Retry after firewall recovery"},
        )
        assert retried.status_code == 200
        assert retried.json()["action"]["approval_status"] == "EXECUTED"
    finally:
        app.dependency_overrides.clear()


def test_missing_incident_returns_404(tmp_path: Path) -> None:
    repo = _seed_incident(tmp_path)
    client, _ = _make_client(repo)
    try:
        response = client.get("/api/v1/incidents/INC-MISSING/actions")
        assert response.status_code == 404
    finally:
        app.dependency_overrides.clear()
