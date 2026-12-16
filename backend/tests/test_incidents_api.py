"""Tests for PostgreSQL-backed Incidents API, RBAC, and SQL repository."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx
import pytest

from app.main import app
from app.modules.auth.dependencies import get_current_user
from app.modules.persistence.repository import (
    PersistenceRepository,
    get_persistence_repository,
)
from app.schemas.dashboard import AlertRow
from app.schemas.incidents import IncidentDetail, LinkedInvestigationSummary
from tests.fakes import FakePersistenceRepository, make_user_view
from tests.test_persistence import RecordingConnection, RecordingPool


def _sample_incident(
    incident_id: str = "INC-0001",
    *,
    status: str = "OPEN",
    severity: str = "HIGH",
) -> IncidentDetail:
    now = datetime(2026, 12, 15, 18, 0, tzinfo=timezone.utc)
    return IncidentDetail(
        incident_id=incident_id,
        title="SSH Brute Force Followed by Root Sudo",
        summary="Attacker 203.0.113.5 brute-forced SSH and escalated privileges.",
        severity=severity,
        status=status,  # type: ignore[arg-type]
        confidence=0.92,
        confidence_rationale="Confirmed Accepted password and sudo event_id evt-102.",
        alert_ids=["ALT-100"],
        investigation_ids=["INV-100"],
        finding_ids=["FND-100"],
        linked_alerts_count=1,
        linked_investigations_count=1,
        agent_sources=["os_agent"],
        first_observed_time=now,
        last_observed_time=now,
        created_at=now,
        updated_at=now,
        confirmed_facts=["Accepted password for admin from 203.0.113.5"],
        impact_assessment="Potential root shell access on fs-srv-01",
        linked_alerts=[
            AlertRow(
                alert_id="ALT-100",
                alert_type="ssh_bruteforce",
                severity="high",
                source_ip="203.0.113.5",
                target="fs-srv-01",
                event_timestamp=now,
                duplicate_count=2,
                investigation_id="INV-100",
                status="completed",
                confidence=0.92,
            )
        ],
        linked_investigations=[
            LinkedInvestigationSummary(
                investigation_id="INV-100",
                alert_id="ALT-100",
                status="completed",
                confidence=0.92,
                findings=["Confirmed SSH compromise on fs-srv-01"],
                recommended_actions=["Rotate credentials and block 203.0.113.5"],
                created_at=now,
                completed_at=now,
            )
        ],
        audit_history=[
            {
                "timestamp": now.isoformat(),
                "action": "CREATED",
                "reason": "Created by Correlation Agent",
            }
        ],
    )


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


@pytest.mark.anyio
async def test_incidents_routes_require_authentication_and_database() -> None:
    app.dependency_overrides[get_persistence_repository] = lambda: FakePersistenceRepository()
    try:
        async with _client() as client:
            unauth = await client.get("/api/v1/incidents")
        assert unauth.status_code == 401
    finally:
        app.dependency_overrides.clear()

    app.dependency_overrides[get_current_user] = make_user_view
    app.dependency_overrides[get_persistence_repository] = lambda: None
    try:
        async with _client() as client:
            no_db = await client.get("/api/v1/incidents")
        assert no_db.status_code == 503
        assert no_db.json()["detail"] == "Database is not configured"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_list_incidents_is_read_only_and_supports_filters() -> None:
    repo = FakePersistenceRepository(
        incidents=[
            _sample_incident("INC-0001", status="OPEN", severity="HIGH"),
            _sample_incident("INC-0002", status="CLOSED", severity="CRITICAL"),
        ]
    )
    app.dependency_overrides[get_current_user] = lambda: make_user_view(
        "analyst1", role="soc_analyst"
    )
    app.dependency_overrides[get_persistence_repository] = lambda: repo
    try:
        async with _client() as client:
            res = await client.get("/api/v1/incidents")
            filtered = await client.get(
                "/api/v1/incidents", params={"status": "CLOSED"}
            )
            create_attempt = await client.post(
                "/api/v1/incidents", json={"title": "Manual"}
            )
        assert res.status_code == 200
        body = res.json()
        assert body["total_items"] == 2
        assert len(body["items"]) == 2
        assert filtered.status_code == 200
        assert filtered.json()["total_items"] == 1
        assert filtered.json()["items"][0]["incident_id"] == "INC-0002"
        # Stage 3 strict constraint: no manual incident creation endpoint
        assert create_attempt.status_code == 405
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_get_incident_details_and_404() -> None:
    repo = FakePersistenceRepository(incidents=[_sample_incident("INC-0001")])
    app.dependency_overrides[get_current_user] = lambda: make_user_view(
        "analyst1", role="soc_analyst"
    )
    app.dependency_overrides[get_persistence_repository] = lambda: repo
    try:
        async with _client() as client:
            found = await client.get("/api/v1/incidents/INC-0001")
            missing = await client.get("/api/v1/incidents/INC-9999")
        assert found.status_code == 200
        detail = found.json()
        assert detail["incident_id"] == "INC-0001"
        assert detail["linked_alerts"][0]["alert_id"] == "ALT-100"
        assert detail["linked_investigations"][0]["investigation_id"] == "INV-100"
        assert missing.status_code == 404
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
@pytest.mark.parametrize("role", ["soc_analyst", "admin"])
async def test_authorized_user_can_update_incident_status(role: str) -> None:
    repo = FakePersistenceRepository(incidents=[_sample_incident("INC-0001")])
    app.dependency_overrides[get_current_user] = lambda: make_user_view(
        "operator1", role=role
    )
    app.dependency_overrides[get_persistence_repository] = lambda: repo
    try:
        async with _client() as client:
            res = await client.patch(
                "/api/v1/incidents/INC-0001/status",
                json={"status": "INVESTIGATING", "reason": "Triaging host"},
            )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "INVESTIGATING"
        assert body["audit_history"][-1]["action"] == "UPDATED"
        assert body["audit_history"][-1]["reason"] == "Triaging host"
        assert repo.incidents["INC-0001"].status == "INVESTIGATING"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_unauthorized_user_without_permission_gets_403() -> None:
    repo = FakePersistenceRepository(incidents=[_sample_incident("INC-0001")])
    restricted_user = make_user_view("readonly1", role="soc_analyst").model_copy(
        update={"permissions": ["incidents:read"]}
    )
    app.dependency_overrides[get_current_user] = lambda: restricted_user
    app.dependency_overrides[get_persistence_repository] = lambda: repo
    try:
        async with _client() as client:
            res = await client.patch(
                "/api/v1/incidents/INC-0001/status",
                json={"status": "CLOSED"},
            )
        assert res.status_code == 403
        assert "Permission required" in res.json()["detail"]
        assert repo.incidents["INC-0001"].status == "OPEN"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_update_incident_status_validates_payload_and_404() -> None:
    repo = FakePersistenceRepository(incidents=[_sample_incident("INC-0001")])
    app.dependency_overrides[get_current_user] = make_user_view
    app.dependency_overrides[get_persistence_repository] = lambda: repo
    try:
        async with _client() as client:
            invalid = await client.patch(
                "/api/v1/incidents/INC-0001/status",
                json={"status": "BOGUS"},
            )
            missing = await client.patch(
                "/api/v1/incidents/INC-404/status",
                json={"status": "CLOSED"},
            )
        assert invalid.status_code == 422
        assert missing.status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_persistence_repository_incident_sql_queries() -> None:
    now = datetime(2026, 12, 15, 18, 0, tzinfo=timezone.utc)
    connection = RecordingConnection(
        fetchrow={
            "incident_id": "INC-0001",
            "title": "Test incident",
            "summary": "Summary",
            "severity": "HIGH",
            "confidence": 0.9,
            "confidence_rationale": "Strong evidence",
            "alert_ids": '["ALT-1"]',
            "finding_ids": '["FND-1"]',
            "agent_sources": '["os_agent"]',
            "confirmed_facts": "[]",
            "hypotheses": "[]",
            "cross_agent_analysis": "",
            "impact_assessment": "",
            "unconfirmed_impact": "[]",
            "missing_information": "[]",
            "attack_chain": "[]",
            "timeline": "[]",
            "relationship_assessments": "[]",
            "recommended_actions": "[]",
            "audit_history": "[]",
            "report": '{"analyst_status": "OPEN"}',
            "merged_into_incident_id": None,
            "first_observed_time": now,
            "last_observed_time": now,
            "created_at": now,
            "updated_at": now,
        }
    )
    repo = PersistenceRepository(RecordingPool(connection))  # type: ignore[arg-type]

    updated = asyncio.run(
        repo.update_incident_status(
            "INC-0001",
            "CLOSED",
            actor_username="analyst1",
            reason="Verified containment",
        )
    )

    assert updated is not None
    assert updated.incident_id == "INC-0001"
    assert any("FOR UPDATE" in sql for sql, _ in connection.statements)
    assert any("UPDATE incidents" in sql for sql, _ in connection.statements)
    update_args = next(
        args
        for sql, args in connection.statements
        if "UPDATE incidents" in sql
    )
    assert '"analyst_status": "CLOSED"' in update_args[1]
    assert "Verified containment" in update_args[3]
