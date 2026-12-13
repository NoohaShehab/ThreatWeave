"""Dashboard alert listing, totals, and target-label tests (no live database)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.main import app
from app.modules.auth.dependencies import get_current_user
from app.modules.persistence.repository import (
    _target_label,
    get_persistence_repository,
)
from app.schemas.dashboard import AlertRow, AlertTotals
from tests.fakes import FakePersistenceRepository, make_user_view


def _rows(count: int) -> list[AlertRow]:
    base = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    return [
        AlertRow(
            alert_id=f"ALT-{index:03d}",
            alert_type="ssh_bruteforce",
            severity="high",
            source_ip="10.0.0.5",
            target="web-01",
            event_timestamp=base - timedelta(minutes=index),
            duplicate_count=1,
            investigation_id=f"INV-{index:03d}",
            status="queued",
            confidence=None,
        )
        for index in range(count)
    ]


def _totals() -> AlertTotals:
    return AlertTotals(
        alerts=120,
        duplicates_collapsed=17,
        in_progress=3,
        completed=110,
        failed=7,
    )


def _install(repository: FakePersistenceRepository) -> None:
    app.dependency_overrides[get_persistence_repository] = lambda: repository
    app.dependency_overrides[get_current_user] = make_user_view


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


@pytest.mark.anyio
async def test_alerts_page_defaults_and_ordering() -> None:
    repository = FakePersistenceRepository(alerts=_rows(120), totals=_totals())
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/alerts")
        assert response.status_code == 200
        body = response.json()
        assert body["page"] == 1
        assert body["page_size"] == 50
        assert body["total_items"] == 120
        assert body["total_pages"] == 3
        assert len(body["items"]) == 50
        assert body["items"][0]["alert_id"] == "ALT-000"
        assert body["totals"]["duplicates_collapsed"] == 17
        assert body["totals"]["alerts"] == 120
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_alerts_page_paging_and_custom_size() -> None:
    repository = FakePersistenceRepository(alerts=_rows(120), totals=_totals())
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get(
                "/api/v1/alerts", params={"page": 3, "page_size": 25}
            )
            invalid = await client.get("/api/v1/alerts", params={"page": 0})
        assert response.status_code == 200
        body = response.json()
        assert body["page_size"] == 25
        assert body["total_pages"] == 5
        assert len(body["items"]) == 25
        assert body["items"][0]["alert_id"] == "ALT-050"
        assert invalid.status_code == 422
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_alerts_page_beyond_last_clamps_to_nearest_page() -> None:
    repository = FakePersistenceRepository(alerts=_rows(120), totals=_totals())
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/alerts", params={"page": 99})
        assert response.status_code == 200
        body = response.json()
        assert body["total_pages"] == 3
        assert body["page"] == 3
    finally:
        app.dependency_overrides.clear()


def test_clamp_page_bounds_to_last_page() -> None:
    from app.modules.persistence.repository import clamp_page

    assert clamp_page(99, 120, 50) == 3
    assert clamp_page(0, 120, 50) == 1
    assert clamp_page(2, 120, 50) == 2
    assert clamp_page(5, 0, 50) == 1


@pytest.mark.anyio
async def test_alerts_summary_returns_all_history_totals() -> None:
    repository = FakePersistenceRepository(alerts=_rows(3), totals=_totals())
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/alerts/summary")
        assert response.status_code == 200
        assert response.json() == {
            "alerts": 120,
            "duplicates_collapsed": 17,
            "in_progress": 3,
            "completed": 110,
            "failed": 7,
        }
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_alerts_summary_requires_a_session() -> None:
    app.dependency_overrides[get_persistence_repository] = lambda: FakePersistenceRepository()
    try:
        async with _client() as client:
            response = await client.get("/api/v1/alerts/summary")
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_alerts_requires_database() -> None:
    app.dependency_overrides[get_current_user] = make_user_view
    app.dependency_overrides[get_persistence_repository] = lambda: None
    try:
        async with _client() as client:
            response = await client.get("/api/v1/alerts")
        assert response.status_code == 503
        assert response.json()["detail"] == "Database is not configured"
    finally:
        app.dependency_overrides.clear()


def test_target_label_prefers_asset_then_ip_then_unknown() -> None:
    assert _target_label("web-01", "10.0.0.9") == "web-01"
    assert _target_label(None, "10.0.0.9") == "10.0.0.9"
    assert _target_label(None, None) == "unknown"


# ------------------------------------------------------------- report read


def _investigation(investigation_id: str = "INV-1"):
    from app.schemas.queue import InvestigationRecord
    from tests.fakes import make_alert

    return InvestigationRecord(
        investigation_id=investigation_id,
        dedup_key="dedup-1",
        status="completed",
        alert_ids=["ALT-1"],
        primary_alert=make_alert("ALT-1"),
        progress=[],
        report=None,
        error=None,
        created_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
        updated_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
    )


def _report():
    from app.schemas.dashboard import ReportPayload

    return ReportPayload(
        investigation_id="INV-1",
        alert_id="ALT-1",
        status="completed",
        confidence=0.82,
        results={"summary": "Confirmed compromise"},
        findings=[{"title": "Accepted password after brute force"}],
        evidence=[{"event_id": "evt-42", "note": "Accepted password"}],
        outcomes=[{"agent": "os_agent", "status": "completed"}],
        llm_events=[{"provider": "groq", "model": "llama"}],
        recommended_actions=[{"action": "Rotate credentials"}],
        created_at=datetime(2026, 12, 13, tzinfo=timezone.utc),
    )


@pytest.mark.anyio
async def test_report_payload_for_terminal_investigation() -> None:
    repository = FakePersistenceRepository(
        investigations=[_investigation()],
        report=_report(),
        status="completed",
    )
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/investigations/INV-1/report")
        assert response.status_code == 200
        body = response.json()
        assert body["investigation_id"] == "INV-1"
        assert body["alert_id"] == "ALT-1"
        assert body["status"] == "completed"
        assert body["confidence"] == 0.82
        assert body["results"]["summary"] == "Confirmed compromise"
        assert body["findings"][0]["title"].startswith("Accepted password")
        assert body["evidence"][0]["event_id"] == "evt-42"
        assert body["outcomes"][0]["agent"] == "os_agent"
        assert body["llm_events"][0]["provider"] == "groq"
        assert body["recommended_actions"][0]["action"] == "Rotate credentials"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
@pytest.mark.parametrize("status_value", ["queued", "running"])
async def test_report_conflicts_while_investigation_runs(status_value: str) -> None:
    repository = FakePersistenceRepository(
        investigations=[_investigation()],
        report=_report(),
        status=status_value,
    )
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/investigations/INV-1/report")
        assert response.status_code == 409
        assert response.json()["detail"] == f"Investigation is still {status_value}"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_report_for_unknown_investigation_is_404() -> None:
    repository = FakePersistenceRepository(investigations=[], report=None)
    _install(repository)
    try:
        async with _client() as client:
            response = await client.get("/api/v1/investigations/ghost/report")
        assert response.status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_report_defaults_are_empty_containers() -> None:
    from app.schemas.dashboard import ReportPayload

    payload = ReportPayload(
        investigation_id="INV-2",
        alert_id="ALT-2",
        status="failed",
    )
    assert payload.findings == []
    assert payload.evidence == []
    assert payload.outcomes == []
    assert payload.llm_events == []
    assert payload.recommended_actions == []
    assert payload.results == {}
    assert payload.confidence is None
