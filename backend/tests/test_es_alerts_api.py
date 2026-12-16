"""Tests for Elasticsearch-backed alerts repository and filtered GET /api/v1/alerts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from app.api.v1.alerts import get_es_alerts_repository
from app.infrastructure.elasticsearch.alerts_repository import (
    ElasticsearchAlertsRepository,
    normalize_alert_hit,
)
from app.infrastructure.elasticsearch.client import ElasticsearchClientError
from app.main import app
from app.modules.auth.dependencies import get_current_user
from app.modules.persistence.repository import get_persistence_repository
from app.schemas.dashboard import AlertRow, AlertTotals
from tests.fakes import FakePersistenceRepository, make_user_view


class FakeElasticsearchClient:
    """In-memory stand-in for ElasticsearchClient."""

    def __init__(
        self,
        response: dict[str, Any] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self.response = response or {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
        }
        self.error = error
        self.calls: list[tuple[dict[str, Any], str | list[str] | None]] = []

    def search(
        self,
        query: dict[str, Any],
        indices: str | list[str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append((query, indices))
        if self.error is not None:
            raise self.error
        return self.response


def _kibana_hit(
    doc_id: str = "kib-1",
    *,
    severity: str = "high",
    alert_type_tag: str = "catalog:ssh_bruteforce",
    source_ip: str = "203.0.113.5",
    host_name: str = "fs-srv-01",
    timestamp: str = "2026-12-15T18:00:00Z",
) -> dict[str, Any]:
    return {
        "_index": ".alerts-security.alerts-default",
        "_id": doc_id,
        "_source": {
            "@timestamp": timestamp,
            "kibana.alert.severity": severity,
            "kibana.alert.rule.name": "SSH Brute Force Attempt",
            "kibana.alert.rule.rule_id": "rule-ssh-01",
            "kibana.alert.rule.description": "Multiple failed SSH logins",
            "kibana.alert.rule.tags": ["sigma", alert_type_tag],
            "source": {"ip": source_ip},
            "host": {"name": host_name},
            "destination": {"ip": "100.73.235.62"},
        },
    }


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )


def test_normalize_alert_hit_handles_kibana_and_pre_normalized_shapes() -> None:
    kib = normalize_alert_hit(_kibana_hit("kib-42", severity="informational"))
    assert kib.alert_id == "kib-42"
    assert kib.severity == "info"
    assert kib.alert_type == "ssh_bruteforce"
    assert kib.source_ip == "203.0.113.5"
    assert kib.target == "fs-srv-01"
    assert kib.target_ip == "100.73.235.62"
    assert kib.rule_title == "SSH Brute Force Attempt"

    pre = normalize_alert_hit(
        {
            "_index": "siem-alerts",
            "_id": "doc-9",
            "_source": {
                "alert_id": "ALT-9",
                "alert_type": "web_sqli",
                "severity": "CRITICAL",
                "source_ip": "198.51.100.22",
                "target": {"ip": "10.0.1.5"},
                "event_timestamp": "2026-12-15T19:00:00+00:00",
            },
        }
    )
    assert pre.alert_id == "ALT-9"
    assert pre.severity == "critical"
    assert pre.alert_type == "web_sqli"
    assert pre.source_ip == "198.51.100.22"
    assert pre.target == "10.0.1.5"


def test_build_alerts_query_applies_stage2_filters() -> None:
    start = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
    query = ElasticsearchAlertsRepository.build_alerts_query(
        page=2,
        page_size=25,
        severity="high",
        alert_type="ssh_bruteforce",
        start_time=start,
        end_time=end,
        search="203.0.113.5",
    )

    assert query["from"] == 25
    assert query["size"] == 25
    filters = query["query"]["bool"]["filter"]
    assert len(filters) == 4
    assert {"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}} in filters
    search_clause = filters[3]["bool"]["should"]
    assert {"term": {"source.ip": "203.0.113.5"}} in search_clause


def test_build_alerts_query_skips_ip_term_for_non_ip_keyword() -> None:
    query = ElasticsearchAlertsRepository.build_alerts_query(
        page=1,
        page_size=50,
        search="web-server",
    )
    filters = query["query"]["bool"]["filter"]
    should = filters[0]["bool"]["should"]
    assert not any(
        isinstance(clause, dict) and "source.ip" in clause.get("term", {})
        for clause in should
    )


@pytest.mark.anyio
async def test_get_alerts_queries_elasticsearch_and_enriches_postgres() -> None:
    es_client = FakeElasticsearchClient(
        response={
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {
                "total": {"value": 1, "relation": "eq"},
                "hits": [_kibana_hit("ALT-ES-1", severity="critical")],
            },
        }
    )
    es_repo = ElasticsearchAlertsRepository(
        client=es_client,  # type: ignore[arg-type]
        indices=[".alerts-security.alerts-default"],
    )
    pg_repo = FakePersistenceRepository(
        alerts=[
            AlertRow(
                alert_id="ALT-ES-1",
                alert_type="ssh_bruteforce",
                severity="critical",
                source_ip="203.0.113.5",
                target="fs-srv-01",
                event_timestamp=datetime(2026, 12, 15, 18, 0, tzinfo=timezone.utc),
                duplicate_count=4,
                investigation_id="INV-ES-1",
                status="completed",
                confidence=0.91,
            )
        ],
        totals=AlertTotals(
            alerts=1,
            duplicates_collapsed=3,
            in_progress=0,
            completed=1,
            failed=0,
        ),
    )

    app.dependency_overrides[get_current_user] = make_user_view
    app.dependency_overrides[get_es_alerts_repository] = lambda: es_repo
    app.dependency_overrides[get_persistence_repository] = lambda: pg_repo
    try:
        async with _client() as client:
            res = await client.get(
                "/api/v1/alerts",
                params={
                    "severity": "critical",
                    "alert_type": "ssh_bruteforce",
                    "start_time": "2026-12-15T00:00:00Z",
                    "end_time": "2026-12-15T23:59:59Z",
                    "q": "203.0.113.5",
                },
            )
        assert res.status_code == 200
        body = res.json()
        assert body["total_items"] == 1
        assert len(body["items"]) == 1
        item = body["items"][0]
        assert item["alert_id"] == "ALT-ES-1"
        assert item["investigation_id"] == "INV-ES-1"
        assert item["status"] == "completed"
        assert item["duplicate_count"] == 4
        assert item["confidence"] == 0.91
        assert body["totals"]["duplicates_collapsed"] == 3
        assert len(es_client.calls) == 1
        sent_query, sent_indices = es_client.calls[0]
        assert sent_indices == [".alerts-security.alerts-default"]
        assert "filter" in sent_query["query"]["bool"]
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_get_alerts_es_error_returns_502_and_invalid_range_returns_422() -> None:
    es_repo = ElasticsearchAlertsRepository(
        client=FakeElasticsearchClient(
            error=ElasticsearchClientError("Elasticsearch request timed out")
        ),  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_current_user] = make_user_view
    app.dependency_overrides[get_es_alerts_repository] = lambda: es_repo
    app.dependency_overrides[get_persistence_repository] = lambda: None
    try:
        async with _client() as client:
            bad_range = await client.get(
                "/api/v1/alerts",
                params={
                    "start_time": "2026-12-15T20:00:00Z",
                    "end_time": "2026-12-15T10:00:00Z",
                },
            )
            es_fail = await client.get("/api/v1/alerts")
        assert bad_range.status_code == 422
        assert es_fail.status_code == 502
        assert "Elasticsearch" in es_fail.json()["detail"]
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_get_alerts_postgres_fallback_filters() -> None:
    rows = [
        AlertRow(
            alert_id="ALT-1",
            alert_type="ssh_bruteforce",
            severity="high",
            source_ip="10.0.0.5",
            target="fs-srv-01",
            event_timestamp=datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc),
            duplicate_count=1,
        ),
        AlertRow(
            alert_id="ALT-2",
            alert_type="web_sqli",
            severity="critical",
            source_ip="198.51.100.7",
            target="web-server",
            event_timestamp=datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc),
            duplicate_count=1,
        ),
    ]
    repo = FakePersistenceRepository(alerts=rows)
    app.dependency_overrides[get_current_user] = make_user_view
    app.dependency_overrides[get_es_alerts_repository] = lambda: None
    app.dependency_overrides[get_persistence_repository] = lambda: repo
    try:
        async with _client() as client:
            res = await client.get(
                "/api/v1/alerts",
                params={"severity": "critical", "search": "198.51.100.7"},
            )
        assert res.status_code == 200
        body = res.json()
        assert body["total_items"] == 1
        assert body["items"][0]["alert_id"] == "ALT-2"
    finally:
        app.dependency_overrides.clear()
