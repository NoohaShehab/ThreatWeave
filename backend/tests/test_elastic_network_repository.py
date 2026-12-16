from datetime import datetime, timezone

import pytest

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClientError,
)
from app.modules.agents.network.elastic_repository import (
    ElasticNetworkRepository,
    build_connection_query,
)
from app.modules.agents.network.exceptions import (
    NetworkRepositoryError,
)


SOURCE_IP = "192.0.2.10"
DESTINATION_IP = "192.0.2.20"
START_TIME = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
END_TIME = datetime(2026, 11, 20, 10, 1, tzinfo=timezone.utc)


def make_hit(
    event_id="event-1",
    *,
    timestamp="2026-11-20T10:00:30Z",
    source_ip=SOURCE_IP,
    destination_ip=DESTINATION_IP,
    destination_port=443,
    orig_bytes=100,
):
    connection = {"state": "SF", "duration": 0.1}
    if orig_bytes is not None:
        connection["orig_bytes"] = orig_bytes

    return {
        "_index": "zeek-logs-2026.11.20",
        "_id": event_id,
        "_source": {
            "@timestamp": timestamp,
            "source": {"ip": source_ip, "port": 50000},
            "destination": {
                "ip": destination_ip,
                "port": destination_port,
            },
            "network": {"transport": "tcp"},
            "zeek": {"session_id": event_id, "connection": connection},
        },
    }


def make_response(hits, total=None):
    if total is None:
        total = len(hits)
    return {
        "hits": {
            "total": {"value": total, "relation": "eq"},
            "hits": hits,
        }
    }


class FakeElasticsearchClient:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def search_all(self, *, query, page_size, max_results, max_pages):
        self.calls.append({
            "query": query,
            "page_size": page_size,
            "max_results": max_results,
            "max_pages": max_pages,
        })
        if self.error is not None:
            raise self.error
        return self.response


def make_repository(response=None, error=None):
    client = FakeElasticsearchClient(response=response, error=error)
    return ElasticNetworkRepository(client), client


def test_repository_uses_search_all_with_scoped_filters_and_limits():
    repository, client = make_repository(
        make_response([make_hit()])
    )

    results = repository.search_connections(
        source_ip=SOURCE_IP,
        destination_ip=DESTINATION_IP,
        start_time=START_TIME,
        end_time=END_TIME,
    )

    assert len(results) == 1
    assert client.calls[0]["page_size"] == repository.PAGE_SIZE
    assert client.calls[0]["max_results"] == repository.MAX_RESULTS
    assert client.calls[0]["max_pages"] == repository.MAX_PAGES

    query = client.calls[0]["query"]
    filters = query["query"]["bool"]["filter"]
    assert {"term": {"log_source.keyword": "zeek"}} in filters
    assert {"term": {"event.dataset.keyword": "zeek.connection"}} in filters
    assert {"term": {"source.ip": SOURCE_IP}} in filters
    assert {"term": {"destination.ip": DESTINATION_IP}} in filters
    assert {
        "range": {
            "@timestamp": {
                "gte": START_TIME.isoformat(),
                "lt": END_TIME.isoformat(),
            }
        }
    } in filters
    assert query["track_total_hits"] is True
    assert query["sort"] == [{"@timestamp": "asc"}]


def test_source_only_search_preserves_query_without_destination_filter():
    query = build_connection_query(
        source_ip=SOURCE_IP,
        start_time=START_TIME,
        end_time=END_TIME,
    )
    filters = query["query"]["bool"]["filter"]

    assert {"term": {"source.ip": SOURCE_IP}} in filters
    assert not any("destination.ip" in item.get("term", {}) for item in filters)


def test_repository_preserves_half_open_time_filter():
    repository, client = make_repository(make_response([
        make_hit("at-start", timestamp=START_TIME.isoformat()),
        make_hit("before-end", timestamp="2026-11-20T10:00:59Z"),
        make_hit("at-end", timestamp=END_TIME.isoformat()),
    ]))

    results = repository.search_source_connections(
        SOURCE_IP, START_TIME, END_TIME
    )

    assert [event["event_id"] for event in results] == [
        "at-start",
        "before-end",
    ]
    assert client.calls[0]["query"]["query"]["bool"]["filter"][-1] == {
        "range": {
            "@timestamp": {
                "gte": START_TIME.isoformat(),
                "lt": END_TIME.isoformat(),
            }
        }
    }


def test_empty_results_are_returned_without_quality_issues():
    repository, _ = make_repository(make_response([]))

    assert repository.search_source_connections(
        SOURCE_IP, START_TIME, END_TIME
    ) == []
    assert repository.get_data_quality()["malformed_records"] == 0


@pytest.mark.parametrize(
    "response",
    [
        None,
        {},
        {"hits": []},
        {"hits": {"total": {"value": 1, "relation": "eq"}}},
        {
            "hits": {
                "total": {"value": 1, "relation": "gte"},
                "hits": [make_hit()],
            }
        },
        make_response([make_hit()], total=2),
        make_response([make_hit()], total=ElasticNetworkRepository.MAX_RESULTS + 1),
        {
            "hits": {
                "total": {"value": True, "relation": "eq"},
                "hits": [make_hit()],
            }
        },
    ],
)
def test_incomplete_or_over_limit_results_raise(response):
    repository, _ = make_repository(response)

    with pytest.raises(NetworkRepositoryError, match="Incomplete network search"):
        repository.search_source_connections(
            SOURCE_IP, START_TIME, END_TIME
        )


def test_search_all_failure_is_translated_to_repository_error():
    repository, _ = make_repository(
        error=ElasticsearchClientError("pagination failed")
    )

    with pytest.raises(
        NetworkRepositoryError,
        match="Failed to retrieve network logs: pagination failed",
    ):
        repository.search_source_connections(
            SOURCE_IP, START_TIME, END_TIME
        )


def test_more_than_ten_thousand_documents_are_processed():
    count = 10_001
    hits = [
        make_hit(
            f"event-{index}",
            timestamp="2026-11-20T10:00:30Z",
        )
        for index in range(count)
    ]
    repository, client = make_repository(make_response(hits))

    results = repository.search_source_connections(
        SOURCE_IP, START_TIME, END_TIME
    )

    assert len(results) == count
    assert len({event["event_id"] for event in results}) == count
    assert client.calls[0]["max_results"] >= count


def test_duplicate_malformed_and_optional_values_preserve_quality_reporting():
    valid_zero = make_hit("zero-bytes", orig_bytes=0)
    malformed_hit = "not-a-hit-object"
    missing_fields = {
        "_id": "missing-fields",
        "_source": {"@timestamp": "2026-11-20T10:00:31Z"},
    }
    duplicate = make_hit("duplicate")
    duplicate_conflict = make_hit("duplicate", destination_port=444)
    invalid_optional = make_hit("invalid-bytes", orig_bytes=-1)
    hits = [
        valid_zero,
        malformed_hit,
        missing_fields,
        duplicate,
        duplicate,
        duplicate_conflict,
        invalid_optional,
    ]
    repository, _ = make_repository(make_response(hits))

    results = repository.search_source_connections(
        SOURCE_IP, START_TIME, END_TIME
    )

    assert [event["event_id"] for event in results] == [
        "zero-bytes",
        "duplicate",
    ]
    assert results[0]["orig_bytes"] == 0
    quality = repository.get_data_quality()
    assert quality["duplicates_removed"] == 1
    assert quality["duplicate_id_conflicts"] == 1
    assert quality["malformed_records"] == 3
    assert {
        issue["code"] for issue in quality["issues"]
    } == {
        "normalization_failed",
        "missing_required_fields",
        "invalid_orig_bytes",
        "duplicate_event_id_conflict",
    }


def test_result_count_safety_limit_rejects_oversized_total_without_hits():
    repository, _ = make_repository(
        make_response([], total=ElasticNetworkRepository.MAX_RESULTS + 1)
    )

    with pytest.raises(NetworkRepositoryError, match="safety limit"):
        repository.search_source_connections(
            SOURCE_IP, START_TIME, END_TIME
        )


def test_default_dependencies_wires_elasticsearch_network_repository_and_closes():
    import asyncio
    from unittest.mock import MagicMock

    from app.modules.agents.network.elastic_repository import (
        create_elasticsearch_network_repository_factory,
    )
    from app.modules.orchestration.adapters import NetworkAgentAdapter
    from app.modules.orchestration.graph import _default_dependencies
    from app.modules.orchestration.models import AgentTask, OrchestratorDependencies
    from app.schemas.alerts import AlertSchema, Source, Target
    from app.schemas.investigations import InvestigationResultSchema

    deps = _default_dependencies()
    assert deps.network_repository_factory is not None

    def _bad_client():
        raise ElasticsearchClientError("ES_URL is missing")

    failing_factory = create_elasticsearch_network_repository_factory(
        client_factory=_bad_client
    )
    alert = AlertSchema(
        alert_id="ALT-NET-ES-1",
        rule_id="N-03",
        rule_type="custom",
        alert_type="n_03_webserver",
        severity="high",
        timestamp=START_TIME,
        source=Source(ip=SOURCE_IP),
        target=Target(ip=DESTINATION_IP, asset="web-server"),
    )
    with pytest.raises(NetworkRepositoryError, match="ES_URL is missing"):
        failing_factory(alert)

    mock_client = MagicMock()
    owned_factory = create_elasticsearch_network_repository_factory(
        client_factory=lambda: mock_client
    )
    adapter = NetworkAgentAdapter()
    task = AgentTask(
        agent_key="network",
        alert=alert,
        round_number=0,
        reason="Test ES network repository wiring",
        dedup_key="network|n_03_webserver",
    )
    adapter_deps = OrchestratorDependencies(
        network_repository_factory=owned_factory,
        network_runner=lambda a, _repo: InvestigationResultSchema(
            result_id="RES-NET-1",
            alert_id=a.alert_id,
            agent_id="network_agent",
            status="completed",
            confidence=0.8,
            findings=["Zeek connections reviewed."],
            evidence=[{"event_id": "EV-NET-1"}],
        ),
    )
    result, outcome = asyncio.run(adapter.run(task, adapter_deps))
    assert result is not None
    assert outcome.execution_status == "COMPLETED"
    mock_client.close.assert_called_once()
