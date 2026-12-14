
import json

import httpx
import pytest

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)


@pytest.fixture(autouse=True)
def elasticsearch_env(monkeypatch):
    """Configure fake Elasticsearch credentials for unit tests."""

    monkeypatch.setenv("ES_URL", "https://elastic.test:9200")
    monkeypatch.setenv("ES_READONLY_API_KEY", "fake-test-key")
    monkeypatch.setenv(
        "ES_LOGS_INDICES",
        "logs-debian-default,logs-webserver-default",
    )
    monkeypatch.setenv("ES_VERIFY_TLS", "true")
    monkeypatch.setenv("ES_TIMEOUT", "60")
    monkeypatch.setenv("ES_CA_CERT", "")


@pytest.fixture
def valid_response():
    """Return a valid Elasticsearch search response."""

    return {
        "took": 10,
        "timed_out": False,
        "_shards": {
            "total": 2,
            "successful": 2,
            "skipped": 0,
            "failed": 0,
        },
        "hits": {
            "hits": [
                {
                    "_id": "test-event-001",
                    "_source": {
                        "log_source": "zeek",
                        "event": {
                            "dataset": "zeek.connection"
                        },
                    },
                }
            ]
        },
    }


@pytest.fixture
def make_client():
    """Create clients backed by a fake HTTP transport."""

    clients = []

    def factory(handler):
        client = ElasticsearchClient()

        client.close()

        client._client = httpx.Client(
            transport=httpx.MockTransport(handler),
            headers=client.headers,
            timeout=client.timeout,
        )

        clients.append(client)

        return client

    yield factory

    for client in clients:
        client.close()


def test_successful_search(make_client, valid_response):

    def handler(request):
        return httpx.Response(
            200,
            json=valid_response,
        )

    client = make_client(handler)

    result = client.search(
        query={"query": {"match_all": {}}}
    )

    assert result == valid_response
    assert len(result["hits"]["hits"]) == 1


def test_default_indices(make_client, valid_response):

    def handler(request):
        assert request.url.path == (
            "/logs-debian-default,"
            "logs-webserver-default/_search"
        )

        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    client.search(query={"size": 1})


def test_custom_indices(make_client, valid_response):

    def handler(request):
        assert request.url.path == (
            "/logs-webserver-default/_search"
        )

        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    client.search(
        query={"size": 1},
        indices=["logs-webserver-default"],
    )


def test_request_method_headers_and_body(
    make_client,
    valid_response,
):
    query = {
        "size": 1,
        "query": {
            "term": {
                "event.dataset.keyword": "zeek.connection"
            }
        },
    }

    def handler(request):
        assert request.method == "POST"

        assert request.headers["Authorization"] == (
            "ApiKey fake-test-key"
        )

        assert request.headers["Content-Type"] == (
            "application/json"
        )

        assert json.loads(request.content) == query

        assert request.url.params[
            "allow_partial_search_results"
        ] == "false"

        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    client.search(query=query)


def test_empty_search_results(
    make_client,
    valid_response,
):
    valid_response["hits"]["hits"] = []

    def handler(request):
        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    result = client.search(query={"size": 1})

    assert result["hits"]["hits"] == []


def test_missing_api_key(monkeypatch):

    monkeypatch.setenv("ES_READONLY_API_KEY", "")

    with pytest.raises(
        ElasticsearchClientError,
        match="ES_READONLY_API_KEY is missing",
    ):
        ElasticsearchClient()


def test_missing_url(monkeypatch):

    monkeypatch.setenv("ES_URL", "")

    with pytest.raises(
        ElasticsearchClientError,
        match="ES_URL is missing",
    ):
        ElasticsearchClient()


def test_insecure_url(monkeypatch):

    monkeypatch.setenv(
        "ES_URL",
        "http://elastic.test:9200",
    )

    with pytest.raises(
        ElasticsearchClientError,
        match="ES_URL must use HTTPS",
    ):
        ElasticsearchClient()


def test_invalid_tls_configuration(monkeypatch):

    monkeypatch.setenv("ES_VERIFY_TLS", "invalid")

    with pytest.raises(
        ElasticsearchClientError,
        match="ES_VERIFY_TLS must be true or false",
    ):
        ElasticsearchClient()


@pytest.mark.parametrize(
    "timeout",
    ["0", "-10", "invalid", "nan", "inf"],
)
def test_invalid_timeout(monkeypatch, timeout):

    monkeypatch.setenv("ES_TIMEOUT", timeout)

    with pytest.raises(
        ElasticsearchClientError,
        match="ES_TIMEOUT must be a positive number",
    ):
        ElasticsearchClient()


@pytest.mark.parametrize(
    "status_code, expected_message",
    [
        (401, "authentication failed"),
        (403, "access forbidden"),
        (404, "index or endpoint not found"),
        (500, "HTTP 500"),
    ],
)
def test_http_errors(
    make_client,
    status_code,
    expected_message,
):

    def handler(request):
        return httpx.Response(status_code)

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match=expected_message,
    ):
        client.search(query={"size": 1})


def test_request_timeout(make_client):

    def handler(request):
        raise httpx.ReadTimeout(
            "Request timed out",
            request=request,
        )

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="request timed out",
    ):
        client.search(query={"size": 1})


def test_connection_error(make_client):

    def handler(request):
        raise httpx.ConnectError(
            "Connection failed",
            request=request,
        )

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="ConnectError",
    ):
        client.search(query={"size": 1})


def test_invalid_json_response(make_client):

    def handler(request):
        return httpx.Response(
            200,
            text="Invalid JSON",
        )

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="invalid JSON",
    ):
        client.search(query={"size": 1})


def test_failed_shards(make_client, valid_response):

    valid_response["_shards"]["successful"] = 1
    valid_response["_shards"]["failed"] = 1

    def handler(request):
        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="failed shards",
    ):
        client.search(query={"size": 1})


def test_elasticsearch_search_timeout(
    make_client,
    valid_response,
):
    valid_response["timed_out"] = True

    def handler(request):
        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="search timed out",
    ):
        client.search(query={"size": 1})


def test_invalid_hits_format(
    make_client,
    valid_response,
):
    valid_response["hits"]["hits"] = None

    def handler(request):
        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="Invalid Elasticsearch hits format",
    ):
        client.search(query={"size": 1})


def test_missing_indices(make_client):

    def handler(request):
        pytest.fail("Invalid indices must not send a request")

    client = make_client(handler)

    with pytest.raises(
        ElasticsearchClientError,
        match="valid Elasticsearch index",
    ):
        client.search(
            query={"size": 1},
            indices=[],
        )


def test_context_manager_closes_client(
    make_client,
    valid_response,
):

    def handler(request):
        return httpx.Response(200, json=valid_response)

    client = make_client(handler)

    with client:
        client.search(query={"size": 1})

    assert client._client.is_closed


def _pit_open_response(pit_id="pit-1", *, failed=0):
    return {
        "id": pit_id,
        "_shards": {
            "total": 2,
            "successful": 2 - failed,
            "skipped": 0,
            "failed": failed,
        },
    }


def _pit_search_response(
    hits,
    total,
    *,
    pit_id="pit-1",
    relation="eq",
    timed_out=False,
    failed=0,
    took=2,
):
    return {
        "pit_id": pit_id,
        "took": took,
        "timed_out": timed_out,
        "_shards": {
            "total": 2,
            "successful": 2 - failed,
            "skipped": 0,
            "failed": failed,
        },
        "hits": {
            "total": {"value": total, "relation": relation},
            "hits": hits,
        },
    }


def _pit_hit(
    document_id,
    timestamp,
    shard_doc,
    index="logs-test",
    *,
    timestamp_sort=False,
):
    return {
        "_index": index,
        "_id": document_id,
        "_source": {"@timestamp": timestamp},
        "sort": (
            [timestamp, shard_doc]
            if timestamp_sort
            else [shard_doc]
        ),
    }


def test_search_all_pages_with_pit_and_tie_breaker(make_client):
    timestamp = "2026-12-01T10:00:00Z"
    first_page = [
        _pit_hit("event-1", timestamp, 10, timestamp_sort=True),
        _pit_hit("event-2", timestamp, 11, timestamp_sort=True),
    ]
    second_page = [
        _pit_hit("event-3", timestamp, 12, timestamp_sort=True)
    ]
    query = {
        "_source": ["@timestamp", "source.ip"],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"source.ip": "192.0.2.10"}},
                    {"term": {"destination.ip": "192.0.2.20"}},
                    {"term": {"event.dataset.keyword": "zeek.connection"}},
                    {
                        "range": {
                            "@timestamp": {
                                "gte": "2026-12-01T09:55:00Z",
                                "lt": "2026-12-01T10:00:00Z",
                            }
                        }
                    },
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
    }
    search_requests = []
    close_ids = []

    def handler(request):
        if (
            request.url.path.endswith("/_pit")
            and request.method == "POST"
        ):
            assert request.method == "POST"
            assert request.url.params["keep_alive"] == "1m"
            assert request.url.params["allow_partial_search_results"] == "false"
            return httpx.Response(200, json=_pit_open_response())

        if request.url.path == "/_search":
            body = json.loads(request.content)
            search_requests.append(body)
            assert request.method == "POST"
            assert body["query"] == query["query"]
            assert body["_source"] == query["_source"]
            assert body["track_total_hits"] is True
            assert body["size"] == 2
            assert body["sort"] == [
                {"@timestamp": "asc"},
                {"_shard_doc": "asc"},
            ]
            assert request.url.params["allow_partial_search_results"] == "false"

            if len(search_requests) == 1:
                assert body["pit"]["id"] == "pit-1"
                assert "search_after" not in body
                return httpx.Response(
                    200,
                    json=_pit_search_response(
                        first_page, 3, pit_id="pit-2"
                    ),
                )

            assert body["pit"]["id"] == "pit-2"
            assert body["search_after"] == first_page[-1]["sort"]
            return httpx.Response(
                200,
                json=_pit_search_response(
                    second_page, 3, pit_id="pit-3"
                ),
            )

        if request.url.path == "/_pit":
            assert request.method == "DELETE"
            close_ids.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )

        pytest.fail(f"Unexpected request path: {request.url.path}")

    client = make_client(handler)
    result = client.search_all(
        query,
        indices="logs-test",
        page_size=2,
    )

    assert [hit["_id"] for hit in result["hits"]["hits"]] == [
        "event-1",
        "event-2",
        "event-3",
    ]
    assert result["hits"]["total"] == {"value": 3, "relation": "eq"}
    assert result["took"] == 4
    assert "pit_id" not in result
    assert len(search_requests) == 2
    assert close_ids == ["pit-3"]


def test_search_all_single_page_and_empty_results(make_client):
    single_hit = _pit_hit("event-1", "2026-12-01T10:00:00Z", 1)
    close_ids = []
    query_count = 0

    def handler(request):
        nonlocal query_count
        if (
            request.url.path.endswith("/_pit")
            and request.method == "POST"
        ):
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            query_count += 1
            hits = [single_hit] if query_count == 1 else []
            total = 1 if query_count == 1 else 0
            return httpx.Response(
                200,
                json=_pit_search_response(hits, total),
            )
        if request.url.path == "/_pit":
            close_ids.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    client = make_client(handler)
    single = client.search_all({"query": {"match_all": {}}})
    empty = client.search_all({"query": {"match_none": {}}})

    assert single["hits"]["hits"] == [single_hit]
    assert empty["hits"]["hits"] == []
    assert empty["hits"]["total"] == {"value": 0, "relation": "eq"}
    assert query_count == 2
    assert close_ids == ["pit-1", "pit-1"]


@pytest.mark.parametrize(
    "response, message",
    [
        (_pit_search_response([], 0, timed_out=True), "timed out"),
        (_pit_search_response([], 0, failed=1), "failed shards"),
        (
            _pit_search_response([], 0, relation="gte"),
            "exact total hit count",
        ),
        (
            {
                "pit_id": "pit-1",
                "timed_out": False,
                "_shards": {
                    "total": 1,
                    "successful": 1,
                    "skipped": 0,
                    "failed": 0,
                },
                "hits": {"hits": []},
            },
            "exact total hit count",
        ),
        (
            _pit_search_response(
                [_pit_hit("event-1", "2026-12-01T10:00:00Z", 1)],
                0,
            ),
            "more hits than its exact total",
        ),
        (
            _pit_search_response(
                [_pit_hit("event-1", "2026-12-01T10:00:00Z", 1)],
                2,
            ),
            "terminated unexpectedly",
        ),
    ],
)
def test_search_all_rejects_incomplete_responses_and_closes_pit(
    make_client,
    response,
    message,
):
    closed = []

    def handler(request):
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            return httpx.Response(200, json=response)
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    with pytest.raises(ElasticsearchClientError, match=message):
        make_client(handler).search_all(
            {"query": {"match_all": {}}},
            page_size=2,
        )

    assert closed == ["pit-1"]


def test_search_all_rejects_repeated_cursor(make_client):
    timestamp = "2026-12-01T10:00:00Z"
    hits = [
        _pit_hit("event-1", timestamp, 1),
        _pit_hit("event-2", timestamp, 1),
    ]
    closed = []

    def handler(request):
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            return httpx.Response(
                200,
                json=_pit_search_response(hits, 2),
            )
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    with pytest.raises(
        ElasticsearchClientError,
        match="repeated a pagination cursor",
    ):
        make_client(handler).search_all(
            {"query": {"match_all": {}}},
            page_size=2,
        )

    assert closed == ["pit-1"]


def test_search_all_rejects_missing_cursor_and_duplicate_document(
    make_client,
):
    closed = []
    search_number = 0

    def handler(request):
        nonlocal search_number
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            search_number += 1
            if search_number == 1:
                hit = {
                    "_index": "logs-test",
                    "_id": "event-1",
                    "_source": {},
                }
                return httpx.Response(
                    200,
                    json=_pit_search_response([hit], 1),
                )
            if search_number == 2:
                hit = _pit_hit(
                    "event-invalid-cursor",
                    "2026-12-01T10:00:00Z",
                    1,
                )
                hit["sort"] = [{"invalid": "cursor"}, 1]
                return httpx.Response(
                    200,
                    json=_pit_search_response([hit], 1),
                )
            timestamp = "2026-12-01T10:00:00Z"
            return httpx.Response(
                200,
                json=_pit_search_response(
                    [
                        _pit_hit("same-id", timestamp, 1),
                        _pit_hit("same-id", timestamp, 2),
                    ],
                    2,
                ),
            )
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    client = make_client(handler)
    with pytest.raises(
        ElasticsearchClientError,
        match="missing its pagination cursor",
    ):
        client.search_all({"query": {"match_all": {}}})
    with pytest.raises(
        ElasticsearchClientError,
        match="invalid pagination cursor",
    ):
        client.search_all({"query": {"match_all": {}}})
    with pytest.raises(
        ElasticsearchClientError,
        match="duplicate document",
    ):
        client.search_all({"query": {"match_all": {}}})

    assert closed == ["pit-1", "pit-1", "pit-1"]


@pytest.mark.parametrize(
    "status_code, expected_message",
    [
        (401, "authentication failed"),
        (403, "access forbidden"),
    ],
)
def test_search_all_open_pit_authentication_and_permission_errors(
    make_client,
    status_code,
    expected_message,
):
    def handler(request):
        return httpx.Response(status_code)

    with pytest.raises(
        ElasticsearchClientError,
        match=expected_message,
    ):
        make_client(handler).search_all(
            {"query": {"match_all": {}}}
        )


@pytest.mark.parametrize(
    "status_code, expected_message",
    [
        (401, "authentication failed"),
        (403, "access forbidden"),
    ],
)
def test_search_all_page_failure_closes_pit(
    make_client,
    status_code,
    expected_message,
):
    closed = []

    def handler(request):
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            return httpx.Response(status_code)
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    with pytest.raises(
        ElasticsearchClientError,
        match=expected_message,
    ):
        make_client(handler).search_all(
            {"query": {"match_all": {}}}
        )

    assert closed == ["pit-1"]


def test_search_all_closes_pit_after_failed_page_request(make_client):
    closed = []

    def handler(request):
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            return httpx.Response(500)
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    with pytest.raises(ElasticsearchClientError, match="HTTP 500"):
        make_client(handler).search_all(
            {"query": {"match_all": {}}}
        )

    assert closed == ["pit-1"]


def test_search_all_closes_pit_after_open_shard_failure(make_client):
    closed = []

    def handler(request):
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(
                200,
                json=_pit_open_response(failed=1),
            )
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    with pytest.raises(ElasticsearchClientError, match="failed shards"):
        make_client(handler).search_all(
            {"query": {"match_all": {}}}
        )

    assert closed == ["pit-1"]


def test_search_all_max_results_and_pages_limits(make_client):
    closed = []
    page_number = 0

    def handler(request):
        nonlocal page_number
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            page_number += 1
            body = json.loads(request.content)
            if body["size"] == 2:
                hits = [
                    _pit_hit("event-1", "2026-12-01T10:00:00Z", 1),
                    _pit_hit("event-2", "2026-12-01T10:00:01Z", 2),
                ]
                return httpx.Response(
                    200,
                    json=_pit_search_response(hits, 2),
                )
            return httpx.Response(
                200,
                json=_pit_search_response(
                    [_pit_hit("event-1", "2026-12-01T10:00:00Z", 1)],
                    2,
                ),
            )
        if request.url.path == "/_pit" and request.method == "DELETE":
            closed.append(json.loads(request.content)["id"])
            return httpx.Response(
                200,
                json={"succeeded": True, "num_freed": 1},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    client = make_client(handler)
    with pytest.raises(ElasticsearchClientError, match="exceed max_results"):
        client.search_all(
            {"query": {"match_all": {}}},
            page_size=2,
            max_results=1,
        )
    with pytest.raises(ElasticsearchClientError, match="max_pages"):
        client.search_all(
            {"query": {"match_all": {}}},
            page_size=1,
            max_pages=1,
        )

    assert page_number == 2
    assert closed == ["pit-1", "pit-1"]


def test_search_all_rejects_invalid_safety_arguments(make_client):
    def handler(request):
        pytest.fail("Invalid safety arguments must not send requests")

    client = make_client(handler)
    invalid_arguments = (
        {"page_size": 0},
        {
            "page_size":
                ElasticsearchClient.MAX_SEARCH_ALL_PAGE_SIZE + 1
        },
        {"max_results": 0},
        {
            "max_results":
                ElasticsearchClient.MAX_SEARCH_ALL_RESULTS + 1
        },
        {"max_pages": 0},
        {
            "max_pages":
                ElasticsearchClient.MAX_SEARCH_ALL_PAGES + 1
        },
    )

    for kwargs in invalid_arguments:
        with pytest.raises(ElasticsearchClientError):
            client.search_all(
                {"query": {"match_all": {}}},
                **kwargs,
            )


def test_search_all_rejects_caller_pagination_state(make_client):
    client = make_client(
        lambda request: pytest.fail(
            "Caller pagination state must be rejected before requesting"
        )
    )
    queries = (
        {"query": {"match_all": {}}, "search_after": [1]},
        {"query": {"match_all": {}}, "pit": {"id": "external"}},
        {"query": {"match_all": {}}, "from": 1},
    )

    for query in queries:
        with pytest.raises(ElasticsearchClientError):
            client.search_all(query)


def test_search_all_requires_successful_pit_close(make_client):
    def handler(request):
        if request.url.path.endswith("/_pit") and request.method == "POST":
            return httpx.Response(200, json=_pit_open_response())
        if request.url.path == "/_search":
            return httpx.Response(
                200,
                json=_pit_search_response([], 0),
            )
        if request.url.path == "/_pit" and request.method == "DELETE":
            return httpx.Response(
                200,
                json={"succeeded": False, "num_freed": 0},
            )
        pytest.fail(f"Unexpected request path: {request.url.path}")

    with pytest.raises(ElasticsearchClientError, match="PIT closure"):
        make_client(handler).search_all(
            {"query": {"match_all": {}}}
        )


def test_existing_search_remains_single_non_pit_request(
    make_client,
    valid_response,
):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=valid_response)

    client = make_client(handler)
    result = client.search({"size": 1})

    assert result == valid_response
    assert len(requests) == 1
    assert requests[0].url.path == (
        "/logs-debian-default,logs-webserver-default/_search"
    )
    assert requests[0].method == "POST"
