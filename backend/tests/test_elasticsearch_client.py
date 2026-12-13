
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
