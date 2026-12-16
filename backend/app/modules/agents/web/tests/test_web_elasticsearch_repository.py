"""Tests for the Web Log Repository (mocked shared Elasticsearch client).

No live Elasticsearch is required. A litellm stub is injected only when
the optional packages are absent in this environment, so the real AI
analyzer can be exercised with a mocked LLM in the full-pipeline test.
"""

import copy
import json
import sys
import types
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

try:  # pragma: no cover - environment dependent
    import litellm  # noqa: F401
    import langchain_litellm  # noqa: F401
except ImportError:  # pragma: no cover - env without optional LLM deps
    _litellm_stub = types.ModuleType("litellm")
    _litellm_stub.Router = object  # type: ignore[attr-defined]
    sys.modules.setdefault("litellm", _litellm_stub)
    _langchain_stub = types.ModuleType("langchain_litellm")
    _langchain_stub.ChatLiteLLMRouter = object  # type: ignore[attr-defined]
    sys.modules.setdefault("langchain_litellm", _langchain_stub)

import pytest

from app.infrastructure.elasticsearch.client import ElasticsearchClientError
from app.modules.agents.web.agent import (
    investigate_web_alert,
    investigate_web_alert_with_repository,
)
from app.modules.agents.web.repository import (
    MAX_BODY_CHARS,
    MAX_EVENTS_FOR_AI,
    WEB_INDEX,
    WebLogRepository,
    WebRepositoryError,
    build_document_ids_query,
    build_related_query,
    create_elasticsearch_web_events_provider,
    normalize_elasticsearch_hit,
    parse_document_references,
)
from app.modules.agents.web.services.evidence import build_evidence
from app.modules.agents.web.tools.event_tools import get_related_events
from app.schemas.alerts import AlertSchema

ALERT_TS = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
SOURCE_IP = "192.0.2.10"
DEST_IP = "192.0.2.20"


def make_alert(evidence=None):
    return AlertSchema(
        alert_id="ALERT-ES-001",
        rule_id="SIG-W-01",
        rule_type="sigma",
        alert_type="sig_w_01",
        severity="high",
        timestamp=ALERT_TS,
        source={"ip": SOURCE_IP},
        target={"ip": DEST_IP, "asset": "web-server-01"},
        evidence=evidence if evidence is not None else [],
        details={},
    )


def make_source(**overrides):
    source = {
        "@timestamp": "2026-11-20T10:00:00Z",
        "source": {"ip": SOURCE_IP},
        "destination": {"ip": DEST_IP},
        "host": {"name": "web-server-01"},
        "url": {
            "domain": "example.com",
            "original": "http://example.com/products?id=1",
        },
        "http": {
            "request": {
                "method": "GET",
                "body": {"content": "id=1"},
                "referrer": "http://example.com/",
            },
            "response": {"status_code": 200},
        },
        "user_agent": {"original": "Mozilla/5.0"},
        "log_source": "apache_access",
        "event": {"dataset": "apache.access"},
        "modsecurity": {"transaction_id": "tx-123"},
        "zeek": {"session_id": "zeek-uid-1"},
    }
    source.update(overrides)
    return source


def make_hit(doc_id="doc-1", *, index=WEB_INDEX, source=None, **source_overrides):
    if source is None:
        source = make_source(**source_overrides)
    return {"_index": index, "_id": doc_id, "_source": source}


def make_response(hits, *, total=None, **extra):
    if total is None:
        total = len(hits)
    response = {
        "timed_out": False,
        "_shards": {"total": 1, "successful": 1, "failed": 0},
        "hits": {
            "total": {"value": total, "relation": "eq"},
            "hits": hits,
        },
    }
    response.update(extra)
    return response


class FakeElasticsearchClient:
    """Records calls; dispatches search() by ids-vs-bool query shape."""

    def __init__(
        self,
        *,
        explicit_hits=None,
        related_hits=None,
        related_total=None,
        search_all_hits=None,
        search_all_total=None,
        error=None,
        search_all_error=None,
        search_response_override=None,
    ):
        self.explicit_hits = explicit_hits or []
        self.related_hits = related_hits or []
        self.related_total = related_total
        self.search_all_hits = search_all_hits
        self.search_all_total = search_all_total
        self.error = error
        self.search_all_error = search_all_error
        self.search_response_override = search_response_override
        self.search_calls = []
        self.search_all_calls = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        self.closed = True

    def search(self, query=None, indices=None):
        self.search_calls.append(
            {"query": copy.deepcopy(query), "indices": indices}
        )
        if self.error is not None:
            raise self.error
        if self.search_response_override is not None:
            return self.search_response_override
        inner = (query or {}).get("query", {})
        if "ids" in inner:
            return make_response(list(self.explicit_hits))
        return make_response(
            list(self.related_hits), total=self.related_total
        )

    def search_all(self, query=None, indices=None, page_size=1000, **kwargs):
        self.search_all_calls.append(
            {
                "query": copy.deepcopy(query),
                "indices": indices,
                "page_size": page_size,
                "kwargs": kwargs,
            }
        )
        if self.search_all_error is not None:
            raise self.search_all_error
        if self.error is not None:
            raise self.error
        hits = list(self.search_all_hits or [])
        return make_response(hits, total=self.search_all_total)


def make_repo(**client_kwargs):
    client = FakeElasticsearchClient(**client_kwargs)
    return WebLogRepository(client=client), client


# ---------------------------------------------------------------------------
# 1-3. ECS mapping / optional fields / flat dummy compatibility
# ---------------------------------------------------------------------------

def test_ecs_mapping_full_hit():
    event = normalize_elasticsearch_hit(make_hit("doc-42"))
    assert event is not None
    assert event["event_id"] == "doc-42"
    assert event["doc_id"] == "doc-42"
    assert event["index"] == WEB_INDEX
    assert event["timestamp"] == "2026-11-20T10:00:00Z"
    assert event["source_ip"] == SOURCE_IP
    assert event["destination_ip"] == DEST_IP
    assert event["target_ip"] == DEST_IP
    assert event["target"] == "web-server-01"
    assert event["target_asset"] == "web-server-01"
    assert event["url_domain"] == "example.com"
    assert event["target_domain"] == "example.com"
    assert event["request"]["method"] == "GET"
    assert event["request"]["url"] == "http://example.com/products?id=1"
    assert event["request"]["body"] == "id=1"
    assert event["request"]["headers"]["User-Agent"] == "Mozilla/5.0"
    assert event["request"]["headers"]["Referer"] == "http://example.com/"
    assert event["response"]["status_code"] == 200
    assert event["log_source"] == "apache_access"
    assert event["event_dataset"] == "apache.access"
    assert event["modsecurity_transaction_id"] == "tx-123"
    assert event["zeek_uid"] == "zeek-uid-1"


def test_ecs_mapping_missing_optional_fields():
    hit = make_hit(
        "doc-min",
        source={"@timestamp": "2026-11-20T10:00:00Z", "source": {"ip": SOURCE_IP}},
    )
    event = normalize_elasticsearch_hit(hit)
    assert event is not None
    assert event["event_id"] == "doc-min"
    assert event["source_ip"] == SOURCE_IP
    assert event["request"]["method"] is None
    assert event["request"]["url"] is None
    assert event["request"]["body"] is None
    assert event["request"]["headers"] == {}
    assert event["response"]["status_code"] is None
    assert "log_source" not in event
    assert "modsecurity_transaction_id" not in event


def test_ecs_mapping_alternative_flat_dotted_source():
    hit = {
        "_index": WEB_INDEX,
        "_id": "doc-flat",
        "_source": {
            "@timestamp": "2026-11-20T10:00:05Z",
            "source.ip": SOURCE_IP,
            "url.original": "/products?id=2",
            "http.request.method": "POST",
            "http.response.status_code": "403",
            "log_source": "modsecurity",
        },
    }
    event = normalize_elasticsearch_hit(hit)
    assert event is not None
    assert event["source_ip"] == SOURCE_IP
    assert event["request"]["method"] == "POST"
    assert event["response"]["status_code"] == 403


def test_malformed_hits_never_get_fabricated_ids():
    assert normalize_elasticsearch_hit("not-a-hit") is None
    assert normalize_elasticsearch_hit({"_source": make_source()}) is None
    assert normalize_elasticsearch_hit({"_id": "  ", "_source": make_source()}) is None
    assert normalize_elasticsearch_hit({"_id": "doc-x"}) is None
    assert normalize_elasticsearch_hit(
        {"_id": "doc-x", "_source": "not-a-dict"}
    ) is None


def test_flat_dummy_event_compatibility_unchanged():
    from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS
    from app.modules.agents.web.data.alerts import DUMMY_ALERTS

    result = get_related_events(DUMMY_ALERTS[0], source_events=DUMMY_HTTP_EVENTS)
    ids = {e["event_id"] for e in result}
    assert {"WEB-EVENT-001", "WEB-EVENT-004"}.issubset(ids)
    evidence = build_evidence([DUMMY_HTTP_EVENTS[0]])[0]
    assert evidence["event_id"] == "WEB-EVENT-001"
    assert "index" not in evidence and "doc_id" not in evidence


# ---------------------------------------------------------------------------
# 4-7. Evidence parsing, exact retrieval, allowlist
# ---------------------------------------------------------------------------

def test_string_evidence_retrieved_as_document_id():
    alert = make_alert(evidence=["doc-str"])
    repo, client = make_repo(
        explicit_hits=[make_hit("doc-str")], related_hits=[]
    )
    events = repo.get_events_for_alert(alert)
    assert [e["event_id"] for e in events] == ["doc-str"]
    ids_query = client.search_calls[0]["query"]
    assert ids_query["query"]["ids"]["values"] == ["doc-str"]


def test_dict_evidence_retrieved_with_exact_ids_query():
    alert = make_alert(
        evidence=[
            {
                "data_stream": WEB_INDEX,
                "index": WEB_INDEX,
                "doc_id": "doc-dict",
                "timestamp": "2026-11-20T10:00:00Z",
                "log_source": "modsecurity",
                "event_dataset": "apache.access",
                "url_original": "/products?id=1",
                "http_method": "GET",
            }
        ]
    )
    repo, client = make_repo(
        explicit_hits=[make_hit("doc-dict", log_source="modsecurity")],
        related_hits=[],
    )
    events = repo.get_events_for_alert(alert)
    assert events[0]["event_id"] == "doc-dict"
    call = client.search_calls[0]
    assert call["indices"] == [WEB_INDEX]
    assert call["query"]["query"] == {"ids": {"values": ["doc-dict"]}}
    assert call["query"]["size"] == 1


def test_build_document_ids_query_structure():
    query = build_document_ids_query(["a", "a", " b "])
    assert query["query"]["ids"]["values"] == ["a", "b"]
    assert query["size"] == 2
    assert "@timestamp" in query["_source"]


def test_non_allowlisted_index_is_never_queried():
    alert = make_alert(
        evidence=[{"index": "logs-debian-default", "doc_id": "evil-doc"}]
    )
    assert parse_document_references(alert) == []
    repo, client = make_repo(
        explicit_hits=[make_hit("evil-doc")], related_hits=[]
    )
    assert repo.get_events_for_alert(alert) == []
    for call in client.search_calls:
        inner = call["query"].get("query", {})
        if "ids" in inner:
            assert "evil-doc" not in inner["ids"]["values"]


def test_dict_evidence_in_memory_correlation_bypasses_filters():
    alert = make_alert(
        evidence=[{"index": WEB_INDEX, "doc_id": "doc-mem"}]
    )
    event = {
        "event_id": "doc-mem",
        "doc_id": "doc-mem",
        "index": WEB_INDEX,
        "source_ip": "203.0.113.99",
        "target": "other-server",
        "timestamp": "2026-11-20T01:00:00Z",
        "request": {"method": "GET", "url": "/x", "headers": {}, "body": None},
        "response": {"status_code": 200},
    }
    assert get_related_events(alert, source_events=[event]) == [event]


# ---------------------------------------------------------------------------
# 8-9. Related query construction + non-Web filtering
# ---------------------------------------------------------------------------

def test_related_query_construction():
    alert = make_alert(
        evidence=[
            {
                "doc_id": "doc-1",
                "http_method": "POST",
                "url_original": "http://example.com/products?id=1",
            }
        ]
    )
    query = build_related_query(alert)
    assert query["sort"] == [{"@timestamp": "asc"}]
    assert query["size"] == MAX_EVENTS_FOR_AI
    bool_query = query["query"]["bool"]
    filters = bool_query["filter"]
    assert {"terms": {"log_source.keyword": ["apache_access", "modsecurity"]}} in filters
    assert {"term": {"source.ip": SOURCE_IP}} in filters
    # Target matches by destination IP *or* host asset (either/or clause).
    target_clause = {
        "bool": {
            "should": [
                {"term": {"destination.ip": DEST_IP}},
                {"term": {"host.name": "web-server-01"}},
            ],
            "minimum_should_match": 1,
        }
    }
    assert target_clause in filters
    assert {
        "range": {
            "@timestamp": {
                "gte": "2026-11-20T09:55:00+00:00",
                "lte": "2026-11-20T10:05:00+00:00",
            }
        }
    } in filters
    should = bool_query["should"]
    assert {"term": {"http.request.method.keyword": "POST"}} in should
    assert any("wildcard" in clause for clause in should)


def test_zeek_only_events_are_filtered_from_related_and_explicit():
    zeek_source = make_source(
        log_source="zeek", event={"dataset": "zeek.dns"}
    )
    alert = make_alert(evidence=[{"doc_id": "zeek-doc"}])
    repo, _client = make_repo(
        explicit_hits=[make_hit("zeek-doc", source=zeek_source)],
        related_hits=[
            make_hit("zeek-rel", source=zeek_source),
            make_hit("web-rel"),
        ],
    )
    events = repo.get_events_for_alert(alert)
    assert [e["event_id"] for e in events] == ["web-rel"]


# ---------------------------------------------------------------------------
# 10-11. Explicit priority + dedup
# ---------------------------------------------------------------------------

def test_explicit_priority_over_related_cap():
    related = [
        make_hit(
            f"rel-{i}",
            source=make_source(
                **{"@timestamp": (ALERT_TS + timedelta(seconds=i)).isoformat()}
            ),
        )
        for i in range(150)
    ]
    alert = make_alert(evidence=[{"doc_id": "doc-explicit"}])
    repo, _client = make_repo(
        explicit_hits=[make_hit("doc-explicit")], related_hits=related
    )
    events = repo.get_events_for_alert(alert)
    assert len(events) == MAX_EVENTS_FOR_AI
    assert events[0]["event_id"] == "doc-explicit"


def test_deduplication_by_index_and_doc_id():
    alert = make_alert(evidence=[{"doc_id": "doc-1"}])
    repo, _client = make_repo(
        explicit_hits=[make_hit("doc-1")],
        related_hits=[make_hit("doc-1"), make_hit("doc-2")],
    )
    events = repo.get_events_for_alert(alert)
    ids = [e["event_id"] for e in events]
    assert ids.count("doc-1") == 1
    assert set(ids) == {"doc-1", "doc-2"}


def test_explicit_document_without_timestamp_is_kept():
    alert = make_alert(evidence=[{"doc_id": "doc-nots"}])
    source = make_source()
    del source["@timestamp"]
    repo, _client = make_repo(
        explicit_hits=[make_hit("doc-nots", source=source)], related_hits=[]
    )
    events = repo.get_events_for_alert(alert)
    assert events[0]["event_id"] == "doc-nots"
    assert events[0]["timestamp"] is None


# ---------------------------------------------------------------------------
# 12-15. search vs search_all, extraction, large-result AI cap
# ---------------------------------------------------------------------------

def test_ordinary_query_uses_search_only():
    repo, client = make_repo(related_hits=[make_hit("doc-1")])
    events = repo.get_events_for_alert(make_alert())
    assert len(events) == 1
    assert client.search_all_calls == []
    assert client.search_calls[0]["indices"] == [WEB_INDEX]
    # Hits extracted from response["hits"]["hits"] by the fake shape:
    assert client.search_calls[0]["query"]["query"]["bool"]["filter"]


def test_large_result_set_escalates_to_search_all_page_size_1000():
    count = 2500
    all_hits = [
        make_hit(
            f"doc-{i}",
            source=make_source(
                **{
                    "@timestamp": (
                        ALERT_TS + timedelta(seconds=i - count // 2)
                    ).isoformat()
                }
            ),
        )
        for i in range(count)
    ]
    repo, client = make_repo(
        related_hits=all_hits[:2],
        related_total=count,
        search_all_hits=all_hits,
        search_all_total=count,
    )
    events = repo.get_events_for_alert(make_alert())
    assert len(client.search_all_calls) == 1
    call = client.search_all_calls[0]
    assert call["page_size"] == 1000
    assert call["indices"] == [WEB_INDEX]
    assert len(events) == MAX_EVENTS_FOR_AI
    # Closest-to-alert event (offset 0) survives the AI cap.
    assert f"doc-{count // 2}" in {e["event_id"] for e in events}


def test_no_escalation_when_total_matches_bounded_hits():
    hits = [make_hit("a"), make_hit("b")]
    repo, client = make_repo(related_hits=hits, related_total=2)
    assert len(repo.get_events_for_alert(make_alert())) == 2
    assert client.search_all_calls == []


# ---------------------------------------------------------------------------
# 16. Body truncation
# ---------------------------------------------------------------------------

def test_large_request_body_is_truncated():
    source = make_source()
    source["http"]["request"]["body"]["content"] = "A" * 20000
    event = normalize_elasticsearch_hit(make_hit("doc-big", source=source))
    assert event is not None
    body = event["request"]["body"]
    assert len(body) <= MAX_BODY_CHARS
    assert body.endswith("...[TRUNCATED]")


# ---------------------------------------------------------------------------
# 17-19. Missing docs, failures, no dummy fallback
# ---------------------------------------------------------------------------

def test_missing_explicit_document_falls_back_to_related_only():
    alert = make_alert(evidence=[{"doc_id": "gone"}])
    repo, _client = make_repo(
        explicit_hits=[], related_hits=[make_hit("doc-1")]
    )
    events = repo.get_events_for_alert(alert)
    assert [e["event_id"] for e in events] == ["doc-1"]


def test_missing_documents_and_empty_related_returns_empty():
    alert = make_alert(evidence=[{"doc_id": "gone"}])
    repo, _client = make_repo(explicit_hits=[], related_hits=[])
    assert repo.get_events_for_alert(alert) == []


@pytest.mark.parametrize(
    "message",
    ["Elasticsearch authentication failed", "Elasticsearch request timed out"],
)
def test_auth_and_timeout_failures_raise_repository_error(message):
    repo, _client = make_repo(error=ElasticsearchClientError(message))
    with pytest.raises(WebRepositoryError, match=message.split()[1]):
        repo.get_events_for_alert(make_alert())


def test_search_all_failure_raises_repository_error():
    repo, _client = make_repo(
        related_hits=[make_hit("a")],
        related_total=5000,
        search_all_error=ElasticsearchClientError(
            "Elasticsearch request timed out"
        ),
    )
    with pytest.raises(WebRepositoryError, match="timed out"):
        repo.get_events_for_alert(make_alert())


@pytest.mark.parametrize(
    "override",
    [
        {"timed_out": True},
        {"_shards": {"total": 1, "successful": 0, "failed": 1}},
    ],
)
def test_timed_out_or_failed_shard_responses_raise(override):
    repo, _client = make_repo(
        search_response_override=make_response([], **override)
    )
    with pytest.raises(WebRepositoryError):
        repo.get_events_for_alert(make_alert())


def test_production_provider_never_falls_back_to_dummy():
    provider = create_elasticsearch_web_events_provider(
        client=FakeElasticsearchClient(
            error=ElasticsearchClientError("ES_URL is missing")
        )
    )
    with pytest.raises(WebRepositoryError):
        provider(make_alert())


def test_provider_missing_config_via_factory_raises_without_dummy():
    def bad_factory():
        raise ElasticsearchClientError("ES_URL is missing")

    provider = create_elasticsearch_web_events_provider(client_factory=bad_factory)
    with pytest.raises(WebRepositoryError, match="ES_URL is missing"):
        provider(make_alert())


def test_provider_uses_one_client_per_alert_not_per_event():
    created = []

    def factory():
        client = FakeElasticsearchClient(
            explicit_hits=[make_hit("doc-1")],
            related_hits=[make_hit("doc-2"), make_hit("doc-3")],
        )
        created.append(client)
        return client

    provider = create_elasticsearch_web_events_provider(client_factory=factory)
    alert = make_alert(evidence=[{"doc_id": "doc-1"}])
    events = provider(alert)
    assert len(events) == 3
    assert len(created) == 1
    assert created[0].closed is True


# ---------------------------------------------------------------------------
# 20-21. Full mocked pipeline + evidence traceability
# ---------------------------------------------------------------------------

def _fake_llm_for(assessments):
    payload = {
        "assessments": assessments,
        "overall_confidence": 0.85,
        "summary": "Suspicious SQL payload observed in original Web log.",
        "attack_assessment": "Attempted exploitation; success not confirmed.",
        "attack_chain": ["Attacker sent a suspicious HTTP request."],
        "impact_assessment": "Potential database exposure is not confirmed.",
        "recommended_actions": ["Review database logs."],
        "limitations": ["Successful exploitation is not confirmed."],
    }
    llm = types.SimpleNamespace()
    llm.invoke = lambda messages: SimpleNamespace(
        content=json.dumps(payload)
    )
    return llm


def test_full_pipeline_alert_to_investigation_result():
    alert = make_alert(evidence=[{"index": WEB_INDEX, "doc_id": "doc-1"}])
    repo, _client = make_repo(
        explicit_hits=[make_hit("doc-1")], related_hits=[]
    )
    llm = _fake_llm_for(
        [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["SQL injection syntax"],
                "reasoning": "Original log contains a suspicious payload.",
            }
        ]
    )
    provider = create_elasticsearch_web_events_provider(repository=repo)
    retrieved = provider(alert)
    assert retrieved[0]["index"] == WEB_INDEX

    with patch(
        "app.modules.agents.web.services.ai_analyzer.build_web_llm",
        return_value=llm,
    ):
        result = investigate_web_alert(alert, retrieved)

    assert result.agent_id == "WEB"
    assert result.alert_id == alert.alert_id
    assert result.status == "COMPLETED"
    assert result.findings
    # event-0 maps back to the original Elasticsearch document.
    assert result.evidence[0]["event_reference"] == "event-0"
    assert result.evidence[0]["event_id"] == "doc-1"
    assert result.evidence[0]["doc_id"] == "doc-1"
    assert result.evidence[0]["index"] == WEB_INDEX
    assert result.evidence[0]["timestamp"] == "2026-11-20T10:00:00Z"


def test_investigate_with_repository_uses_mapped_events():
    alert = make_alert(evidence=[{"doc_id": "doc-9"}])
    repo, _client = make_repo(
        explicit_hits=[make_hit("doc-9")], related_hits=[]
    )
    ai_result = {
        "status": "COMPLETED",
        "assessment_status": "COMPLETED",
        "assessments": [
            {
                "event_reference": "event-0",
                "verdict": "suspicious",
                "confidence": 0.85,
                "indicators": ["payload"],
                "reasoning": "Suspicious.",
            }
        ],
        "matched_event_indices": [0],
        "evidence": [{"event_id": "doc-9", "index": WEB_INDEX, "doc_id": "doc-9"}],
        "summary": "Suspicious.",
        "attack_assessment": "Attempted exploitation.",
        "attack_chain": [],
        "impact_assessment": "Unknown.",
        "recommended_actions": ["Review logs."],
        "limitations": [],
        "overall_confidence": 0.85,
        "unassessed_event_references": [],
    }
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai",
        return_value=ai_result,
    ) as mock_ai:
        result = investigate_web_alert_with_repository(alert, repository=repo)

    assert result.status == "COMPLETED"
    sent_events = mock_ai.call_args.kwargs["events"]
    assert sent_events[0]["event_id"] == "doc-9"
    assert sent_events[0]["doc_id"] == "doc-9"
    assert sent_events[0]["request"]["method"] == "GET"


def test_build_evidence_preserves_es_traceability_without_redacting_uids():
    event = normalize_elasticsearch_hit(make_hit("doc-1"))
    evidence = build_evidence([event])[0]
    assert evidence["index"] == WEB_INDEX
    assert evidence["doc_id"] == "doc-1"
    assert evidence["event_id"] == "doc-1"
    assert evidence["log_source"] == "apache_access"
    assert evidence["modsecurity_transaction_id"] == "tx-123"
    assert evidence["zeek_uid"] == "zeek-uid-1"
    assert evidence["request"]["headers"]["User-Agent"] == "Mozilla/5.0"


# ---------------------------------------------------------------------------
# Real-data-only policy: no dummy fallback in production paths
# ---------------------------------------------------------------------------

def test_event_tools_have_no_dummy_default_source():
    from app.modules.agents.web.tools import event_tools
    from app.modules.agents.web.tools.event_tools import (
        get_event_by_id,
        get_events_by_source_ip,
    )

    assert not hasattr(event_tools, "DUMMY_HTTP_EVENTS")
    # Omitted source means no events, never the dummy fixture dataset.
    assert get_event_by_id("WEB-EVENT-001") is None
    assert get_events_by_source_ip(SOURCE_IP) == []
    assert get_related_events(make_alert()) == []


@pytest.mark.parametrize(
    "message",
    [
        "Elasticsearch authentication failed",
        "Elasticsearch request timed out",
        "ES_URL is missing",
    ],
)
def test_investigate_with_repository_es_failure_is_failed_not_dummy(message):
    repo, _client = make_repo(error=ElasticsearchClientError(message))
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai"
    ) as mock_ai:
        result = investigate_web_alert_with_repository(
            make_alert(), repository=repo
        )

    mock_ai.assert_not_called()
    assert result.status == "FAILED"
    assert result.findings == []
    assert result.evidence == []
    assert result.confidence == 0.0
    assert result.details["ai_investigation"]["status"] == "FAILED"
    assert result.details["ai_investigation"]["confidence_status"] == "UNAVAILABLE"
    limitations = result.details["ai_investigation"]["limitations"]
    assert limitations == [
        "Elasticsearch Web log retrieval failed; no real Web logs "
        "were available for this investigation."
    ]
    assert "WEB-EVENT" not in str(result.model_dump())


def test_investigate_with_repository_empty_es_result_is_skipped():
    repo, _client = make_repo(explicit_hits=[], related_hits=[])
    alert = make_alert(evidence=[{"doc_id": "gone"}])
    with patch(
        "app.modules.agents.web.agent.analyze_events_with_ai"
    ) as mock_ai:
        result = investigate_web_alert_with_repository(alert, repository=repo)

    mock_ai.assert_not_called()
    assert result.status == "SKIPPED"
    assert result.evidence == []
    assert result.confidence == 0.0
    limitations = result.details["ai_investigation"]["limitations"]
    assert limitations == [
        "No Web logs were retrieved from Elasticsearch for this "
        "alert; sufficient evidence is unavailable."
    ]
    assert "WEB-EVENT" not in str(result.model_dump())
