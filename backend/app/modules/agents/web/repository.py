"""Web-specific Elasticsearch repository.

Sits between the Web Agent and the shared ElasticsearchClient:

    Web Agent -> WebLogRepository -> ElasticsearchClient -> logs-webserver-default

Only verified Web log sources are retrieved (``apache_access`` /
``modsecurity`` per configs/elasticsearch/pipelines/pysigma/webserver_ecs.yml
and the detection rules). Zeek DNS/connection documents that share the index
are filtered out. ECS hits are normalized to the flat event format the
existing Web Agent (event_tools / evidence / AI analyzer) already consumes,
preserving the original ``_index``/``_id`` for traceability.
"""

import logging
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Any, Callable
from urllib.parse import urlsplit

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)
from app.schemas.alerts import AlertSchema

logger = logging.getLogger(__name__)

WEB_INDEX = "logs-webserver-default"
ALLOWED_INDICES = frozenset({WEB_INDEX})
WEB_LOG_SOURCES = ("apache_access", "modsecurity")

RELATED_WINDOW_MINUTES = 5
MAX_EVENTS_FOR_AI = 100
BOUNDED_RELATED_SIZE = MAX_EVENTS_FOR_AI
SEARCH_ALL_PAGE_SIZE = 1000
MAX_BODY_CHARS = 4000
MAX_URL_CHARS = 2000

SOURCE_FIELDS = [
    "@timestamp",
    "source.ip",
    "destination.ip",
    "host.name",
    "observer.name",
    "url.domain",
    "url.original",
    "http.request.method",
    "http.request.body.content",
    "http.request.body",
    "http.request.referrer",
    "user_agent.original",
    "http.response.status_code",
    "log_source",
    "event.dataset",
    "modsecurity.transaction_id",
    "zeek.session_id",
]

_TRUNCATION_MARKER = "...[TRUNCATED]"


class WebRepositoryError(Exception):
    """Raised when Web logs cannot be retrieved from Elasticsearch."""


def _clean_str(value: Any) -> str | None:
    if isinstance(value, (list, tuple)):
        for item in value:
            cleaned = _clean_str(item)
            if cleaned is not None:
                return cleaned
        return None
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text or None
    return None


def _dig(source: dict, dotted: str) -> Any:
    """Read a dotted ECS path from nested dicts or a flat dotted key."""
    if dotted in source:
        return source[dotted]
    current: Any = source
    for part in dotted.split("."):
        if isinstance(current, (list, tuple)):
            current = current[0] if current else None
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _truncate(value: str | None, limit: int) -> str | None:
    if value is None or len(value) <= limit:
        return value
    if limit <= len(_TRUNCATION_MARKER):
        return value[:limit]
    return value[: limit - len(_TRUNCATION_MARKER)] + _TRUNCATION_MARKER


def _status_code(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_web_relevant(source: dict) -> bool:
    log_source = _clean_str(_dig(source, "log_source"))
    if log_source is not None and log_source not in WEB_LOG_SOURCES:
        return False
    dataset = _clean_str(_dig(source, "event.dataset"))
    if dataset is not None and dataset.startswith("zeek."):
        return False
    return True


def normalize_elasticsearch_hit(hit: Any) -> dict[str, Any] | None:
    """Map one ECS hit to the flat Web Agent event format, or None.

    Returns None for malformed hits (missing/invalid ``_id`` or ``_source``)
    and for non-Web documents (e.g. Zeek). Never invents an event ID.
    """
    if not isinstance(hit, dict):
        return None
    doc_id = _clean_str(hit.get("_id"))
    if doc_id is None:
        return None
    source = hit.get("_source")
    if not isinstance(source, dict):
        return None
    if not _is_web_relevant(source):
        return None

    index = _clean_str(hit.get("_index"))
    timestamp_raw = _dig(source, "@timestamp")
    timestamp = (
        timestamp_raw.isoformat()
        if isinstance(timestamp_raw, datetime)
        else (_clean_str(timestamp_raw) if timestamp_raw is not None else None)
    )
    if timestamp_raw is not None and not isinstance(timestamp_raw, (str, datetime)):
        timestamp = _clean_str(timestamp_raw)

    source_ip = _clean_str(_dig(source, "source.ip")) or _clean_str(
        _dig(source, "source_ip")
    )
    destination_ip = _clean_str(_dig(source, "destination.ip"))
    host_name = _clean_str(_dig(source, "host.name")) or _clean_str(
        _dig(source, "observer.name")
    )
    url_domain = _clean_str(_dig(source, "url.domain"))
    url_original = _truncate(_clean_str(_dig(source, "url.original")), MAX_URL_CHARS)
    method = _clean_str(_dig(source, "http.request.method"))

    body_raw = _dig(source, "http.request.body.content")
    if body_raw is None:
        body_candidate = _dig(source, "http.request.body")
        if isinstance(body_candidate, str):
            body_raw = body_candidate
    body = _truncate(body_raw, MAX_BODY_CHARS) if isinstance(body_raw, str) else None

    referrer = _clean_str(_dig(source, "http.request.referrer"))
    user_agent = _clean_str(_dig(source, "user_agent.original"))
    status_code = _status_code(_dig(source, "http.response.status_code"))

    headers: dict[str, str] = {}
    if user_agent:
        headers["User-Agent"] = user_agent
    if referrer:
        headers["Referer"] = referrer

    event: dict[str, Any] = {
        "event_id": doc_id,
        "index": index,
        "doc_id": doc_id,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "target": host_name or destination_ip,
        "request": {
            "method": method,
            "url": url_original,
            "headers": headers,
            "body": body,
        },
        "response": {"status_code": status_code},
    }
    if destination_ip:
        event["destination_ip"] = destination_ip
        event["target_ip"] = destination_ip
    if host_name:
        event["target_asset"] = host_name
    if url_domain:
        event["url_domain"] = url_domain
        event["target_domain"] = url_domain

    for key, path in (
        ("log_source", "log_source"),
        ("event_dataset", "event.dataset"),
        ("modsecurity_transaction_id", "modsecurity.transaction_id"),
        ("zeek_uid", "zeek.session_id"),
    ):
        value = _clean_str(_dig(source, path))
        if value is not None:
            event[key] = value
    return event


# Backwards-friendly aliases
map_elasticsearch_hit = normalize_elasticsearch_hit


def normalize_elasticsearch_hits(hits: Any) -> list[dict[str, Any]]:
    if not isinstance(hits, list):
        return []
    mapped = []
    for hit in hits:
        event = normalize_elasticsearch_hit(hit)
        if event is not None:
            mapped.append(event)
    return mapped


def _reference_doc_id(item: dict) -> str | None:
    for key in ("doc_id", "_id", "event_id", "id"):
        value = _clean_str(item.get(key))
        if value is not None:
            return value
    return None


def _reference_index(item: dict) -> str | None:
    for key in ("index", "_index", "data_stream"):
        value = _clean_str(item.get(key))
        if value is not None:
            return value
    return None


def parse_document_references(alert: AlertSchema) -> list[dict[str, Any]]:
    """Extract validated ES document references from alert evidence.

    Supports string IDs and dict references ({index/data_stream, doc_id}).
    References naming a non-allowlisted index are dropped, never trusted.
    """
    references: list[dict[str, Any]] = []
    seen: set[str] = set()
    evidence = getattr(alert, "evidence", None) or []
    if not isinstance(evidence, list):
        return references
    for order, item in enumerate(evidence):
        if isinstance(item, str):
            doc_id = _clean_str(item)
            index = None
            raw = item
        elif isinstance(item, dict):
            doc_id = _reference_doc_id(item)
            index = _reference_index(item)
            raw = item
        else:
            continue
        if doc_id is None or doc_id in seen:
            continue
        if index is not None and index not in ALLOWED_INDICES:
            logger.warning(
                "Skipping Web evidence reference for non-allowlisted index"
            )
            continue
        seen.add(doc_id)
        references.append(
            {"doc_id": doc_id, "index": index, "order": order, "raw": raw}
        )
    return references


def _evidence_metadata(alert: AlertSchema) -> dict[str, str]:
    metadata: dict[str, str] = {}
    evidence = getattr(alert, "evidence", None) or []
    if not isinstance(evidence, list):
        return metadata
    for item in evidence:
        if not isinstance(item, dict):
            continue
        if _reference_index(item) not in (None, WEB_INDEX):
            continue
        if not metadata.get("http_method"):
            method = _clean_str(item.get("http_method"))
            if method:
                metadata["http_method"] = method
        if not metadata.get("url_original"):
            url = _clean_str(item.get("url_original"))
            if url:
                metadata["url_original"] = url
        if metadata.get("http_method") and metadata.get("url_original"):
            break
    return metadata


def build_document_ids_query(doc_ids: list[str]) -> dict[str, Any]:
    values = []
    for doc_id in doc_ids:
        cleaned = _clean_str(doc_id)
        if cleaned is not None and cleaned not in values:
            values.append(cleaned)
    return {
        "size": len(values),
        "track_total_hits": True,
        "query": {"ids": {"values": values}},
        "_source": list(SOURCE_FIELDS),
    }


def _clean_ip(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        return str(ip_address(raw))
    except ValueError:
        return None


def _alert_source_ip(alert: Any) -> str | None:
    source = getattr(alert, "source", None)
    return _clean_ip(getattr(source, "ip", None))


def _alert_target(alert: Any) -> tuple[str | None, str | None]:
    target = getattr(alert, "target", None)
    target_ip = _clean_ip(getattr(target, "ip", None))
    return target_ip, _clean_str(getattr(target, "asset", None))


def _wildcard_contains(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
    )
    return f"*{escaped}*"


def build_related_query(
    alert: AlertSchema,
    *,
    size: int = BOUNDED_RELATED_SIZE,
    window_minutes: int = RELATED_WINDOW_MINUTES,
) -> dict[str, Any]:
    """Narrow Web-only query around the alert (source, target, time window).

    Evidence URL/method are added as ``should`` clauses (ranking hints)
    rather than mandatory filters, mirroring get_related_events semantics.
    """
    filters: list[dict[str, Any]] = [
        {"terms": {"log_source.keyword": list(WEB_LOG_SOURCES)}}
    ]
    source_ip = _alert_source_ip(alert)
    if source_ip is not None:
        filters.append({"term": {"source.ip": source_ip}})

    alert_ts = _parse_timestamp(getattr(alert, "timestamp", None))
    if alert_ts is not None:
        window = timedelta(minutes=window_minutes)
        filters.append(
            {
                "range": {
                    "@timestamp": {
                        "gte": (alert_ts - window).isoformat(),
                        "lte": (alert_ts + window).isoformat(),
                    }
                }
            }
        )

    target_ip, target_asset = _alert_target(alert)
    target_clauses = []
    if target_ip is not None:
        target_clauses.append({"term": {"destination.ip": target_ip}})
    if target_asset is not None:
        target_clauses.append({"term": {"host.name": target_asset}})
    if len(target_clauses) == 1:
        filters.append(target_clauses[0])
    elif len(target_clauses) > 1:
        # Match get_related_events semantics: target IP *or* asset.
        filters.append(
            {"bool": {"should": target_clauses, "minimum_should_match": 1}}
        )

    bool_query: dict[str, Any] = {"filter": filters}
    should: list[dict[str, Any]] = []
    metadata = _evidence_metadata(alert)
    if metadata.get("http_method"):
        should.append(
            {"term": {"http.request.method.keyword": metadata["http_method"]}}
        )
    url_original = metadata.get("url_original")
    if url_original:
        path = urlsplit(url_original).path if "://" in url_original else url_original
        if path:
            should.append(
                {"wildcard": {"url.original.keyword": _wildcard_contains(path[:200])}}
            )
    if should:
        bool_query["should"] = should

    return {
        "size": size,
        "track_total_hits": True,
        "sort": [{"@timestamp": "asc"}],
        "_source": list(SOURCE_FIELDS),
        "query": {"bool": bool_query},
    }


class WebLogRepository:
    """Retrieves exact evidence documents and related Web logs via ES."""

    def __init__(
        self,
        client: Any | None = None,
        client_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._client = client
        self._client_factory = client_factory or ElasticsearchClient

    # -- client lifecycle -------------------------------------------------
    def _with_client(self, handler: Callable[[Any], Any]) -> Any:
        if self._client is not None:
            return handler(self._client)
        try:
            client = self._client_factory()
        except ElasticsearchClientError as exc:
            raise WebRepositoryError(str(exc)) from exc
        if hasattr(client, "__enter__") and hasattr(client, "__exit__"):
            with client as managed:
                return handler(managed)
        try:
            return handler(client)
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - cleanup must not mask result
                    logger.warning("Failed to close Elasticsearch client")

    # -- response handling --------------------------------------------------
    @staticmethod
    def _extract_hits(
        response: Any, context: str
    ) -> tuple[list[Any], int | None]:
        if not isinstance(response, dict):
            raise WebRepositoryError(f"Invalid Elasticsearch response for {context}")
        if response.get("timed_out"):
            raise WebRepositoryError(
                f"Elasticsearch search timed out for {context}"
            )
        shards = response.get("_shards")
        if isinstance(shards, dict) and shards.get("failed") not in (None, 0):
            raise WebRepositoryError(
                f"Elasticsearch search has failed shards for {context}"
            )
        hits_obj = response.get("hits")
        if not isinstance(hits_obj, dict) or not isinstance(
            hits_obj.get("hits"), list
        ):
            raise WebRepositoryError(f"Invalid Elasticsearch hits for {context}")
        total = hits_obj.get("total")
        total_value = None
        if isinstance(total, dict):
            value = total.get("value")
            if isinstance(value, int) and not isinstance(value, bool):
                total_value = value
        return hits_obj["hits"], total_value

    @staticmethod
    def _search(client: Any, query: dict[str, Any], context: str) -> Any:
        try:
            return client.search(query=query, indices=[WEB_INDEX])
        except ElasticsearchClientError as exc:
            raise WebRepositoryError(str(exc)) from exc

    @staticmethod
    def _search_all(client: Any, query: dict[str, Any]) -> Any | None:
        search_all = getattr(client, "search_all", None)
        if not callable(search_all):
            logger.warning(
                "ElasticsearchClient.search_all is unavailable; "
                "using bounded search results"
            )
            return None
        try:
            return search_all(
                query=query, indices=[WEB_INDEX], page_size=SEARCH_ALL_PAGE_SIZE
            )
        except ElasticsearchClientError as exc:
            raise WebRepositoryError(str(exc)) from exc

    # -- retrieval ----------------------------------------------------------
    def retrieve_explicit_documents(
        self, alert: AlertSchema, client: Any
    ) -> list[dict[str, Any]]:
        references = parse_document_references(alert)
        if not references:
            return []
        query = build_document_ids_query([r["doc_id"] for r in references])
        response = self._search(client, query, "explicit Web evidence")
        hits, _total = self._extract_hits(response, "explicit Web evidence")
        order_by_id = {r["doc_id"]: r["order"] for r in references}
        events = []
        for event in normalize_elasticsearch_hits(hits):
            index = event.get("index")
            if index is not None and index not in ALLOWED_INDICES:
                continue
            events.append(event)
        events.sort(key=lambda e: order_by_id.get(e["event_id"], len(order_by_id)))
        return events

    def retrieve_related_documents(
        self, alert: AlertSchema, client: Any
    ) -> list[dict[str, Any]]:
        if _alert_source_ip(alert) is None:
            return []
        query = build_related_query(alert)
        response = self._search(client, query, "related Web logs")
        hits, total = self._extract_hits(response, "related Web logs")
        events = normalize_elasticsearch_hits(hits)
        # Escalate only when the bounded result was actually truncated.
        if total is not None and total > len(hits):
            all_response = self._search_all(client, query)
            if all_response is not None:
                all_hits, _all_total = self._extract_hits(
                    all_response, "related Web logs (all pages)"
                )
                events = normalize_elasticsearch_hits(all_hits)
        return events

    def get_events_for_alert(
        self, alert: AlertSchema
    ) -> list[dict[str, Any]]:
        """Return explicit evidence first, then capped related Web events."""
        if not isinstance(alert, AlertSchema):
            raise ValueError("alert must be an AlertSchema object.")

        def _fetch(client: Any) -> list[dict[str, Any]]:
            explicit = self.retrieve_explicit_documents(alert, client)
            related = self.retrieve_related_documents(alert, client)

            seen: set[tuple[Any, Any]] = set()
            merged_explicit: list[dict[str, Any]] = []
            for event in explicit:
                key = (event.get("index"), event.get("doc_id") or event.get("event_id"))
                if key in seen:
                    continue
                seen.add(key)
                merged_explicit.append(event)

            alert_ts = _parse_timestamp(getattr(alert, "timestamp", None))

            def _distance(event: dict[str, Any]) -> float:
                ts = _parse_timestamp(event.get("timestamp"))
                if alert_ts is None or ts is None:
                    return float("inf")
                return abs((ts - alert_ts).total_seconds())

            deduped_related = []
            for event in related:
                key = (event.get("index"), event.get("doc_id") or event.get("event_id"))
                if key in seen:
                    continue
                seen.add(key)
                deduped_related.append(event)

            deduped_related.sort(
                key=lambda e: (
                    _distance(e),
                    _parse_timestamp(e.get("timestamp"))
                    or datetime.min.replace(tzinfo=timezone.utc),
                )
            )
            remaining = MAX_EVENTS_FOR_AI - len(merged_explicit)
            selected = deduped_related[:remaining] if remaining > 0 else []
            selected.sort(
                key=lambda e: (
                    _parse_timestamp(e.get("timestamp"))
                    or datetime.min.replace(tzinfo=timezone.utc)
                )
            )
            return merged_explicit + selected

        return self._with_client(_fetch)

    get_web_events_for_alert = get_events_for_alert


ElasticWebLogRepository = WebLogRepository


def build_web_log_repository(
    client: Any | None = None,
    client_factory: Callable[[], Any] | None = None,
) -> WebLogRepository:
    return WebLogRepository(client=client, client_factory=client_factory)


def create_elasticsearch_web_events_provider(
    client: Any | None = None,
    client_factory: Callable[[], Any] | None = None,
    repository: WebLogRepository | None = None,
) -> Callable[[AlertSchema], list[dict[str, Any]]]:
    """Return a ``web_events_provider`` backed by the shared ES client.

    One Elasticsearch client is created per provider call (per alert),
    never per event. Failures propagate as WebRepositoryError; this
    provider never falls back to dummy events.
    """
    repo = repository or WebLogRepository(
        client=client, client_factory=client_factory
    )

    def provider(alert: AlertSchema) -> list[dict[str, Any]]:
        return repo.get_events_for_alert(alert)

    return provider


def elasticsearch_web_events_provider(alert: AlertSchema) -> list[dict[str, Any]]:
    """Module-level provider using the default shared-client factory."""
    return create_elasticsearch_web_events_provider()(alert)
