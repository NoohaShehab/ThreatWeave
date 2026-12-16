
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Callable

from app.modules.agents.network.exceptions import (
    NetworkRepositoryError,
)
from datetime import timezone

from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)

from app.modules.agents.network.repository import (
    BaseNetworkRepository,
)

def build_connection_query(
    source_ip: str,
    start_time: datetime,
    end_time: datetime,
    destination_ip: str | None = None,
    size: int = 1000,
) -> dict[str, Any]:
    """Build a scoped Zeek connection search query."""

    if (
        start_time.utcoffset() is None
        or end_time.utcoffset() is None
    ):
        raise NetworkRepositoryError(
            "Times must include timezone"
        )

    if start_time > end_time:
        raise NetworkRepositoryError(
            "start_time must be before end_time"
        )

    try:
        ip_address(source_ip)

        if destination_ip is not None:
            ip_address(destination_ip)

    except ValueError as exc:
        raise NetworkRepositoryError(
            f"Invalid IP address scope: {exc}"
        ) from exc

    filters = [
        {
            "term": {
                "log_source.keyword": "zeek"
            }
        },
        {
            "term": {
                "event.dataset.keyword": "zeek.connection"
            }
        },
        {
            "term": {
                "source.ip": source_ip
            }
        },
        {
            "range": {
                "@timestamp": {
                    "gte": start_time.isoformat(),
                    "lt": end_time.isoformat(),
                }
            }
        },
    ]

    if destination_ip is not None:
        filters.append({
            "term": {
                "destination.ip": destination_ip
            }
        })

    return {
        "size": size,
        "track_total_hits": True,
        "sort": [
            {
                "@timestamp": "asc"
            }
        ],
        "_source": [
            "@timestamp",
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "network.transport",
            "network.protocol",
            "zeek.session_id",
            "zeek.connection.*",
        ],
        "query": {
            "bool": {
                "filter": filters
            }
        },
    }


def normalize_connection(
    hit: dict[str, Any],
) -> dict[str, Any]:
    """Convert an Elasticsearch hit into a network event."""

    source = hit.get("_source") or {}

    source_fields = source.get("source") or {}
    destination_fields = source.get("destination") or {}
    network = source.get("network") or {}
    zeek = source.get("zeek") or {}
    connection = zeek.get("connection") or {}

    normalized = {
        "event_id": hit.get("_id"),
        "timestamp": source.get("@timestamp"),
        "source_ip": source_fields.get("ip"),
        "destination_ip": destination_fields.get("ip"),
        "source_port": source_fields.get("port"),
        "destination_port": destination_fields.get("port"),
        "protocol": network.get("transport") or "unknown",
        "connection_state": connection.get("state") or "unknown",
        "session_id": zeek.get("session_id"),
        "index": hit.get("_index"),
    }

    optional_fields = {
        "orig_bytes": "orig_bytes",
        "resp_bytes": "resp_bytes",
        "duration_sec": "duration",
        "local_orig": "local_orig",
        "local_resp": "local_resp",
        "missed_bytes": "missed_bytes",
        "history": "history",
    }

    for elastic_field, network_field in optional_fields.items():
        value = connection.get(elastic_field)

        if value is not None:
            normalized[network_field] = value

    return normalized



class ElasticNetworkRepository(BaseNetworkRepository):
    """Read-only repository for real Zeek connection logs."""

    PAGE_SIZE = 1_000
    MAX_RESULTS = 100_000
    MAX_PAGES = 100

    def __init__(
        self,
        client: ElasticsearchClient,
        *,
        owns_client: bool = False,
    ) -> None:
        super().__init__()
        self.client = client
        self._owns_client = owns_client

    def close(self) -> None:
        """Close the underlying Elasticsearch client when owned by this repository."""
        if not self._owns_client:
            return
        close_fn = getattr(self.client, "close", None)
        if callable(close_fn):
            close_fn()

    def _validated_matches(
        self,
        source_ip: str,
        destination_ip: str | None,
        start_time: datetime,
        end_time: datetime,
    ) -> list[dict]:

        query = build_connection_query(
            source_ip=source_ip,
            destination_ip=destination_ip,
            start_time=start_time,
            end_time=end_time,
            size=self.PAGE_SIZE,
        )

        try:
            response = self.client.search_all(
                query=query,
                page_size=self.PAGE_SIZE,
                max_results=self.MAX_RESULTS,
                max_pages=self.MAX_PAGES,
            )

        except ElasticsearchClientError as exc:
            raise NetworkRepositoryError(
                f"Failed to retrieve network logs: {exc}"
            ) from exc

        if not isinstance(response, dict):
            raise NetworkRepositoryError(
                "Incomplete network search results. "
                "Elasticsearch returned an invalid response."
            )

        hits_data = response.get("hits")
        if not isinstance(hits_data, dict):
            raise NetworkRepositoryError(
                "Incomplete network search results. "
                "Elasticsearch returned invalid hits."
            )

        hits = hits_data.get("hits")
        if not isinstance(hits, list):
            raise NetworkRepositoryError(
                "Incomplete network search results. "
                "Elasticsearch returned invalid hits."
            )

        total = hits_data.get("total")

        # Never silently investigate incomplete results.
        if (
            not isinstance(total, dict)
            or total.get("relation") != "eq"
            or isinstance(total.get("value"), bool)
            or not isinstance(total.get("value"), int)
            or total["value"] < 0
            or total["value"] > self.MAX_RESULTS
            or total.get("value") != len(hits)
        ):
            raise NetworkRepositoryError(
                "Incomplete network search results. "
                "The result count is invalid, exceeded the safety limit, "
                "or did not match the retrieved evidence."
            )

        normalized_logs = []

        for index, hit in enumerate(hits):
            try:
                normalized_logs.append(
                    normalize_connection(hit)
                )

            except (TypeError, AttributeError, ValueError):
                self._record_issue(
                    "normalization_failed",
                    index,
                    "Failed to normalize Elasticsearch hit",
                )

        validated_records = self._validate_records(
            normalized_logs
        )

        matched = []

        start_utc = start_time.astimezone(timezone.utc)
        end_utc = end_time.astimezone(timezone.utc)

        for event, event_time in validated_records:

            event_utc = event_time.astimezone(timezone.utc)

            if (
                event["source_ip"] == source_ip
                and (
                    destination_ip is None
                    or event["destination_ip"] == destination_ip
                )
                and start_utc <= event_utc < end_utc
            ):
                matched.append(event)

        return matched


def create_elasticsearch_network_repository_factory(
    client: Any | None = None,
    client_factory: Callable[[], Any] | None = None,
) -> Callable[[Any], ElasticNetworkRepository]:
    """Return a ``network_repository_factory`` backed by ElasticsearchClient.

    A fresh ElasticsearchClient is constructed per investigation call (never at
    import/startup time). Setup errors propagate as ``NetworkRepositoryError`` so
    callers never fall back to dummy fixture files.
    """
    factory = client_factory or ElasticsearchClient

    def _build(_alert: Any) -> ElasticNetworkRepository:
        if client is not None:
            return ElasticNetworkRepository(client, owns_client=False)
        try:
            resolved = factory()
        except ElasticsearchClientError as exc:
            raise NetworkRepositoryError(str(exc)) from exc
        return ElasticNetworkRepository(resolved, owns_client=True)

    return _build
