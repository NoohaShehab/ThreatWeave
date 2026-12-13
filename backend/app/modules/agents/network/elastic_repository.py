
from datetime import datetime
from ipaddress import ip_address
from typing import Any

from app.modules.agents.network.exceptions import (
    NetworkRepositoryError,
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
