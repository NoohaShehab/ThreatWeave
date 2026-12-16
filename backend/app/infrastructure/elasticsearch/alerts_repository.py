"""Elasticsearch-backed alert querying and normalization repository."""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime, timezone
from typing import Any

from app.core.config import get_settings
from app.infrastructure.elasticsearch.client import (
    ElasticsearchClient,
    ElasticsearchClientError,
)
from app.schemas.dashboard import AlertRow


DEFAULT_ALERTS_INDEX = ".alerts-security.alerts-default"

_SEVERITY_ALIASES: dict[str, list[str]] = {
    "info": ["info", "informational"],
    "informational": ["info", "informational"],
    "low": ["low"],
    "medium": ["medium"],
    "high": ["high"],
    "critical": ["critical"],
}

_SSH_IP_RE = re.compile(
    r"\bfrom\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\s+port\s+\d+"
)


def _nested_get(data: dict[str, Any], *paths: str) -> Any:
    """Read either dotted flat keys (ES doc style) or nested dicts."""
    for path in paths:
        if path in data and data[path] is not None:
            return data[path]
        cur: Any = data
        found = True
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                found = False
                break
        if found and cur is not None:
            return cur
    return None


def _to_utc_iso(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc).isoformat()
    return value.astimezone(timezone.utc).isoformat()


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _valid_ip_str(value: Any) -> str | None:
    if not value or value in ("-", "?", "unknown"):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _normalize_severity(raw: Any) -> str:
    text = str(raw or "medium").strip().lower()
    if text == "informational":
        return "info"
    return text or "medium"


def _extract_alert_type(src: dict[str, Any]) -> str:
    direct = _nested_get(src, "alert_type", "ssrf_classification")
    if isinstance(direct, str) and direct.strip():
        return direct.strip().lower().replace("-", "_")

    tags = _nested_get(src, "kibana.alert.rule.tags") or []
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str) and tag.startswith("catalog:"):
                return tag.split(":", 1)[1].strip().lower().replace("-", "_")

    rule_id = _nested_get(
        src,
        "kibana.alert.rule.rule_id",
        "kibana.alert.rule.parameters.rule_id",
        "rule_id",
    )
    if isinstance(rule_id, str) and rule_id.strip():
        return rule_id.strip().lower().replace("-", "_")

    rule_name = _nested_get(src, "kibana.alert.rule.name")
    if isinstance(rule_name, str) and rule_name.strip():
        return rule_name.strip().lower().replace(" ", "_").replace("-", "_")

    return "unknown"


def normalize_alert_hit(hit: dict[str, Any]) -> AlertRow:
    """Convert an Elasticsearch hit into a normalized AlertRow."""

    src = hit.get("_source") or {}
    raw_id = _nested_get(src, "alert_id") or hit.get("_id") or ""
    alert_id = str(raw_id)

    severity = _normalize_severity(
        _nested_get(
            src,
            "severity",
            "kibana.alert.severity",
            "kibana.alert.rule.severity",
        )
    )
    alert_type = _extract_alert_type(src)

    raw_src_ip = _nested_get(
        src,
        "source.ip",
        "source.ip.keyword",
        "source_ip",
        "src_ip",
        "auditd.log.addr",
    )
    if not raw_src_ip:
        msg = src.get("message")
        if isinstance(msg, str):
            match = _SSH_IP_RE.search(msg)
            if match:
                raw_src_ip = match.group(1)
    source_ip = _valid_ip_str(raw_src_ip) or "unknown"

    raw_target_asset = _nested_get(
        src,
        "target.asset",
        "target_asset",
        "host.name",
        "host.hostname",
        "observer.name",
        "observer.name.keyword",
    )
    target_asset = (
        str(raw_target_asset).strip()
        if raw_target_asset is not None and str(raw_target_asset).strip()
        else None
    )

    raw_target_ip = _nested_get(
        src,
        "target.ip",
        "target_ip",
        "destination.ip",
        "destination.ip.keyword",
        "dst_ip",
        "auditd.log.laddr",
    )
    target_ip = _valid_ip_str(raw_target_ip)

    explicit_target = _nested_get(src, "target")
    explicit_target_str = (
        str(explicit_target).strip()
        if isinstance(explicit_target, str) and explicit_target.strip()
        else None
    )
    target = target_asset or target_ip or explicit_target_str or "unknown"

    ts = _parse_timestamp(
        _nested_get(src, "event_timestamp", "@timestamp", "timestamp")
    )

    rule_id_raw = _nested_get(
        src,
        "rule_id",
        "kibana.alert.rule.rule_id",
        "kibana.alert.rule.parameters.rule_id",
    )
    rule_title_raw = _nested_get(
        src, "details.rule_title", "kibana.alert.rule.name"
    )
    desc_raw = _nested_get(
        src, "details.description", "kibana.alert.rule.description"
    )

    return AlertRow(
        alert_id=alert_id,
        alert_type=alert_type,
        severity=severity,
        source_ip=source_ip,
        target=target,
        event_timestamp=ts,
        duplicate_count=1,
        investigation_id=None,
        status=None,
        confidence=None,
        rule_id=str(rule_id_raw) if rule_id_raw is not None else None,
        rule_title=str(rule_title_raw) if rule_title_raw is not None else None,
        target_ip=target_ip,
        target_asset=target_asset,
        description=str(desc_raw) if desc_raw is not None else None,
    )


class ElasticsearchAlertsRepository:
    """Read-only Elasticsearch repository for alerts listing and filtering."""

    def __init__(
        self,
        client: ElasticsearchClient | None = None,
        indices: str | list[str] | None = None,
    ) -> None:
        self._client = client or ElasticsearchClient()
        configured = indices or get_settings().es_alerts_indices or DEFAULT_ALERTS_INDEX
        if isinstance(configured, str):
            self.indices = [idx.strip() for idx in configured.split(",") if idx.strip()]
        else:
            self.indices = [idx.strip() for idx in configured if idx.strip()]
        if not self.indices:
            self.indices = [DEFAULT_ALERTS_INDEX]

    @staticmethod
    def build_alerts_query(
        page: int,
        page_size: int,
        *,
        severity: str | None = None,
        alert_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Build an Elasticsearch DSL query supporting pagination and Stage 2 filters."""

        filters: list[dict[str, Any]] = []

        if severity and severity.strip() and severity.strip().lower() != "all":
            sev_key = severity.strip().lower()
            sev_variants = _SEVERITY_ALIASES.get(sev_key, [sev_key])
            expanded = sorted(
                {v for item in sev_variants for v in (item, item.upper(), item.title())}
            )
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"terms": {"severity": expanded}},
                            {"terms": {"severity.keyword": expanded}},
                            {"terms": {"kibana.alert.severity": expanded}},
                            {"terms": {"kibana.alert.rule.severity": expanded}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )

        if alert_type and alert_type.strip():
            raw_type = alert_type.strip()
            normalized = raw_type.lower().replace("-", "_")
            hyphenated = normalized.replace("_", "-")
            catalog_tags = [f"catalog:{normalized}", f"catalog:{hyphenated}"]
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"terms": {"alert_type": [raw_type, normalized, hyphenated]}},
                            {"terms": {"alert_type.keyword": [raw_type, normalized, hyphenated]}},
                            {"terms": {"ssrf_classification": [raw_type, normalized, hyphenated]}},
                            {"terms": {"kibana.alert.rule.tags": catalog_tags}},
                            {"terms": {"kibana.alert.rule.rule_id": [raw_type, normalized, hyphenated]}},
                            {"match_phrase": {"kibana.alert.rule.name": raw_type}},
                            {"match_phrase": {"alert_type": raw_type}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )

        if start_time is not None or end_time is not None:
            range_bounds: dict[str, str] = {}
            if start_time is not None:
                range_bounds["gte"] = _to_utc_iso(start_time)
            if end_time is not None:
                range_bounds["lte"] = _to_utc_iso(end_time)
            filters.append({"range": {"@timestamp": range_bounds}})

        if search and search.strip():
            term_text = search.strip()
            should_clauses: list[dict[str, Any]] = [
                {"term": {"_id": term_text}},
                {"term": {"alert_id": term_text}},
                {
                    "multi_match": {
                        "query": term_text,
                        "type": "phrase_prefix",
                        "lenient": True,
                        "fields": [
                            "alert_id",
                            "alert_type",
                            "kibana.alert.rule.name",
                            "kibana.alert.rule.rule_id",
                            "kibana.alert.rule.description",
                            "kibana.alert.rule.tags",
                            "host.name",
                            "host.hostname",
                            "observer.name",
                            "target",
                            "target_asset",
                            "message",
                            "source.ip.keyword",
                            "destination.ip.keyword",
                        ],
                    }
                },
                {
                    "wildcard": {
                        "kibana.alert.rule.name": {
                            "value": f"*{term_text}*",
                            "case_insensitive": True,
                        }
                    }
                },
                {
                    "wildcard": {
                        "alert_type": {
                            "value": f"*{term_text}*",
                            "case_insensitive": True,
                        }
                    }
                },
            ]
            ip_val = _valid_ip_str(term_text)
            if ip_val is not None:
                should_clauses.extend(
                    [
                        {"term": {"source.ip": ip_val}},
                        {"term": {"destination.ip": ip_val}},
                        {"term": {"source_ip": ip_val}},
                        {"term": {"target_ip": ip_val}},
                        {"term": {"host.ip": ip_val}},
                    ]
                )
            filters.append(
                {
                    "bool": {
                        "should": should_clauses,
                        "minimum_should_match": 1,
                    }
                }
            )

        query_body: dict[str, Any] = (
            {"bool": {"filter": filters}} if filters else {"match_all": {}}
        )

        offset = max(0, (page - 1) * page_size)
        return {
            "from": offset,
            "size": page_size,
            "track_total_hits": True,
            "sort": [
                {"@timestamp": {"order": "desc", "unmapped_type": "date"}},
                {"_id": "desc"},
            ],
            "query": query_body,
        }

    def list_alerts(
        self,
        page: int,
        page_size: int,
        *,
        severity: str | None = None,
        alert_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        search: str | None = None,
    ) -> tuple[list[AlertRow], int]:
        """Query Elasticsearch for alerts and return normalized AlertRow records."""

        query = self.build_alerts_query(
            page,
            page_size,
            severity=severity,
            alert_type=alert_type,
            start_time=start_time,
            end_time=end_time,
            search=search,
        )
        try:
            response = self._client.search(query, indices=self.indices)
        except ElasticsearchClientError as exc:
            if "not found" in str(exc).lower():
                return [], 0
            raise

        hits_obj = response.get("hits") or {}
        total_raw = hits_obj.get("total")
        if isinstance(total_raw, dict):
            total = int(total_raw.get("value") or 0)
        elif isinstance(total_raw, int):
            total = total_raw
        else:
            total = len(hits_obj.get("hits") or [])

        items = [normalize_alert_hit(hit) for hit in (hits_obj.get("hits") or [])]
        return items, total


def get_es_alerts_repository() -> ElasticsearchAlertsRepository | None:
    """Return an ElasticsearchAlertsRepository when Elasticsearch alerts are enabled."""

    settings = get_settings()
    backend = settings.alerts_backend.strip().lower()
    if backend == "postgres":
        return None

    es_url = os.getenv("ES_URL", "").strip()
    es_key = os.getenv("ES_READONLY_API_KEY", "").strip()
    if backend == "elasticsearch" or (es_url and es_key):
        return ElasticsearchAlertsRepository()
    return None


__all__ = [
    "DEFAULT_ALERTS_INDEX",
    "ElasticsearchAlertsRepository",
    "get_es_alerts_repository",
    "normalize_alert_hit",
]
