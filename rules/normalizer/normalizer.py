"""Alert Normalizer converting Kibana/ES Sigma & Custom rule detections into Backend AlertSchema."""
import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from normalizer.schema import AlertSchema, Source, Target

SEVERITY_MAP = {
    "informational": "info",
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

ASSET_IP_INVENTORY = {
    "fs-srv-01": "100.73.235.62",
    "web-server": "100.90.215.105",
}

SSH_IP_RE = re.compile(r"\bfrom\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\s+port\s+\d+")

# Map catalog rule prefixes/IDs to semantic alert_types recognized by the Orchestrator & Agents.
_SEMANTIC_RULE_PREFIX_MAP: tuple[tuple[str, str], ...] = (
    ("W-01", "sqli_attempt"),
    ("SIG-W-01", "sqli_attempt"),
    ("W-02", "web_rce"),
    ("SIG-W-02", "xss_attempt"),
    ("W-03", "path_traversal_attempt"),
    ("SIG-W-03", "path_traversal_attempt"),
    ("W-05", "suspicious_http_behavior"),
    ("W-06", "suspicious_http_behavior"),
    ("W-07", "suspicious_http_behavior"),
    ("SIG-W-04", "suspicious_http_behavior"),
    ("SIG-W-05", "suspicious_http_behavior"),
    ("SIG-W-06", "suspicious_http_behavior"),
    ("N-01", "port_scan"),
    ("N-02", "port_scan"),
    ("N-03", "port_scan"),
    ("N-04", "host_scan"),
    ("N-05", "port_scan"),
    ("SIG-N-", "suspicious_connections"),
    ("H-01", "ssh_brute_force"),
    ("H-02", "ssh_login"),
    ("SIG-A-", "ssh_login"),
    ("H-03", "privilege_escalation"),
    ("H-05", "privilege_escalation"),
    ("H-08", "privilege_escalation"),
    ("H-04", "persistence"),
    ("H-07", "persistence"),
    ("SIG-H-01", "persistence"),
    ("SIG-H-02", "persistence"),
    ("SIG-H-03", "persistence"),
    ("SIG-H-04", "persistence"),
    ("SIG-H-05", "privilege_escalation"),
    ("H-06", "process_execution"),
    ("H-09", "defense_evasion"),
)


def resolve_semantic_alert_type(rule_id: str, raw_alert_type: str, tags: list[str] | None = None) -> str:
    """Resolve an opaque rule ID/tag into a semantic alert_type while keeping special classifications."""
    raw_norm = raw_alert_type.strip().lower()
    if raw_norm in {"confirmed_ssrf_correlated", "unconfirmed_ssrf_attempt"}:
        return raw_norm
    candidates = [rule_id.upper()] + [
        str(t).split(":", 1)[1].upper()
        for t in (tags or [])
        if str(t).lower().startswith("catalog:")
    ]
    for cand in candidates:
        for prefix, semantic in _SEMANTIC_RULE_PREFIX_MAP:
            if cand.startswith(prefix):
                return semantic
    return raw_alert_type


class MissingSourceIPError(ValueError):
    """Raised when a detection lacks a genuine originating IP without fabrication."""


def _valid_ip(value: Any) -> str | None:
    if not value or value in ("-", "?", "unknown"):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _utc_dt(ts_value: str | datetime) -> datetime:
    if isinstance(ts_value, datetime):
        return ts_value.astimezone(timezone.utc) if ts_value.tzinfo else ts_value.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(str(ts_value).replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc)


def build_alert_id(rule_type: str, rule_id: str, data_stream: str, source_ip: str, bucket_utc: str, refs: list[str]) -> str:
    prefix = "sig" if rule_type == "sigma" else "cst"
    digest = hashlib.sha256(
        f"{rule_type}|{rule_id}|{data_stream}|{source_ip}|{bucket_utc}|{'/'.join(sorted(refs))}".encode("utf-8")
    ).hexdigest()[:24]
    return f"{prefix}-{digest}"


def build_evidence_ref(hit: dict[str, Any], data_stream: str) -> dict[str, Any]:
    src = hit.get("_source", {})
    ref: dict[str, Any] = {
        "data_stream": data_stream,
        "index": hit.get("_index"),
        "doc_id": hit.get("_id"),
        "timestamp": src.get("@timestamp"),
    }
    if src.get("event", {}).get("dataset"):
        ref["event_dataset"] = src["event"]["dataset"]
    if src.get("log_source"):
        ref["log_source"] = src["log_source"]
    if src.get("zeek", {}).get("session_id"):
        ref["zeek_uid"] = src["zeek"]["session_id"]
    if src.get("modsecurity", {}).get("transaction_id"):
        ref["modsecurity_tx_id"] = src["modsecurity"]["transaction_id"]
    if src.get("url", {}).get("original"):
        ref["url_original"] = str(src["url"]["original"])[:200]
    if src.get("http", {}).get("request", {}).get("method"):
        ref["http_method"] = src["http"]["request"]["method"]
    return ref


def normalize_event_detection(
    *,
    rule_id: str,
    rule_type: str,
    alert_type: str,
    rule_title: str,
    severity: str,
    data_stream: str,
    hits: list[dict[str, Any]],
    tags: list[str] | None = None,
    matched_fields: dict[str, Any] | None = None,
    description: str = "",
    correlated_source_ip: str | None = None,
) -> AlertSchema:
    if not hits:
        raise ValueError("hits must not be empty")

    primary = hits[0]
    src = primary.get("_source", {})

    raw_src_ip = (
        src.get("source", {}).get("ip")
        or src.get("auditd", {}).get("log", {}).get("addr")
        or correlated_source_ip
    )
    if not raw_src_ip and isinstance(src.get("message"), str):
        m = SSH_IP_RE.search(src["message"])
        if m:
            raw_src_ip = m.group(1)

    src_ip = _valid_ip(raw_src_ip)
    if not src_ip:
        raise MissingSourceIPError(
            f"Detection {rule_id} ({rule_title}) hit {primary.get('_id')} has no genuine source.ip; quarantined for review"
        )

    asset = src.get("host", {}).get("name") or src.get("observer", {}).get("name")
    raw_dst_ip = (
        src.get("destination", {}).get("ip")
        or src.get("auditd", {}).get("log", {}).get("laddr")
        or ASSET_IP_INVENTORY.get(str(asset or "").lower())
    )
    dst_ip = _valid_ip(raw_dst_ip)

    ts = _utc_dt(src["@timestamp"])
    bucket = ts.strftime("%Y-%m-%dT%H:%M")
    refs = [str(h.get("_id", "")) for h in hits]
    tag_list = tags or []
    mitre = [t.upper().replace("ATTACK.", "") for t in tag_list if str(t).lower().startswith("attack.t")]
    semantic_type = resolve_semantic_alert_type(rule_id, alert_type, tag_list)

    return AlertSchema(
        alert_id=build_alert_id(rule_type, rule_id, data_stream, src_ip, bucket, refs),
        rule_id=rule_id,
        rule_type=rule_type,
        alert_type=semantic_type,
        severity=SEVERITY_MAP.get(severity.lower(), "medium"),
        timestamp=ts,
        source=Source(ip=src_ip),
        target=Target(ip=dst_ip, asset=asset),
        evidence=[build_evidence_ref(h, data_stream) for h in hits[:10]],
        details={
            "rule_title": rule_title,
            "description": description,
            "tags": tag_list,
            "mitre_techniques": mitre,
            "data_stream": data_stream,
            "raw_alert_type": alert_type,
            "matched_fields": matched_fields or {},
        },
    )


def normalize_aggregate_detection(
    *,
    rule_id: str,
    alert_type: str,
    rule_title: str,
    severity: str,
    data_stream: str,
    source_ip: str,
    target_ip: str | None,
    target_asset: str | None,
    timestamp: str | datetime,
    evidence: list[dict[str, Any]],
    metrics: dict[str, Any],
    tags: list[str] | None = None,
    description: str = "",
) -> AlertSchema:
    valid_src = _valid_ip(source_ip)
    if not valid_src:
        raise MissingSourceIPError(f"Aggregate detection {rule_id} missing valid source.ip")
    valid_dst = _valid_ip(target_ip) or _valid_ip(ASSET_IP_INVENTORY.get(str(target_asset or "").lower()))
    ts = _utc_dt(timestamp)
    bucket = ts.strftime("%Y-%m-%dT%H:%M")
    refs = [str(e.get("doc_id") or e.get("zeek_uid") or "") for e in evidence]
    tag_list = tags or []
    mitre = [t.upper().replace("ATTACK.", "") for t in tag_list if str(t).lower().startswith("attack.t")]
    semantic_type = resolve_semantic_alert_type(rule_id, alert_type, tag_list)

    return AlertSchema(
        alert_id=build_alert_id("custom", rule_id, data_stream, valid_src, bucket, refs),
        rule_id=rule_id,
        rule_type="custom",
        alert_type=semantic_type,
        severity=SEVERITY_MAP.get(severity.lower(), "medium"),
        timestamp=ts,
        source=Source(ip=valid_src),
        target=Target(ip=valid_dst, asset=target_asset),
        evidence=evidence[:10],
        details={
            "rule_title": rule_title,
            "description": description,
            "tags": tag_list,
            "mitre_techniques": mitre,
            "data_stream": data_stream,
            **metrics,
        },
    )
