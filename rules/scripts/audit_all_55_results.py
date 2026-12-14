"""Audit all 55 Kibana Detection Rules, inspect generated alerts, and validate AlertSchema normalization."""
import json
import os
import sys
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.es_client import SiemClient
from normalizer.normalizer import (
    MissingSourceIPError,
    normalize_aggregate_detection,
    normalize_event_detection,
)

c = SiemClient()

# 1. Inspect all 55 Kibana rules
st, kr = c.kb("GET", "/api/detection_engine/rules/_find?per_page=100")
rules = kr.get("data", [])
print(f"=== KIBANA RULES: total={kr.get('total')} (HTTP {st}) ===")
rule_exec_map = {}
failed_rules = []
for r in sorted(rules, key=lambda x: x.get("rule_id", "")):
    rid = r.get("rule_id")
    esum = r.get("execution_summary") or {}
    le = esum.get("last_execution", {})
    status = le.get("status")
    msg = le.get("message")
    if status != "succeeded":
        failed_rules.append((rid, status, msg))
    rule_exec_map[rid] = {
        "kibana_id": r.get("id"),
        "name": r.get("name"),
        "enabled": r.get("enabled"),
        "interval": r.get("interval"),
        "index": r.get("index"),
        "severity": r.get("severity"),
        "risk_score": r.get("risk_score"),
        "last_date": le.get("date"),
        "status": status,
        "message": msg,
        "metrics": le.get("metrics"),
        "tags": r.get("tags", []),
    }
    if status != "succeeded":
        print(f"  ERR RULE {rid:32s} | status={status} | msg={msg}")

print(f"SUCCEEDED RULES: {sum(1 for v in rule_exec_map.values() if v['status'] == 'succeeded')}/{len(rules)}")

# 2. Fetch all alerts from .alerts-security.alerts-default
st_a, ares = c.es("POST", "/.alerts-security.alerts-default/_search", {"size": 1000, "sort": [{"@timestamp": "desc"}]})
hits = ares.get("hits", {}).get("hits", [])
print(f"\n=== GENERATED ALERTS: total={ares.get('hits', {}).get('total')} (fetched={len(hits)}) ===")

alerts_by_rid = Counter()
norm_ok = []
quarantined = []
norm_errors = []
latencies = []

for h in hits:
    s = h["_source"]
    rid = s.get("kibana.alert.rule.rule_id") or s.get("kibana.alert.rule.parameters", {}).get("rule_id")
    alerts_by_rid[rid] += 1
    tags = s.get("kibana.alert.rule.tags") or []
    rule_type = "sigma" if "sigma" in tags else "custom"
    cat_id = next((t.split(":", 1)[1] for t in tags if str(t).startswith("catalog:")), rid)
    suuid = next((t.split(":", 1)[1] for t in tags if str(t).startswith("sigma_uuid:")), None)
    ds_name = next((t.split(":", 1)[1] for t in tags if str(t).startswith("ds:")), None)
    if not ds_name:
        idx_list = s.get("kibana.alert.rule.indices") or []
        anc = s.get("kibana.alert.ancestors") or []
        anc_idx = anc[0].get("index", "") if anc else ""
        if "logs-debian-default" in anc_idx or idx_list == ["logs-debian-default"]:
            ds_name = "logs-debian-default"
        else:
            ds_name = "logs-webserver-default"

    orig_s = s.get("kibana.alert.original_time")
    exec_s = s.get("kibana.alert.rule.execution", {}).get("timestamp") or s.get("@timestamp")
    if orig_s and exec_s:
        try:
            dt = (datetime.fromisoformat(exec_s.replace("Z", "+00:00")) - datetime.fromisoformat(orig_s.replace("Z", "+00:00"))).total_seconds()
            latencies.append(dt)
        except Exception:
            pass

    anc = s.get("kibana.alert.ancestors") or []
    orig_id = anc[0].get("id") if anc else h["_id"]
    orig_idx = anc[0].get("index") if anc else h["_index"]
    sev = s.get("kibana.alert.severity") or s.get("kibana.alert.rule.severity") or "medium"
    rule_name = s.get("kibana.alert.rule.name") or rid
    desc = s.get("kibana.alert.rule.description") or ""

    # ES|QL rules store row fields (including dotted keys like "source.ip", "source.ip.keyword", "src_ip") at top level
    esql_src_ip = (
        s.get("source", {}).get("ip")
        or s.get("source.ip")
        or s.get("source.ip.keyword")
        or s.get("src_ip")
    )
    esql_dst_ip = (
        s.get("destination", {}).get("ip")
        or s.get("destination.ip")
        or s.get("destination.ip.keyword")
        or s.get("dst_ip")
    )
    esql_host = (
        s.get("host", {}).get("name")
        or s.get("host.name")
        or s.get("observer", {}).get("name")
        or s.get("observer.name")
        or s.get("observer.name.keyword")
        or ("fs-srv-01" if ds_name == "logs-debian-default" else "web-server")
    )

    try:
        if s.get("kibana.alert.rule.type") == "esql" or s.get("kibana.alert.rule.rule_type_id") == "siem.esqlRule":
            norm = normalize_aggregate_detection(
                rule_id=str(cat_id),
                alert_type=str(s.get("ssrf_classification") or cat_id).lower().replace("-", "_"),
                rule_title=str(rule_name),
                severity=str(sev),
                data_stream=ds_name,
                source_ip=str(esql_src_ip or ""),
                target_ip=str(esql_dst_ip) if esql_dst_ip else None,
                target_asset=str(esql_host),
                timestamp=s.get("@timestamp"),
                evidence=[{"data_stream": ds_name, "index": orig_idx, "doc_id": orig_id, "kibana_alert_id": h["_id"]}],
                metrics={
                    "distinct_ports": s.get("distinct_ports"),
                    "distinct_targets": s.get("distinct_targets"),
                    "failed_attempts": s.get("failed_attempts") or s.get("failed_logins"),
                    "total_404": s.get("total_404"),
                    "distinct_paths": s.get("distinct_paths"),
                    "http_ssrf_hits": s.get("http_ssrf_hits"),
                    "outbound_zeek_hits": s.get("outbound_zeek_hits"),
                    "ssrf_classification": s.get("ssrf_classification"),
                },
                tags=tags,
                description=desc,
            )
        else:
            hit_env = {"_index": orig_idx, "_id": orig_id, "_source": s}
            norm = normalize_event_detection(
                rule_id=suuid or str(cat_id),
                rule_type=rule_type,
                alert_type=str(cat_id).lower().replace("-", "_"),
                rule_title=str(rule_name),
                severity=str(sev),
                data_stream=ds_name,
                hits=[hit_env],
                tags=tags,
                matched_fields={"kibana_alert_doc_id": h["_id"]},
                description=desc,
            )
        norm_ok.append(norm.model_dump(mode="json"))
    except MissingSourceIPError as me:
        quarantined.append({"rule_id": rid, "alert_id": h["_id"], "reason": str(me)})
    except Exception as e:
        norm_errors.append({"rule_id": rid, "alert_id": h["_id"], "error": str(e)})

print("\n=== PER-RULE ALERT COUNTS ===")
for rid in sorted(rule_exec_map.keys()):
    info = rule_exec_map[rid]
    print(f"  {rid:34s} | status={str(info['status']):9s} | alerts={alerts_by_rid.get(rid, 0):3d} | last={info['last_date']}")

print(f"\nNORMALIZED PYDANTIC OK: {len(norm_ok)} | QUARANTINED (no source.ip): {len(quarantined)} | ERRORS: {len(norm_errors)}")
if norm_errors:
    print("NORM ERRORS SAMPLE:", norm_errors[:5])
if latencies:
    print(f"LATENCY: min={min(latencies):.2f}s max={max(latencies):.2f}s avg={sum(latencies)/len(latencies):.2f}s n={len(latencies)}")

with open(os.path.join(ROOT, "catalog", "all_55_audit.json"), "w", encoding="utf-8") as f:
    json.dump({
        "rules_total": len(rules),
        "failed_rules": failed_rules,
        "alerts_by_rid": dict(alerts_by_rid),
        "rule_exec_map": rule_exec_map,
        "normalized_count": len(norm_ok),
        "quarantined_count": len(quarantined),
        "norm_errors": norm_errors,
        "normalized_alerts": norm_ok,
        "quarantined_alerts": quarantined,
    }, f, indent=2)
