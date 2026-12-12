"""Verify Batch 1 Kibana rule execution, generated .alerts-security.alerts-default alerts, FP/dups, and AlertSchema normalization."""
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.es_client import SiemClient
from normalizer.normalizer import normalize_event_detection

c = SiemClient()

st, rules_res = c.kb("GET", "/api/detection_engine/rules/_find?per_page=50")
print(f"=== KIBANA RULES (HTTP {st}, total={rules_res.get('total')}) ===")
rules_by_cat = {}
for r in rules_res.get("data", []):
    esum = r.get("execution_summary") or {}
    le = esum.get("last_execution", {})
    print(f"  {r.get('rule_id'):32s} | kibana_id={r.get('id')} | last={le.get('date')} | status={le.get('status')} | metrics={le.get('metrics')}")
    rules_by_cat[r.get("rule_id")] = r

st_a, alerts_res = c.es("POST", "/.alerts-security.alerts-default/_search", {"size": 100, "sort": [{"@timestamp": "desc"}]})
hits = alerts_res.get("hits", {}).get("hits", [])
print(f"\n=== KIBANA GENERATED ALERTS (total={alerts_res.get('hits', {}).get('total')}) ===")
if hits:
    print("SAMPLE ALERT TOP-LEVEL KEYS:", sorted(hits[0]["_source"].keys()))

normalized_ok = []
by_rule_counter = Counter()
seen_alert_ids = set()
duplicate_count = 0

for h in hits:
    s = h["_source"]
    params = s.get("kibana.alert.rule.parameters", {})
    rule_id_kib = params.get("rule_id") or s.get("kibana.alert.rule.rule_id")
    rule_name = s.get("kibana.alert.rule.name") or params.get("name") or rule_id_kib
    sev = params.get("severity") or s.get("kibana.alert.severity", "medium")
    tags = params.get("tags") or s.get("kibana.alert.rule.tags") or []
    anc = s.get("kibana.alert.ancestors", [])

    suuid = next((t.split(":", 1)[1] for t in tags if str(t).startswith("sigma_uuid:")), None)
    cat_id = next((t.split(":", 1)[1] for t in tags if str(t).startswith("catalog:")), None)
    ds_name = next((t.split(":", 1)[1] for t in tags if str(t).startswith("ds:")), None)
    if not ds_name:
        # Infer from ancestor index
        idx0 = anc[0].get("index", "") if anc else ""
        ds_name = "logs-debian-default" if "logs-debian-default" in idx0 else "logs-webserver-default"

    orig_id = anc[0].get("id") if anc else h["_id"]
    orig_idx = anc[0].get("index") if anc else h["_index"]
    by_rule_counter[cat_id or rule_id_kib] += 1

    print(
        f"  {cat_id or rule_id_kib:8s} | alert={h['_id'][:12]} | anc={orig_id}@{orig_idx} | "
        f"src={s.get('source',{}).get('ip')} | dst={s.get('destination',{}).get('ip')} | host={s.get('host',{}).get('name')} | "
        f"url={s.get('url',{}).get('original')} | dns={s.get('dns',{}).get('question',{}).get('name')} | ua={s.get('user_agent',{}).get('original')}"
    )

    hit_env = {"_index": orig_idx, "_id": orig_id, "_source": s}
    try:
        norm = normalize_event_detection(
            rule_id=suuid or str(rule_id_kib),
            rule_type="sigma",
            alert_type=(cat_id or "sigma").lower().replace("-", "_"),
            rule_title=str(rule_name),
            severity=str(sev),
            data_stream=ds_name,
            hits=[hit_env],
            tags=tags,
            matched_fields={
                "kibana_alert_doc_id": h["_id"],
                "url.original": s.get("url", {}).get("original"),
                "http.request.method": s.get("http", {}).get("request", {}).get("method"),
                "user_agent.original": s.get("user_agent", {}).get("original"),
                "dns.question.name": s.get("dns", {}).get("question", {}).get("name"),
            },
            description=str(params.get("description", "")),
        )
        aid = norm.alert_id
        if aid in seen_alert_ids:
            duplicate_count += 1
        seen_alert_ids.add(aid)
        normalized_ok.append(norm.model_dump(mode="json"))
    except Exception as e:
        print("  NORMALIZER ERR:", e)

print("\n=== BY RULE COUNTS ===")
for k, v in sorted(by_rule_counter.items()):
    print(f"  {k}: {v} alerts")
print(f"NORMALIZED PYDANTIC PASS: {len(normalized_ok)}/{len(hits)} | DEDUPLICATED DUPLICATES DETECTED: {duplicate_count}")

with open(os.path.join(ROOT, "catalog", "batch1_alerts_normalized.json"), "w", encoding="utf-8") as f:
    json.dump({"rules_by_cat": list(rules_by_cat.keys()), "counts": dict(by_rule_counter), "normalized_alerts": normalized_ok}, f, indent=2)
