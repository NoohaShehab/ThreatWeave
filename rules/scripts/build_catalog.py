"""Build Unified Detection Rule Catalog (JSON + Markdown) from Phase 1 Sigma + Phase 2-4 Custom rules."""
import glob
import json
import os
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build() -> None:
    p1 = { (r["catalog_id"], r["data_stream"]): r for r in json.load(open(os.path.join(ROOT, "catalog", "phase1_sigma_validation.json"), encoding="utf-8")) }
    custom_val = { r["rule_id"]: r for r in json.load(open(os.path.join(ROOT, "catalog", "custom_rules_validation.json"), encoding="utf-8")) }

    entries = []
    # Sigma rules
    for fpath in sorted(glob.glob(os.path.join(ROOT, "rules", "sigma", "compiled", "*.json"))):
        obj = json.load(open(fpath, encoding="utf-8"))
        kr = obj["kibana_rule"]
        cid = obj["catalog_id"]
        ds = obj["data_stream"]
        val = p1.get((cid, ds), {})
        entries.append({
            "internal_id": kr["rule_id"],
            "catalog_group": cid,
            "sigma_uuid": obj["sigma_uuid"],
            "title": kr["name"],
            "description": kr["params"].get("description"),
            "rule_type": "sigma",
            "category": val.get("domain"),
            "severity": kr["params"].get("severity"),
            "risk_score": kr["params"].get("riskScore"),
            "mitre_threat": kr["params"].get("threat"),
            "data_stream": ds,
            "schedule": kr["schedule"]["interval"],
            "lookback": kr["params"]["from"],
            "query_language": kr["params"]["language"],
            "query": kr["params"]["query"],
            "valid_es_syntax": val.get("valid_es", False),
            "historical_hits": val.get("historical_hits", 0),
            "source_ip_ready": val.get("source_ip_ready", False),
            "validation_status": "Pre-deployment ES Validated (Kibana pending encryptionKey restart)",
            "deployment_status": "Staged (Pending Kibana restart)",
        })

    # Custom rules
    for fpath in sorted(glob.glob(os.path.join(ROOT, "rules", "custom", "*", "*.json"))):
        domain = os.path.basename(os.path.dirname(fpath))
        kr = json.load(open(fpath, encoding="utf-8"))
        rid = kr["rule_id"]
        val = custom_val.get(rid, {})
        entries.append({
            "internal_id": rid,
            "catalog_group": rid.split("-")[0] + "-" + rid.split("-")[1] if "-" in rid else rid,
            "sigma_uuid": None,
            "title": kr["name"],
            "description": kr["description"],
            "rule_type": "custom",
            "category": domain,
            "severity": kr["severity"],
            "risk_score": kr["risk_score"],
            "mitre_threat": kr.get("threat", []),
            "data_streams": kr["index"],
            "schedule": kr["interval"],
            "lookback": kr["from"],
            "query_language": kr["language"],
            "query": kr["query"],
            "valid_es_syntax": val.get("valid", False),
            "validation_status": "Pre-deployment ES Validated (Kibana pending encryptionKey restart)",
            "deployment_status": "Staged (Pending Kibana restart)",
        })

    cat_json = os.path.join(ROOT, "catalog", "detection_catalog.json")
    with open(cat_json, "w", encoding="utf-8") as f:
        json.dump({"generated_utc": datetime.now(timezone.utc).isoformat(), "total_rule_targets": len(entries), "rules": entries}, f, indent=2)

    md_lines = [
        "# Unified SIEM Detection Rule Catalog",
        f"Generated UTC: `{datetime.now(timezone.utc).isoformat()}` | Total Staged Rule Targets: `{len(entries)}`",
        "",
        "| Internal ID | Type | Sigma UUID | Category | Severity | Data Stream(s) | ES Syntax Valid | Deployment Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for e in entries:
        ds_str = e.get("data_stream") or ", ".join(e.get("data_streams", []))
        md_lines.append(
            f"| `{e['internal_id']}` | `{e['rule_type']}` | `{e['sigma_uuid'] or '-'}` | `{e['category']}` | `{e['severity']}` | `{ds_str}` | `{e['valid_es_syntax']}` | {e['deployment_status']} |"
        )
    with open(os.path.join(ROOT, "catalog", "detection_catalog.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines) + "\n")
    print(f"CATALOG BUILT: {len(entries)} entries")


if __name__ == "__main__":
    build()
