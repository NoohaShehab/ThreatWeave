"""Deploy selected batches of Kibana Detection Engine rules safely."""
import argparse
import glob
import json
import os
from es_client import SiemClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BATCHES = {
    "batch1_sigma_web_dns": [
        "SIG-W-01_", "SIG-W-02_", "SIG-W-03_", "SIG-W-04_", "SIG-W-05_",
        "SIG-N-01_", "SIG-N-02_", "SIG-N-03_", "SIG-N-04_",
    ],
    "batch1b_sigma_extra": [
        "SIG-N-05_", "SIG-N-06_", "SIG-W-06_", "SIG-A-01_", "SIG-A-02_",
        "SIG-H-01_", "SIG-H-02_", "SIG-H-03_", "SIG-H-04_", "SIG-H-05_",
    ],
    "batch2_custom_network": ["N-01-", "N-02-", "N-03-", "N-04-", "N-05-"],
    "batch3_custom_web": ["W-01.json", "W-02.json", "W-03.json", "W-04.json", "W-05.json", "W-06.json", "W-07.json"],
    "batch4_custom_host": ["H-01-", "H-02-", "H-03.json", "H-04.json", "H-05.json", "H-06.json", "H-07.json", "H-08.json", "H-09.json"],
}


def to_kibana_payload(raw: dict) -> dict:
    if "kibana_rule" not in raw:
        return raw
    kr = raw["kibana_rule"]
    p = kr["params"]
    return {
        "rule_id": kr["rule_id"],
        "name": kr["name"],
        "description": p["description"],
        "enabled": kr.get("enabled", True),
        "type": p.get("type", "query"),
        "language": p.get("language", "lucene"),
        "index": p["index"],
        "query": p["query"],
        "from": p["from"],
        "to": p["to"],
        "interval": kr["schedule"]["interval"],
        "severity": p["severity"],
        "risk_score": p["riskScore"],
        "max_signals": p.get("maxSignals", 100),
        "tags": kr.get("tags", []),
        "threat": p.get("threat", []),
        "references": p.get("references", []),
        "false_positives": p.get("falsePositives", []),
        "author": p.get("author", []),
        "setup": p.get("setup", ""),
    }


def deploy_batch(batch_name: str) -> None:
    prefixes = BATCHES[batch_name]
    c = SiemClient()
    st, existing_res = c.kb("GET", "/api/detection_engine/rules/_find?per_page=100")
    if st != 200:
        raise RuntimeError(f"Kibana rules/_find failed ({st}): {existing_res}")
    by_rid = {r.get("rule_id"): r for r in existing_res.get("data", []) if r.get("rule_id")}

    all_files = sorted(
        glob.glob(os.path.join(ROOT, "rules", "sigma", "compiled", "*.json"))
        + glob.glob(os.path.join(ROOT, "rules", "custom", "*", "*.json"))
    )
    selected = [f for f in all_files if any(os.path.basename(f).startswith(p) or os.path.basename(f) == p for p in prefixes)]

    results = []
    for path in selected:
        raw = json.load(open(path, "r", encoding="utf-8"))
        payload = to_kibana_payload(raw)
        rid = payload["rule_id"]
        if rid in by_rid:
            ex = by_rid[rid]
            # Preserve existing id for PUT updates
            put_body = {k: v for k, v in payload.items() if k != "rule_id"}
            put_body["id"] = ex["id"]
            s, out = c.kb("PUT", "/api/detection_engine/rules", put_body)
            act = "UPDATED"
        else:
            s, out = c.kb("POST", "/api/detection_engine/rules", payload)
            act = "CREATED"
        if s not in (200, 201):
            print(f"FAIL {act} {rid}: {s} {out}")
        else:
            print(f"OK   {act:7s} {rid:34s} -> id={out.get('id')} index={out.get('index')} enabled={out.get('enabled')}")
            results.append({"rule_id": rid, "kibana_id": out.get("id"), "name": out.get("name"), "index": out.get("index"), "severity": out.get("severity"), "risk_score": out.get("risk_score"), "enabled": out.get("enabled")})

    out_file = os.path.join(ROOT, "catalog", f"deployed_{batch_name}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"BATCH {batch_name} DEPLOYED: {len(results)}/{len(selected)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch", required=True, choices=list(BATCHES.keys()))
    args = parser.parse_args()
    deploy_batch(args.batch)
