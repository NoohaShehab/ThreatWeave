"""Fast Elasticsearch -> AlertSchema forwarder (5s poll) pushing new alerts to the external ingestion endpoint."""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.es_client import SiemClient
from normalizer.normalizer import (
    MissingSourceIPError,
    normalize_aggregate_detection,
    normalize_event_detection,
)

def _load_dotenv() -> None:
    for env_path in (os.path.join(os.path.dirname(ROOT), ".env"), os.path.join(ROOT, ".env")):
        if not os.path.exists(env_path):
            continue
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

DEFAULT_TARGET_URL = os.getenv("SIEM_ALERT_INGEST_URL", "http://100.119.107.99:8080/api/v1/alerts")
DEFAULT_INTERVAL = float(os.getenv("SIEM_FORWARDER_INTERVAL_SECONDS", "5.0"))
DEFAULT_STATE_FILE = os.path.join(ROOT, "catalog", "forwarder_state.json")
DEFAULT_QUARANTINE_FILE = os.path.join(ROOT, "catalog", "forwarder_quarantine.jsonl")
DEFAULT_SENT_LOG_FILE = os.path.join(ROOT, "catalog", "forwarder_sent.jsonl")


def load_or_init_state(client: SiemClient, state_file: str) -> dict:
    if os.path.exists(state_file):
        return json.load(open(state_file, "r", encoding="utf-8"))

    # Initialize checkpoint at current latest alert timestamp so historical alerts are not flooded on startup
    st, res = client.es(
        "POST",
        "/.alerts-security.alerts-default/_search",
        {"size": 1, "sort": [{"@timestamp": "desc"}]},
    )
    hits = res.get("hits", {}).get("hits", []) if st == 200 else []
    last_ts = hits[0]["_source"]["@timestamp"] if hits else datetime.now(timezone.utc).isoformat()
    seen_ids = [hits[0]["_id"]] if hits else []
    state = {
        "last_ts": last_ts,
        "last_ts_ids": list(seen_ids),
        "seen_ids": seen_ids,
        "total_sent": 0,
        "total_quarantined": 0,
    }
    save_state(state_file, state)
    print(f"[INIT] Checkpoint initialized at {last_ts} (new alerts only from now on)", flush=True)
    return state


def save_state(state_file: str, state: dict) -> None:
    os.makedirs(os.path.dirname(state_file), exist_ok=True)
    state["updated_utc"] = datetime.now(timezone.utc).isoformat()
    state["seen_ids"] = state.get("seen_ids", [])[-500:]
    with open(state_file, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def normalize_hit(h: dict) -> dict:
    s = h["_source"]
    rid = s.get("kibana.alert.rule.rule_id") or s.get("kibana.alert.rule.parameters", {}).get("rule_id")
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

    anc = s.get("kibana.alert.ancestors") or []
    orig_id = anc[0].get("id") if anc else h["_id"]
    orig_idx = anc[0].get("index") if anc else h["_index"]
    sev = s.get("kibana.alert.severity") or s.get("kibana.alert.rule.severity") or "medium"
    rule_name = s.get("kibana.alert.rule.name") or rid
    desc = s.get("kibana.alert.rule.description") or ""

    if s.get("kibana.alert.rule.type") == "esql" or s.get("kibana.alert.rule.rule_type_id") == "siem.esqlRule":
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
    return norm.model_dump(mode="json")


def post_alert(url: str, payload: dict, retries: int = 3) -> tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Idempotency-Key": str(payload.get("alert_id") or ""),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp_txt = resp.read().decode("utf-8", errors="replace")
                if resp.status in (200, 201, 202):
                    return True, f"HTTP {resp.status} {resp_txt}"
                return False, f"HTTP {resp.status} {resp_txt}"
        except urllib.error.HTTPError as e:
            err_txt = e.read().decode("utf-8", errors="replace")
            if e.code < 500:
                return False, f"HTTP {e.code} {err_txt}"
            msg = f"HTTP {e.code} {err_txt}"
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
        if attempt < retries:
            time.sleep(attempt * 2)
    return False, msg


def _advance_checkpoint(state: dict, kid: str, ts: str) -> None:
    state.setdefault("seen_ids", []).append(kid)
    if ts != state.get("last_ts"):
        state["last_ts"] = ts
        state["last_ts_ids"] = [kid]
    else:
        ts_ids = state.setdefault("last_ts_ids", [])
        if kid not in ts_ids:
            ts_ids.append(kid)


def poll_once(
    client: SiemClient,
    url: str,
    state_file: str,
    quarantine_file: str,
    sent_log_file: str,
    state: dict,
) -> dict:
    query_body: dict = {
        "size": 100,
        "query": {"range": {"@timestamp": {"gte": state["last_ts"]}}},
        "sort": [{"@timestamp": "asc"}],
    }

    st, res = client.es("POST", "/.alerts-security.alerts-default/_search", query_body)
    if st != 200:
        print(f"[ERR] ES search failed ({st}): {res}", flush=True)
        return state

    seen_set = set(state.get("seen_ids", [])) | set(state.get("last_ts_ids", []))
    hits = res.get("hits", {}).get("hits", [])
    for h in hits:
        kid = h["_id"]
        if kid in seen_set:
            continue
        ts = h["_source"]["@timestamp"]
        try:
            norm_payload = normalize_hit(h)
        except MissingSourceIPError as me:
            os.makedirs(os.path.dirname(quarantine_file), exist_ok=True)
            with open(quarantine_file, "a", encoding="utf-8") as qf:
                qf.write(json.dumps({"kibana_alert_id": kid, "reason": str(me)}) + "\n")
            seen_set.add(kid)
            _advance_checkpoint(state, kid, ts)
            state["total_quarantined"] = state.get("total_quarantined", 0) + 1
            save_state(state_file, state)
            print(f"[QUAR] {kid} -> {me}", flush=True)
            continue

        print(
            f"[PAYLOAD] {norm_payload['alert_id']} ({norm_payload['alert_type']}):\n"
            + json.dumps(norm_payload, indent=2, ensure_ascii=False),
            flush=True,
        )
        ok, detail = post_alert(url, norm_payload)
        if not ok:
            print(f"[RETRY_NEXT_POLL] Failed sending {norm_payload['alert_id']}: {detail}", flush=True)
            break
        os.makedirs(os.path.dirname(sent_log_file), exist_ok=True)
        with open(sent_log_file, "a", encoding="utf-8") as sf:
            sf.write(
                json.dumps(
                    {
                        "logged_utc": datetime.now(timezone.utc).isoformat(),
                        "url": url,
                        "schema": norm_payload,
                        "response": detail,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
        seen_set.add(kid)
        _advance_checkpoint(state, kid, ts)
        state["total_sent"] = state.get("total_sent", 0) + 1
        save_state(state_file, state)
        print(f"[SENT] {norm_payload['alert_id']} ({norm_payload['alert_type']}) -> {detail}", flush=True)
    return state


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default=DEFAULT_TARGET_URL)
    p.add_argument("--interval", type=float, default=DEFAULT_INTERVAL)
    p.add_argument("--state-file", default=DEFAULT_STATE_FILE)
    p.add_argument("--quarantine-file", default=DEFAULT_QUARANTINE_FILE)
    p.add_argument("--sent-log-file", default=DEFAULT_SENT_LOG_FILE)
    p.add_argument("--once", action="store_true")
    args = p.parse_args()

    client = SiemClient()
    state = load_or_init_state(client, args.state_file)
    print(f"[START] Forwarding new alerts every {args.interval}s -> {args.url}", flush=True)

    try:
        while True:
            state = poll_once(client, args.url, args.state_file, args.quarantine_file, args.sent_log_file, state)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[STOP] Forwarder stopped by user.", flush=True)


if __name__ == "__main__":
    main()
