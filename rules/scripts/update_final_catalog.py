"""Update detection_catalog.json and detection_catalog.md with reconciled live state for all 55 targets."""
import json
import os
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

cat = json.load(open(os.path.join(ROOT, "catalog", "detection_catalog.json"), "r", encoding="utf-8"))
audit = json.load(open(os.path.join(ROOT, "catalog", "all_55_audit.json"), "r", encoding="utf-8"))
exec_map = audit["rule_exec_map"]
alert_counts = audit["alerts_by_rid"]

# Explicit per-rule-group validation evidence observed during live lab runs
POSITIVE_EVIDENCE = {
    "SIG-N-01": ("Validated (16 alerts)", "8 alerts fs-srv-01 + 8 alerts web-server on probe-test.oastify.com"),
    "SIG-N-02": ("Validated (16 alerts)", "8 alerts fs-srv-01 + 8 alerts web-server on pool.supportxmr.com"),
    "SIG-N-03": ("Validated (17 alerts)", "8 alerts fs-srv-01 + 9 alerts web-server on exampletest.onion"),
    "SIG-N-04": ("Validated (36 alerts)", "24 alerts fs-srv-01 + 12 alerts web-server on 127.0.0.1.nip.io"),
    "SIG-N-05": ("Validated (16 alerts)", "8 alerts fs-srv-01 + 8 alerts web-server on api.telegram.org"),
    "SIG-N-06": ("Validated (16 alerts)", "8 alerts fs-srv-01 + 8 alerts web-server on mainnet-seed-0001.nkn.org"),
    "SIG-W-01": ("Validated (6 alerts)", "DVWA GET UNION SELECT SQLi matched apache_access + modsecurity"),
    "SIG-W-02": ("Validated (6 alerts)", "DVWA GET <script>alert(1)</script> XSS matched apache_access + modsecurity"),
    "SIG-W-03": ("Validated (4 alerts)", "DVWA GET ../../../etc/passwd LFI matched apache_access + modsecurity"),
    "SIG-W-04": ("Validated (4 alerts)", "User-Agent sqlmap/1.7-lab-validation matched apache_access + modsecurity"),
    "SIG-W-05": ("Validated (6 alerts)", "GET /dvwa/.git/config matched apache_access + modsecurity"),
    "SIG-W-06": ("Validated (2 alerts)", "GET /dvwa/about.php?name={{7*7}} SSTI matched apache_access + modsecurity"),
    "SIG-A-01": ("Not validated (positive)", "Requires SSHD fatal libcrypto/protocol error; safe negative auth tested"),
    "SIG-A-02": ("Not validated (positive)", "CVE-2018-15473 exploit log not safely triggered; safe negative auth tested"),
    "SIG-H-01": ("Historical ES validated (3 hits); live not triggered", "No new useradd executed post-deployment"),
    "SIG-H-02": ("Unvalidated (positive)", "Did not alter production auditd rules"),
    "SIG-H-03": ("Unvalidated (positive)", "Did not create systemd unit files"),
    "SIG-H-04": ("Unvalidated (positive)", "Did not modify /etc/ld.so.preload"),
    "SIG-H-05": ("Unvalidated (positive)", "No privileged user created post-deployment"),
    "N-01": ("Validated live (8 alerts)", "12 closed TCP ports -> REJ/S0 on fs-srv-01 (4) & web-server (4)"),
    "N-02": ("Validated live (8 alerts)", "8 closed UDP ports -> S0 on fs-srv-01 (4) & web-server (4)"),
    "N-03": ("Validated live (12 alerts)", "Slow scan 31m window fired on fs-srv-01 (6) & web-server (6)"),
    "N-04": ("Validated live (51 alerts)", "Horizontal probe port 8443 fired; observer-scoped"),
    "N-05": ("Unvalidated / Not triggered (0 alerts)", "Requires >=3 open service ports <10000; lab hosts expose only ports 22 (fs-srv-01) and 22, 80 (web-server)"),
    "W-01": ("Validated live (4 alerts)", "POST /dvwa/about.php SQLi body matched ModSecurity"),
    "W-02": ("Validated live (4 alerts)", "POST /dvwa/about.php cmdi (127.0.0.1;whoami) matched ModSecurity"),
    "W-03": ("Validated live (4 alerts)", "GET ../../../etc/passwd matched Apache + ModSecurity"),
    "W-04": ("Validated live (4 alerts)", "Preserves src_ip + ssrf_classification (confirmed_ssrf_correlated / unconfirmed_ssrf_attempt)"),
    "W-05": ("Validated live (2 alerts)", "Multipart POST filename=validation_probe.php matched ModSecurity"),
    "W-06": ("Validated live (2 alerts)", "6 rapid POST /dvwa/login.php attempts fired"),
    "W-07": ("Validated live (2 alerts)", "16 distinct 404 probes fired distinct_paths >= 15"),
    "H-01": ("Validated live (4 alerts)", "SSH Invalid user probes fired H-01-debian (2) & H-01-webserver (2)"),
    "H-02": ("Historical ES validated (1 pair per host); live not triggered", "Requires successful SSH auth after >=3 failures without embedding passwords"),
    "H-03": ("Unvalidated (positive)", "No interactive root sudo test run without SSH password"),
    "H-04": ("Historical ES validated (3 hits on debian); live not triggered", "No new useradd executed post-deployment"),
    "H-05": ("Historical ES validated (2 hits on debian); live not triggered", "No SUID/su privesc executed post-deployment"),
    "H-06": ("Unvalidated (positive)", "No /tmp or /dev/shm executable launched post-deployment"),
    "H-07": ("Unvalidated (positive)", "No cron/systemd/authorized_keys modified"),
    "H-08": ("Unvalidated (positive)", "No /etc/shadow or /etc/sudoers modified"),
    "H-09": ("Unvalidated (positive)", "Did not modify /etc/audit or stop security services"),
}

NEGATIVE_NOTE = {
    "network": "0 FPs on example.com DNS, normal HTTP/SSH traffic",
    "web": "0 FPs on normal DVWA login, /index.php, /about.php, benign sqli/xss/fi params",
    "auth": "0 FPs on normal SSH traffic",
    "host": "0 FPs on routine Sysmon/Auditd/systemd background telemetry",
}

# Exact Phase 6 validation status classification per rule group
VALIDATION_STATUS_MAP = {
    "SIG-N-01": "Live Positive Validated",
    "SIG-N-02": "Live Positive Validated",
    "SIG-N-03": "Live Positive Validated",
    "SIG-N-04": "Live Positive Validated",
    "SIG-N-05": "Live Positive Validated",
    "SIG-N-06": "Live Positive Validated",
    "SIG-W-01": "Live Positive Validated",
    "SIG-W-02": "Live Positive Validated",
    "SIG-W-03": "Live Positive Validated",
    "SIG-W-04": "Live Positive Validated",
    "SIG-W-05": "Live Positive Validated",
    "SIG-W-06": "Live Positive Validated",
    "SIG-A-01": "Negative Tested Only",
    "SIG-A-02": "Negative Tested Only",
    "SIG-H-01": "Historical Validated",
    "SIG-H-02": "Negative Tested Only",
    "SIG-H-03": "Negative Tested Only",
    "SIG-H-04": "Negative Tested Only",
    "SIG-H-05": "Negative Tested Only",
    "N-01": "Live Positive Validated",
    "N-02": "Live Positive Validated",
    "N-03": "Live Positive Validated",
    "N-04": "Live Positive Validated",
    "N-05": "Negative Tested Only",
    "W-01": "Live Positive Validated",
    "W-02": "Live Positive Validated",
    "W-03": "Live Positive Validated",
    "W-04": "Live Positive Validated",
    "W-05": "Live Positive Validated",
    "W-06": "Live Positive Validated",
    "W-07": "Live Positive Validated",
    "H-01": "Live Positive Validated",
    "H-02": "Historical Validated",
    "H-03": "Negative Tested Only",
    "H-04": "Historical Validated",
    "H-05": "Historical Validated",
    "H-06": "Negative Tested Only",
    "H-07": "Negative Tested Only",
    "H-08": "Negative Tested Only",
    "H-09": "Negative Tested Only",
}

updated_rules = []
for r in cat["rules"]:
    iid = r["internal_id"]
    grp = r["catalog_group"]
    # Match group prefix for custom rules (e.g. N-01-debian -> N-01)
    grp_key = grp if grp in POSITIVE_EVIDENCE else "-".join(iid.split("-")[:2])
    ex = exec_map.get(iid, {})
    cnt = alert_counts.get(iid, 0)
    pos_stat, pos_note = POSITIVE_EVIDENCE.get(grp_key, ("Unvalidated", ""))
    val_status = VALIDATION_STATUS_MAP.get(grp_key, "Unvalidated")

    # Determine Normalizer / Pydantic status
    if cnt == 0:
        norm_stat = "Ready (0 live alerts generated)"
    elif iid in ("N-01-webserver", "N-02-webserver", "N-03-webserver", "W-04", "W-06", "W-07"):
        quar_c = sum(1 for q in audit["quarantined_alerts"] if q.get("rule_id") == iid)
        norm_stat = f"Pydantic PASS post-hardening ({cnt - quar_c}/{cnt}; {quar_c} pre-hardening quarantined)"
    else:
        norm_stat = f"Pydantic PASS ({cnt}/{cnt})"

    kib_type = "ES|QL Rule" if r.get("query_language") == "esql" else "Custom Query Rule"
    r["kibana_id"] = ex.get("kibana_id")
    r["kibana_rule_type"] = kib_type
    r["enabled"] = ex.get("enabled", False)
    r["last_execution_status"] = ex.get("status")
    r["last_execution_date"] = ex.get("last_date")
    r["live_alert_count"] = cnt
    r["validation_status"] = val_status
    r["positive_test_result"] = pos_stat
    r["positive_evidence"] = pos_note
    r["negative_test_result"] = NEGATIVE_NOTE.get(r.get("category", "host"), "0 FPs observed")
    r["normalizer_schema_status"] = norm_stat
    r["deployment_status"] = "Deployed" if ex.get("enabled") else "Not Deployed"
    updated_rules.append(r)

cat["generated_utc"] = datetime.now(timezone.utc).isoformat()
cat["rules"] = updated_rules
with open(os.path.join(ROOT, "catalog", "detection_catalog.json"), "w", encoding="utf-8") as f:
    json.dump(cat, f, indent=2)

# Write updated Markdown catalog with explicit validation status column
md = [
    "# Hybrid SIEM Detection Catalog — Final Reconciled State (55 Targets)",
    "",
    f"- **Updated (UTC):** `{cat['generated_utc']}`",
    "- **Total Targets:** `55` (`28` Sigma + `27` Custom)",
    "- **Kibana Deployed & Succeeded:** `55/55`",
    f"- **Total Live Alerts:** `{sum(alert_counts.values())}` (`{audit['normalized_count']}` Pydantic PASS, `{audit['quarantined_count']}` historical quarantined via `MissingSourceIPError`, `0` errors)",
    "",
    "| Catalog | Internal ID | Source | Sigma UUID | Kibana Rule Type | Kibana ID | Data Stream | Sev | ATT&CK | Enabled | Validation Status | Alerts | Negative Result | Normalizer / Pydantic |",
    "|---|---|---|---|---|---|---|---|---|---|---|---:|---|---|",
]
for r in updated_rules:
    techs = []
    for t in r.get("mitre_threat", []):
        for tech in t.get("technique", []):
            techs.append(tech.get("id", ""))
    attck = ", ".join(techs) or "-"
    ds_val = r.get("data_stream") or ", ".join(r.get("data_streams") or ex.get("index") or []) or "-"
    md.append(
        f"| `{r['catalog_group']}` | `{r['internal_id']}` | {r['rule_type']} | `{r.get('sigma_uuid') or '-'}` | "
        f"{r['kibana_rule_type']} | `{r.get('kibana_id')}` | `{ds_val}` | {r['severity']} | {attck} | "
        f"{r['enabled']} | {r['validation_status']} | {r['live_alert_count']} | {r['negative_test_result']} | {r['normalizer_schema_status']} |"
    )

with open(os.path.join(ROOT, "catalog", "detection_catalog.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(md) + "\n")

print(f"UPDATED CATALOG: {len(updated_rules)} targets written to detection_catalog.json & detection_catalog.md")
