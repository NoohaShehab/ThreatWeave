# Phase 6 Final Implementation and Validation Results

This report summarizes the final verified state from [catalog/all_55_audit.json](../../catalog/all_55_audit.json) and [catalog/detection_catalog.json](../../catalog/detection_catalog.json).

---

## 1. Rule Deployment & Regression Health

- **Kibana Rules Deployed:** `55 / 55` enabled (`0` duplicates, `55 / 55` `status=succeeded`).
- **Kibana & ES APIs (`scripts/verify_kibana_post_restart.py`):**
  - `/api/status`: **HTTP 200** (`9.5.7`, `All services and plugins are available`)
  - `/api/detection_engine/rules/_find`: **HTTP 200** (`total=55`)
  - `/api/data_views`: **HTTP 200** (`Debian Logs`, `Web Server Logs`)
  - All 3 dashboards (`ws-dashboard-main`, `bef13f69-2578-4932-9843-bab69f2fc725`, `0591d885-d5bf-4b46-aac0-ab797b3a84b2`): **HTTP 200**

---

## 2. Validation Coverage Breakdown (`55` Targets)

| Validation Status | Count | Targets |
|---|---:|---|
| **Live Positive Validated** | **34** | `18` Sigma (`SIG-N-01`–`06` x2, `SIG-W-01`–`06`) + `16` Custom (`N-01`–`03` x2, `N-04-horizontal`, `W-01`–`07`, `H-01` x2) |
| **Historical Validated** | **5** | `SIG-H-01`, `H-02-debian`, `H-02-webserver`, `H-04`, `H-05` |
| **Negative Tested Only** | **16** | `SIG-A-01` x2, `SIG-A-02` x2, `SIG-H-02`–`04`, `SIG-H-05` x2, `H-03`, `H-06`–`09`, `N-05` x2 |

> **Accounting Note:** All 55 deployed targets are accounted for (`34 + 5 + 16 = 55`). Earlier phase summaries cited `36` live / `14` negative-only before reconciling `N-05` (`2` targets) and `SIG-H-01` in `detection_catalog.json`; the exact authoritative counts in `detection_catalog.json` are `34 / 5 / 16`.

---

## 3. Alert Normalization & Quarantine Metrics

- **Total Alerts in `.alerts-security.alerts-default`:** `580`
- **Pydantic `AlertSchema` PASS:** `568 / 580` (`174 / 174` post-Phase-6 regression alerts passed, `0` errors)
- **Quarantined (`MissingSourceIPError`):** `12` historical pre-hardening alerts (`N-01-webserver`: 2, `N-02-webserver`: 2, `N-03-webserver`: 4, `W-04`: 2, `W-06`: 1, `W-07`: 1)
- **New Quarantines Post-Hardening:** **`0`**
- **Unit Tests (`normalizer/test_normalizer.py`):** **`4 / 4` passed** (`0.001s`)

The 12 quarantined alerts were generated prior to the Phase 5 `EVAL src_ip = source.ip.keyword` and `W-04` `MAX(req_src_ip)` updates. Historical alerts were intentionally preserved in `.alerts-security.alerts-default` rather than deleted.

---

## 4. `W-04` SSRF Hardening Result

- Phase 6 restricted `is_correlated_zeek` to outbound `web-server` connections to `169.254.169.254` or Zeek DNS lookups to OAST suffixes (`*.oastify.com`, `*.interact.sh`, `*.burpcollaborator.net`).
- **Live DVWA Test (`GET /dvwa/vulnerabilities/fi/?page=http://169.254.169.254/latest/meta-data/`):**
  - Alert ID: `cst-550bd288d106e7ef3102344e` (`2026-12-12T01:14:51.226Z`)
  - Classification: **`unconfirmed_ssrf_attempt`** (`http_ssrf_hits=2`, `outbound_zeek_hits=0`)
  - Preserved Context: `source.ip: 100.109.153.126`, `target: {ip: 100.90.215.105, asset: web-server}`
- **Negative Control:** Benign DVWA navigation produced `0` `W-04` alerts.
- **Interpretation:** This proves detection of the suspicious SSRF attempt and honest unconfirmed classification; it does not prove exploitation or metadata service access.

---

## 5. `N-05` Service Enumeration & Host Ingest Verification

- **`N-05` Thresholds Preserved:** `distinct_ports >= 4 OR (distinct_ports >= 3 AND services >= 2)` (`destination.port < 10000`, `source.port != 9200`, states `SF`/`S1`/`SHR`/`RSTO`/`RSTR`). Because `fs-srv-01` exposes only port `22` (`ssh`) and `web-server` exposes only ports `22` (`ssh`) and `80` (`http`), `N-05` produced `0` alerts (`Negative Tested Only`).
- **Host Ingest (`siem-host-normalization-v1`):**
  - **Live:** Sysmon EID `1`, `3`, `5`; Web-server Auditd; SSHD failed auth.
  - **Simulated / Historical:** Sysmon EID `11`, SSHD `Accepted` auth, and Sysmon EID `23` (`AaJd_XE0EFclqWG0Ii9r`, `0` live post-attachment).

---

## 6. Observed Detection Latency

Measured across `n=430` event-based alerts (`rule_exec - original_event`):
- **Minimum:** `20.05s`
- **Maximum:** `323.18s`
- **Average:** `140.01s`

These are observed lab measurements under 5-minute rule schedules and Filebeat harvesting intervals, not guaranteed production latency SLAs.
