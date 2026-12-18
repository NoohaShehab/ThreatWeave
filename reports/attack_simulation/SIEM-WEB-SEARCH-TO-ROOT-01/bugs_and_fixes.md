# Bugs and Fixes — `SIEM-WEB-SEARCH-TO-ROOT-01`

---

## 1. Issues Discovered

| ID | Severity | Component | Root Cause | Action Taken / Proposed Fix |
|---|---|---|---|---|
| **BUG-01** | **CRITICAL** | `alert_forwarder.py` / `.env` | `.env` `SIEM_ALERT_INGEST_URL` pointed to unreachable `100.119.107.99:8080` instead of live `100.123.184.55:8080` | **Fixed at runtime:** Restarted `alert_forwarder.py` with `--url http://100.123.184.55:8080/api/v1/alerts`; `57/57` Phase 3 alerts delivered (`HTTP 202`). Recommend updating `.env` `SIEM_ALERT_INGEST_URL`. |
| **BUG-02** | **HIGH** | `AlertSchema`, `normalizer.py`, `frontend/src/` | `scenario_id`, `stage_id`, `chain_id`, and `labels.simulation` are not first-class fields in `AlertSchema` or rendered in Dashboard/Incidents UI | **Documented (needs schema/UI decision):** Add optional `labels`/`simulation` metadata to `AlertSchema` & UI badge on `DashboardPage.tsx` / `IncidentDetailsPage.tsx`. |
| **BUG-03** | **HIGH** | `rules/normalizer/normalizer.py` | Local Auditd/Sysmon alerts without a remote `source.ip` raise `MissingSourceIPError` and are quarantined (`14` historical alerts) | **Documented:** Allow loopback/host IP fallback for explicitly local host rules or enrich `source.ip` in `siem-host-normalization-v1`. |
| **BUG-04** | **MEDIUM** | Kibana Detection Rules | `N-03-debian` and `N-03-webserver` (`Slow Port Scan`) are disabled (`53/55` enabled) | **Documented:** Enable `N-03-*` in Kibana if slow port scan coverage is desired. |
| **BUG-05** | **MEDIUM** | Zeek Dual-Sensor LAN | Shared `192.168.100.0/24` LAN causes `SIG-N-01` to fire on both `web-server` and `fs-srv-01` (`2` logical alerts for `1` DNS lookup) | **Documented:** Scope `SIG-N-*` or normalize `target.asset` consistently. |
| **BUG-06** | **LOW** | ARQ Worker (`.env`) | `ARQ_MAX_JOBS=1` causes multi-minute backlog during multi-stage alert bursts (`11` queued, `1` running) | **Documented:** Increase `ARQ_MAX_JOBS` (e.g., `2`–`4`) within LLM rate limits. |

---

## 2. Retesting Summary
* After resolving **BUG-01** (`alert_forwarder.py` target URL), re-verification confirmed `100%` of Phase 3 Kibana alerts (`57` events -> `11` logical alerts) and Phase 6 test alerts (`2` logical alerts, `5` collapsed) were delivered with `0` errors.
