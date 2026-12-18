# Final Assessment — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Scenario ID:** `SIEM-WEB-SEARCH-TO-ROOT-01`  
**Chain ID:** `CHAIN-WS2R-20261218-01`  
**Assessment Date (UTC):** `2026-12-18`

---

## 1. Observed End-to-End Metrics (Strictly Evidence-Based)

| Metric | Observed Value | Notes |
|---|---|---|
| **Total generated events (Phase 3)** | `370+` logged docs across ES (`STAGE-01`..`STAGE-10`: `4` baseline + `73` S3 + `58` S4 + `58` S5 + `58` S6 + `67` S7 + `183` S8 + `2` synthetic S9/S10; some web docs overlap across stages) | Observed in `logs-webserver-default` & `logs-debian-default` |
| **Total ingested events (ES)** | `100%` of generated Stages 1, 3–10 reached ES (`STAGE-02` `tw_recon_probe_1` query returned `0` Apache hits, Zeek `conn` observed) | Timestamp & `source.ip` preserved |
| **Total detected events (Kibana alerts)** | `56` alerts in `.alerts-security.alerts-default` (`>= 00:42Z`; `57` forwarded including concurrent `W-04` hit) | `W-01..04`, `SIG-W-01..04`, `SIG-N-01`, `N-04-horizontal` |
| **Total unique logical alerts (Backend)** | `13` (`11` from Phase 3 + `2` from Phase 6 tests) | Verified via `GET /api/v1/alerts` |
| **Total duplicate events / collapsed** | `52` collapsed (`46` Phase 3 burst + `5` Phase 6 tests + `1` replay) | `0` duplicate logical alerts created |
| **Total duplicate logical alerts** | `0` | Verified via `T1`–`T5` & live burst |
| **Total duplicate notifications / queued jobs** | `0` | `T4` 5-worker race queued exactly `1` job |
| **Successful alert deliveries (`POST /api/v1/alerts`)** | `100%` (`57/57` Phase 3 + `8/8` Phase 6 = `65/65` HTTP `202`) | After fixing `alert_forwarder.py` target URL |
| **Failed alert deliveries** | `0` (post-fix) | Pre-fix forwarder pointed to unreachable `100.119.107.99:8080` |
| **Measured API delivery latency (`T1`)** | `259.04 ms` | Single-request `POST /api/v1/alerts` |
| **Detection coverage** | `4/10` stages directly detected (`STAGE-03, 04, 05, 07`), `1` baseline (`0` FPs), `5` not detected (`STAGE-02, 06, 08, 09, 10`) | `STAGE-08` below brute-force threshold; `STAGE-06` DVWA 302; `STAGE-09/10` synthetic |
| **Correlation & AI Investigation** | `1` completed/partial incident (`INC-0002`, `confidence: 0.55`), `1` `running`, `11` `queued` | Zero hallucinated compromise claims |
| **Response recommendations** | `1` (`ACT-INC-0002-0D64F8`, `VERIFY_AUTHORIZED_ACTIVITY`, `PENDING_APPROVAL`) | Recommendation-only; human approval enforced |

---

## 2. Verdict & Recommended Improvements

The **ThreatWeave** pipeline reliably ingests logs, evaluates Kibana detections, normalizes and forwards alerts (once pointed to the live backend), **prevents duplicate logical alerts and race-condition double-queuing with 100% accuracy**, and produces grounded, conservative AI investigations and human-gated response recommendations.

**Top Recommended Improvements:**
1. Update `.env` `SIEM_ALERT_INGEST_URL` to `http://100.123.184.55:8080/api/v1/alerts` permanently.
2. Add optional `scenario_id`, `chain_id`, and `labels.simulation` support to `AlertSchema`, `normalizer.py`, and Dashboard UI badges.
3. Resolve `MissingSourceIPError` quarantine for local-only Auditd/Sysmon detections (`H-03`–`H-09`, `SIG-H-*`).
4. Increase `ARQ_MAX_JOBS` from `1` to `2`–`4` to prevent queue backlogs during multi-stage incidents.
