# Correlation Engine Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Correlator Module:** `backend/app/modules/correlation/` (PostgreSQL-backed `correlation_findings` + `incidents`)

---

## 1. Observed Correlation Output (`INC-0002`)
* **Incident ID:** `INC-0002` (from `INV-8710e28df8`, `N-04-horizontal`)
* **Severity / Confidence:** `MEDIUM` / `0.55` (`OPEN`)
* **Timeline Accuracy:** Accurately ordered `event_time` (`2026-12-18T00:42:37.152000Z`) and `ingestion_time` (`2026-12-18T00:43:59.503490Z`) across `network_agent` and `os_agent` findings (`TL-FND-*`).
* **Missing-Telemetry Handling:** Correlator ran historical searches (`7200s` and `86400s` max lookback), found `0` prior findings/incidents, and explicitly documented `missing_information` and `unconfirmed_impact` without fabricating links.

---

## 2. Multi-Stage Chain Correlation Status
* **Queue Bottleneck:** Because `ARQ_MAX_JOBS=1`, `11` web/network investigations (`W-01`, `W-02`, `W-03`, `W-04`, `SIG-W-01..04`, `SIG-N-01`) remained `queued` and `INV-37de95d9c1` (`SIG-N-01`) was `running` at report time.
* **Cross-Host & Scenario Correlation Gap:** `AlertSchema` and `correlation_findings` do not index `scenario_id` or `chain_id` as first-class fields, so cross-stage correlation relies on IP/host/timestamp proximity rather than explicit `chain_id`.
