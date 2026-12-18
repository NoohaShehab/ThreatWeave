# Alert Delivery Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Pipeline Tested:** `Kibana (.alerts-security.alerts-default)` → `rules/scripts/alert_forwarder.py` → `POST http://100.123.184.55:8080/api/v1/alerts` → `Redis + ARQ` → `PostgreSQL` → `GET /api/v1/alerts`

---

## 1. End-to-End Delivery Verification
* **Initial Blocker Discovered & Resolved:** In Phase 1, `alert_forwarder.py` (PID `25300`) was targeting `.env`'s stale `100.119.107.99:8080` (timed out). Restarting the forwarder with `--url http://100.123.184.55:8080/api/v1/alerts` restored live delivery.
* **Forwarder Output:** All `56` Kibana alerts generated during the test window (plus `1` concurrent `W-04` hit = `57` total forwarded events from Phase 3) were delivered with `HTTP 202` (`0` failed deliveries, `0` new quarantined alerts).
* **API & Persistence Verification (`GET /api/v1/alerts`):**
  * Phase 3 logical alerts stored: `11` unique alerts (`46` burst duplicates collapsed).
  * Phase 6 controlled test logical alerts added: `2` (`5` duplicates collapsed).
  * **Final Observed Totals:** `alerts: 13`, `duplicates_collapsed: 52`, `in_progress: 12`, `completed: 0`, `failed: 0`.
* **Measured API Ingestion Latency:** `259.04 ms` on controlled `T1` normal alert `POST /api/v1/alerts`.

---

## 2. Alert Delivery State Lifecycle (Actual Architecture)
ThreatWeave maps delivery/processing states via `InvestigationStatus` (`queued`, `running`, `completed`, `partial`, `failed`) in PostgreSQL/Redis rather than a separate `DEAD_LETTER` state:
* `INV-8710e28df8` (`N-04-horizontal`): reached `partial` -> correlated into `INC-0002`.
* `INV-37de95d9c1` (`SIG-N-01`): `running` in ARQ worker (`ARQ_MAX_JOBS=1`).
* Remaining `11` investigations: `queued` (awaiting sequential ARQ execution).
