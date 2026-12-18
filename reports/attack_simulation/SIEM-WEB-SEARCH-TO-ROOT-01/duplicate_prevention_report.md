# Duplicate Prevention & Idempotency Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Mechanism Inspected (`backend/app/modules/queue/ingestion.py`):**
* **Source Idempotency Key:** `tw:idem:es:<kibana_alert_doc_id>` (`TTL >= 3600s`)
* **Burst Deduplication Key:** `tw:dedup:<source_ip>:<target>:<alert_type>` (`TTL = 300s`) using Redis `WATCH/MULTI/EXEC` atomic transactions.

---

## Test Results Table

| Test | Expected Result | Actual Result (Observed) | Status |
|---|---|---|---|
| **Normal alert delivery (`T1`)** | One successful delivery | `HTTP 202`, `status: "queued"`, `deduplicated: false`, `INV-2dddc86d91` (`259.04ms`) | **Pass** |
| **Duplicate event (`T2`, same `doc_id`)** | One logical alert | `HTTP 202`, `status: "deduplicated"`, `deduplicated: true`, `linked_alert_ids` remained `1` | **Pass** |
| **Duplicate message / burst (`T3`, new `doc_id`)** | No duplicate processing | `HTTP 202`, `status: "deduplicated"`, `deduplicated: true`, linked to `INV-2dddc86d91` (`2` linked IDs) | **Pass** |
| **Concurrent processing (`T4`, 5 workers)** | No duplicate alert | `queued=1`, `deduplicated=4`, single `INV-a39d711c44` created | **Pass** |
| **Replay after ingestion (`T5`)** | No duplicate notification | `HTTP 202`, `status: "deduplicated"`, `deduplicated: true`, `INV-2dddc86d91` | **Pass** |
| **Live Phase 3 burst (`57` forwarded events)** | Collapsed into unique alerts | `11` unique logical alerts, `46` duplicates collapsed | **Pass** |
| **Dashboard delivery** | One visible alert per logical group | `GET /api/v1/alerts` returned `13` unique rows with `duplicate_count` (`52` collapsed) | **Pass** |

---

## Separate Metric Tracking
* **Duplicate events (replayed same `kibana_alert_doc_id`):** `2` (`T2`, `T5`) — `100%` caught by `tw:idem:es:*`.
* **Duplicate logical alerts created:** `0`.
* **Duplicate processing attempts queued in ARQ:** `0` (`T4` 5-way race produced `1` queued job).
* **Note on Dual-Sensor Zeek Alerts:** `SIG-N-01` fired on both `web-server` and `fs-srv-01` (`target.asset` differs), creating `2` distinct logical alerts (`sig-950a0048...` and `sig-58791d26...`) because `build_dedup_key()` includes `target`.
