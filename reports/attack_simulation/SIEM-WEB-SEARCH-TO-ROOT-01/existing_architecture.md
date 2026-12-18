# Existing Application Architecture — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Generated (UTC):** `2026-12-18T00:42:00Z`  
**Evidence Basis:** Direct inspection of `backend/app/`, `rules/`, `CREATE_DB.sql`, and `frontend/src/`.

---

## 1. End-to-End Pipeline Architecture (Actual Code)

```mermaid
flowchart TD
    S["1. Log Sources<br/>Apache/ModSecurity, Auditd, Sysmon, Zeek, Auth"] --> FB["2. Filebeat Collectors<br/>(web-server & FS-SRV-01)"]
    FB --> ES["3. Elasticsearch 9.5.7<br/>Pipelines: logs-webserver-apache-access, siem-host-normalization-v1<br/>Streams: logs-webserver-default, logs-debian-default"]
    ES --> KB["4. Kibana 9.5.7 Detection Engine<br/>55 Rules (53 enabled, 2 disabled)<br/>Outputs to .alerts-security.alerts-default"]
    KB --> FWD["5. Alert Forwarder<br/>rules/scripts/alert_forwarder.py<br/>Normalizer -> AlertSchema (MissingSourceIPError -> quarantine)"]
    FWD -->|"POST /api/v1/alerts"| API["6. FastAPI Gateway<br/>backend/app/api/v1/alerts.py -> submit_alert()"]
    API -->|"Atomic Redis Dedup + Source Idempotency"| RED["7. Redis & ARQ Queue<br/>tw:idem:es:<doc_id>, tw:dedup:<src>:<dst>:<type>"]
    API -->|"Upsert Alert + Create Investigation"| PG["8. PostgreSQL<br/>alerts, investigations, reports, correlation_findings, action_executions"]
    RED --> WRK["9. ARQ Worker<br/>backend/app/modules/queue/worker.py<br/>run_orchestrator_and_correlate()"]
    WRK --> ORC["10. Multi-Agent Investigation (LangGraph)<br/>Orchestrator -> Web / Network / OS Agents"]
    ORC --> COR["11. Correlator Agent<br/>backend/app/modules/correlation/"]
    COR --> RSP["12. Response Agent & Approvals<br/>Recommendation-only -> action_executions (PENDING_APPROVAL)"]
    WRK -->|"publish_event()"| SSE["13. Redis Pub/Sub SSE<br/>GET /api/v1/events/stream"]
    SSE --> UI["14. React 19 Frontend<br/>Dashboard, Alerts, Investigations, Incidents, Reports, Team"]
```

---

## 2. Component Breakdown

* **Log Collectors & Normalization (ES):** Filebeat on `web-server` and `FS-SRV-01` ships logs to Elasticsearch data streams (`logs-webserver-default`, `logs-debian-default`). Custom ingest pipelines (`logs-webserver-apache-access`, `siem-host-normalization-v1`) normalize fields to ECS.
* **Detection Engine:** 55 Kibana rules (`28` Sigma query rules, `27` Custom query & ES|QL rules) under `rules/sigma/` and `rules/custom/`.
* **Alert Forwarder & Quarantine:** `rules/scripts/alert_forwarder.py` polls `.alerts-security.alerts-default` every `5s`, normalizes via `rules/normalizer/normalizer.py` into `AlertSchema`, tracks `last_ts` / `seen_ids` in `rules/catalog/forwarder_state.json`, logs sent alerts in `forwarder_sent.jsonl`, and quarantines alerts lacking a genuine `source.ip` in `forwarder_quarantine.jsonl`.
* **Ingestion & Deduplication:** `backend/app/modules/queue/ingestion.py` implements:
  * **Source Idempotency:** `tw:idem:es:<kibana_alert_doc_id>` (`_MIN_SOURCE_IDEM_TTL_SECONDS = 3600`).
  * **Burst Deduplication:** `tw:dedup:<source_ip>:<target>:<alert_type>` (`ALERT_DEDUP_TTL_SECONDS = 300`), atomically linking repeated alerts via `linked_alert_ids` and incrementing `duplicate_count` in PostgreSQL.
* **Queue & Worker:** Redis + ARQ (`ARQ_MAX_JOBS=1`, `ARQ_JOB_TIMEOUT_SECONDS=360`) executes `run_orchestrator_and_correlate()`.
* **AI Investigation & Correlation:** LangGraph orchestrator dispatches specialist agents (`Web`, `Network`, `OS`) and feeds into the `Correlator` agent (`backend/app/modules/correlation/`), persisting findings to `correlation_findings` / `incidents`.
* **Response Workflow:** `ResponseAgent` generates recommendations stored in `action_executions` with `approval_status` (`PENDING_APPROVAL`, `APPROVED`, `REJECTED`, `EXECUTED`, `FAILED`, `CANCELLED`). Execution mode is `ssh` in `.env`, requiring human approval via `/api/v1/approvals`.
* **Frontend Dashboard:** React 19 + Vite + Zustand (`frontend/src/pages/`), consuming `/api/v1/*` and live SSE `/api/v1/events/stream`.
