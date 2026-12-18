# Integration Inventory — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Generated (UTC):** `2026-12-18T00:42:00Z`

| # | Integration Link | Protocol / Mechanism | Config / Code Reference | Current Observed Status |
|---|---|---|---|---|
| 1 | `web-server` / `FS-SRV-01` → Elasticsearch | Filebeat → HTTPS `:9200` | `ES_LOGS_INDICES=logs-debian-default,logs-webserver-default` | **Active** (`591k` + `546k` docs) |
| 2 | Elasticsearch → Kibana Detection Engine | Internal Kibana HTTP `:5601` | `rules/scripts/deploy_kibana_rules.py` | **Active** (`53/55` rules enabled; `N-03-*` disabled) |
| 3 | Kibana Alerts → `alert_forwarder.py` | ES Search `/.alerts-security.alerts-default/_search` every `5s` | `rules/scripts/alert_forwarder.py` | **Active** (PID `25300`, checkpoint `2026-12-16T23:14:40.000Z`) |
| 4 | `alert_forwarder.py` → ThreatWeave Backend | HTTP `POST /api/v1/alerts` (`AlertSchema`) | `.env` `SIEM_ALERT_INGEST_URL` | **BROKEN** (points to unreachable `100.119.107.99:8080`; live backend is `100.123.184.55:8080`) |
| 5 | FastAPI Gateway → Redis + ARQ | `redis://localhost:6379/0` (on app host) | `backend/app/modules/queue/ingestion.py` | **Active on `100.123.184.55`** (verified `/health` & `/api/v1/alerts` auth) |
| 6 | FastAPI / ARQ Worker → PostgreSQL | `asyncpg` (`alerts`, `investigations`, `reports`, `correlation_findings`, `action_executions`) | `CREATE_DB.sql`, `persistence/repository.py` | **Active on `100.123.184.55`** (0 alerts, 0 incidents currently) |
| 7 | AI Agents → Elasticsearch & LLM APIs | ES Read-Only API Key + `tokenharbor.ai/v1` / Groq fallback | `.env` per-agent LLM configs | **Configured** (live test pending Phase 8) |
| 8 | Backend → Frontend Dashboard | REST `/api/v1/*` + SSE `/api/v1/events/stream` | `frontend/src/services/api.ts`, `sse.ts` | **Port `:5173` open on `100.123.184.55`** |
| 9 | Response Agent → Target Hosts | `ACTION_EXECUTION_MODE=ssh` (Human-approved only) | `backend/app/modules/approvals/`, `.env` | **Configured** (must remain recommendation-only during test) |
