# ThreatWeave — SIEM Detection Engine & Alert Forwarder

This module implements the **hybrid SIEM Detection Engine** (SigmaHQ + Custom ES|QL/Lucene rules), **AlertSchema normalization**, **real-time alert forwarding** to the ThreatWeave Backend, and **read-only raw log retrieval** from centralized Elasticsearch.

> For the full 18-document technical reference (architecture, all 55 rules, deployment, validation, and rollback), see [`docs/README.md`](./docs/README.md).

---

## 1. Directory Layout

```text
rules/
├── README.md                  # Quickstart & integration guide (this file)
├── sigma/
│   ├── upstream/              # Original SigmaHQ YAML rules (19 rules)
│   └── compiled/              # Data-stream-compiled Kibana rules (28 targets)
├── custom/
│   ├── network/               # N-01..N-05 (9 targets, Zeek telemetry)
│   ├── web/                   # W-01..W-07 (7 targets, Apache + ModSecurity)
│   └── host/                  # H-01..H-09 (11 targets, Auditd + Sysmon + SSHD)
├── catalog/
│   ├── detection_catalog.md   # Human-readable catalog of all 55 targets
│   ├── detection_catalog.json # Machine-readable catalog
│   └── all_55_audit.json      # Phase 6 regression & validation audit
├── normalizer/
│   ├── schema.py              # Pydantic AlertSchema contract
│   └── normalizer.py          # Event & aggregate alert normalizer + quarantine
├── scripts/
│   ├── alert_forwarder.py     # Real-time 5s poller -> AlertSchema -> Backend API
│   ├── prepare_phase1_sigma.py
│   ├── prepare_custom_rules.py
│   ├── deploy_kibana_rules.py
│   └── ...
├── tests/                     # Normalizer & schema unit tests
└── docs/                      # Full documentation suite
```

Elasticsearch ingest & pySigma processing pipelines live under [`../configs/elasticsearch/pipelines/`](../configs/elasticsearch/pipelines/).

---

## 2. Monitored Infrastructure & Data Streams

| Server | Tailscale IP | Data Stream | Collected Telemetry |
|---|---|---|---|
| `fs-srv-01` | `100.73.235.62` | `logs-debian-default` | Zeek (`9.0.2`), Auditd, Sysmon, SSHD, Journald/System |
| `web-server` | `100.90.215.105` | `logs-webserver-default` | Zeek (`9.0.2`), Apache2 + DVWA, ModSecurity v2, Auditd, Sysmon, SSHD |
| Central SIEM | `100.109.153.126` | `.alerts-security.alerts-default` | Elasticsearch `9.5.7` (`:9200`) & Kibana `9.5.7` (`:5601`) |

- **Total Deployed Kibana Rules:** **55** (`28` Sigma + `27` Custom)
- **Schedules:** `53` rules run every **`1m`**; `2` Slow Port Scan rules (`N-03`) run every **`5m`**.

---

## 3. Running the Real-Time Alert Forwarder

`scripts/alert_forwarder.py` polls `.alerts-security.alerts-default` every 5 seconds for **new alerts only**, normalizes each hit into `AlertSchema`, quarantines any hit missing a genuine `source.ip` (`MissingSourceIPError`), and `POST`s valid alerts to the ThreatWeave Backend ingestion endpoint (`http://100.119.107.99:8000/api/v1/alerts` by default).

Run from `rules/`:

```powershell
cd rules
python scripts/alert_forwarder.py --interval 5
```

Useful options:
- Configuration defaults are automatically loaded from `../.env` (`SIEM_ALERT_INGEST_URL`, `SIEM_FORWARDER_INTERVAL_SECONDS` — see `../.env.example`)
- `--url http://<host>:<port>/api/v1/alerts` — override the target ingestion URL
- `--once` — run a single poll cycle and exit
- `--interval 5` — polling interval in seconds (default `5.0`)

Runtime outputs (gitignored):
- `catalog/forwarder_state.json` — checkpoint (`last_ts`, `seen_ids`) to avoid re-sending old alerts
- `catalog/forwarder_sent.jsonl` — log of every normalized JSON payload sent and its HTTP response
- `catalog/forwarder_quarantine.jsonl` — alerts quarantined due to missing `source.ip`

> **Windows PowerShell tip:** Disable **QuickEdit Mode** in PowerShell Properties (`Options -> QuickEdit Mode`) so clicking inside the terminal does not pause console output.

---

## 4. Querying Original Raw Logs (For Backend / SOC Team)

Every forwarded `AlertSchema` includes `evidence` containing `data_stream`, `index`, `doc_id`, `timestamp`, and `source.ip`.

Using the scoped **Read-Only Elasticsearch API Key** (`soc-external-logs-readonly`, restricted to `read` + `view_index_metadata` on `logs-debian-default` and `logs-webserver-default`), the Backend can fetch original raw logs over Tailscale (`https://100.109.153.126:9200`):

### Fetch an exact log document by `index` and `doc_id`

```bash
curl -k -H "Authorization: ApiKey <ES_READONLY_API_KEY>" \
  "https://100.109.153.126:9200/<index>/_doc/<doc_id>"
```

### Search logs around an alert by `source.ip` and time range

```python
import requests

ES_URL = "https://100.109.153.126:9200"
HEADERS = {
    "Authorization": "ApiKey <ES_READONLY_API_KEY>",
    "Content-Type": "application/json",
}

query = {
    "size": 20,
    "sort": [{"@timestamp": "desc"}],
    "query": {
        "bool": {
            "filter": [
                {"term": {"source.ip": "192.168.100.128"}},
                {"range": {"@timestamp": {"gte": "now-15m"}}}
            ]
        }
    }
}

resp = requests.post(
    f"{ES_URL}/logs-debian-default,logs-webserver-default/_search",
    headers=HEADERS,
    json=query,
    verify=False,  # or pass path to http_ca.crt
    timeout=10,
)
print(resp.json())
```

---

## 5. Running Unit Tests

From `rules/`:

```powershell
cd rules
python -m pytest -q
```
