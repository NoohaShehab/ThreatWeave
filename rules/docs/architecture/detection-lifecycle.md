# Detection Lifecycle

This document traces an event from collection on a monitored Debian server through ingest normalization, Kibana scheduled rule execution, alert generation, and schema-validated normalization.

---

## End-to-End Sequence

```mermaid
sequenceDiagram
    participant Host as Debian Server (fs-srv-01 / web-server)
    participant FB as Filebeat 9.5.7
    participant ES as Elasticsearch 9.5.7
    participant KIB as Kibana Detection Engine
    participant AL as .alerts-security.alerts-default
    participant AN as Alert Normalizer (Python)

    Host->>FB: Emit Zeek / Apache / ModSecurity / Sysmon / Auditd / SSHD log
    FB->>ES: Ship event to Data Stream (logs-debian-default or logs-webserver-default)
    opt logs-webserver-default Apache Access
        ES->>ES: Run default_pipeline (logs-webserver-apache-access)
    end
    ES->>ES: Run final_pipeline (siem-host-normalization-v1)
    Note right of ES: Populates sysmon.*, auditd.log.*, source.ip, user.name<br/>Preserves original raw message
    ES-->>ES: Index document into active backing index

    loop Every 5m (or 15m for N-03)
        KIB->>ES: Execute scheduled Lucene / ES|QL rule (from: now-6m..31m)
        ES-->>KIB: Return matching documents or aggregated rows
        opt Match / Threshold Met
            KIB->>AL: Write alert with kibana.alert.ancestors & rule metadata
        end
    end

    AN->>AL: Fetch generated alerts (audit_all_55_results.py)
    AN->>AN: Extract source.ip, target, UTC timestamp, evidence refs
    alt Valid source.ip present
        AN->>AN: Build deterministic alert_id & validate AlertSchema
    else Missing source.ip
        AN->>AN: Raise MissingSourceIPError & quarantine
    end
```

---

## Stage Breakdown

### 1. Collection & Ingest Normalization
- **Filebeat 9.5.7** tails Zeek JSON logs, Apache access logs, ModSecurity audit logs, Auditd logs, and journald (`sshd`, `sysmon`, `sudo`).
- On `logs-webserver-default`, `logs-webserver-apache-access` runs first as `default_pipeline` (`grok`, `set`, `set`, `date`).
- On **both** Data Streams, `siem-host-normalization-v1` executes afterward as `index.final_pipeline`, enriching Sysmon XML, raw web-server Auditd KV lines, and SSHD auth lines while leaving Zeek, Apache, ModSecurity, and already-parsed FS Auditd events untouched.

### 2. Scheduled Rule Execution
- **53 targets** execute on a `5m` schedule with `from: now-6m` (or `now-10m` for `W-04`, `now-16m` for `H-02`) to provide a `1m` overlap buffer against ingestion delay.
- **2 targets** (`N-03-debian`, `N-03-webserver` Slow Port Scan) execute on a `15m` schedule with `from: now-31m`.
- Measured Phase 6 detection latency (`rule_exec - original_event`, `n=430` event alerts):
  - **Minimum:** `20.05s`
  - **Maximum:** `323.18s`
  - **Average:** `140.01s`

### 3. Alert Storage & Ancestor Preservation
- Kibana writes triggered alerts to `.alerts-security.alerts-default`.
- Event-based query rules store original event document IDs and indices inside `kibana.alert.ancestors` (`[{"id": ..., "index": ...}]`) and original event timestamps in `kibana.alert.original_time`.
- ES\|QL aggregation rules store grouped metrics (`distinct_ports`, `distinct_targets`, `failed_logins`, `distinct_paths`, `http_ssrf_hits`, `outbound_zeek_hits`, `ssrf_classification`) and aliased fields (`src_ip`, `dst_ip`) directly on the alert document.

### 4. Normalization & Quarantine
- [audit_all_55_results.py](../../scripts/audit_all_55_results.py) reads `.alerts-security.alerts-default` and routes each alert to `normalize_event_detection()` (Lucene/Sigma rules) or `normalize_aggregate_detection()` (ES\|QL rules) in [normalizer.py](../../normalizer/normalizer.py).
- Every output is validated locally against the Pydantic [AlertSchema](../../normalizer/schema.py) mirror without sending alerts to the Backend.
