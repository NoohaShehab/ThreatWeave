# Detection Engine Architecture

## 1. Architectural Overview

The `siem-detection-engine` implements a hybrid detection pipeline combining **upstream SigmaHQ rules** (compiled via `pySigma`) with **custom behavioral rules** (written in ES\|QL and Lucene).

A critical architectural boundary separates **runtime detection** from **offline/control-plane tooling**:

- **Runtime Detection Engine (Elasticsearch 9.5.7 & Kibana 9.5.7):** All detection queries, aggregations, look-back windows, schedules, and alert indexing into `.alerts-security.alerts-default` execute natively inside Elasticsearch and Kibana Security Detection Engine.
- **Control-Plane & Normalization Tooling (Python):** Python scripts in `scripts/` and `normalizer/` are responsible **only** for rule preparation, `pySigma` compilation, Elasticsearch syntax dry-runs, Kibana REST API deployment, audit collection, controlled lab test generation, and normalizing generated alerts into the Backend `AlertSchema`. Python is **not** the runtime detection engine.

```mermaid
flowchart TB
    subgraph Sources["Monitored Debian 13 Servers"]
        FS["fs-srv-01 (100.73.235.62)<br/>Zeek, Auditd, Sysmon, SSHD, Journald"]
        WEB["web-server (100.90.215.105)<br/>Zeek, Apache2/DVWA, ModSecurity, Auditd, Sysmon, SSHD"]
    end

    subgraph ES["Elasticsearch 9.5.7"]
        AP["logs-webserver-apache-access<br/>(default_pipeline)"]
        HN["siem-host-normalization-v1<br/>(final_pipeline)"]
        DS1["logs-debian-default"]
        DS2["logs-webserver-default"]
    end

    subgraph KIB["Kibana 9.5.7 Detection Engine (Runtime)"]
        KR["55 Scheduled Detection Rules<br/>(28 Sigma Lucene + 27 Custom ES|QL/Lucene)"]
        AL[".alerts-security.alerts-default"]
    end

    subgraph PY["siem-detection-engine Python Tooling"]
        SIG["SigmaHQ YAML + pySigma Pipelines"]
        CST["Custom ES|QL & Lucene Definitions"]
        DEP["deploy_kibana_rules.py"]
        AUD["audit_all_55_results.py"]
        NORM["Alert Normalizer (normalizer.py)"]
        SCHEMA["Pydantic AlertSchema Mirror"]
        QUAR["Quarantine (MissingSourceIPError)"]
    end

    FS -->|Filebeat 9.5.7| HN --> DS1
    WEB -->|Filebeat 9.5.7| AP --> HN --> DS2
    SIG -->|compile| DEP
    CST --> DEP
    DEP -->|REST API| KR
    DS1 --> KR
    DS2 --> KR
    KR --> AL
    AL --> AUD --> NORM
    NORM -->|valid source.ip| SCHEMA
    NORM -->|missing source.ip| QUAR
```

---

## 2. Target Telemetry & Data Stream Mapping Differences

The SIEM ingests logs into two existing Data Streams with distinct field mappings:

| Property | `logs-debian-default` (`fs-srv-01`) | `logs-webserver-default` (`web-server`) |
|---|---|---|
| Kibana Data View | `Debian Logs` (`210074ff-fcf1-47a8-a9b3-c106456ee592`) | `Web Server Logs` (`710815a2-cbe4-4997-921c-991af3b3c3a3`) |
| Active Backing Index | `.ds-logs-debian-default-2026.12.07-000001` | `.ds-logs-webserver-default-2026.12.10-000001` |
| `default_pipeline` | `None` | `logs-webserver-apache-access` |
| `final_pipeline` | `siem-host-normalization-v1` | `siem-host-normalization-v1` |
| `source.ip` / `destination.ip` mapping | `ip` | `text` + `.keyword` |
| `dns.question.name` mapping | `keyword` | `text` + `.keyword` |
| `event.dataset` mapping | `keyword` | `text` + `.keyword` |
| `url.original` / `user_agent.original` | N/A | `text` + `.keyword` |

Because `logs-webserver-default` dynamically maps several ECS string fields as `text` with `.keyword` subfields, wildcard queries containing slashes or dots (such as `*../../../etc/*`, `*sqlmap/*`, or `*.nip.io`) fail when run against analyzed `text` fields and must target `.keyword` subfields. Data-Stream-specific `pySigma` pipelines (`pipelines/pysigma/*.yml`) and Data-Stream-specific ES\|QL queries handle these differences without altering existing Data Stream mappings.

---

## 3. Five-Stage Separation of Detection Artifacts

To preserve upstream Sigma provenance while operating cleanly within Kibana 9.5.7 APIs, each detection artifact goes through distinct, traceable stages:

1. **Original Sigma Source Rule (`rules/sigma/upstream/*.yml`):** Unmodified upstream YAML copied from `SigmaHQ/sigma`, retaining original `id` (UUID), `title`, `description`, `author`, `references`, `tags` (MITRE ATT&CK), `falsepositives`, and `level`.
2. **Compiled Sigma Query (`rules/sigma/compiled/*.json`):** Output of `scripts/prepare_phase1_sigma.py` using `pySigma` (`LuceneBackend`) and one of five Data-Stream pipelines (`zeek_debian.yml`, `zeek_webserver.yml`, `webserver_ecs.yml`, `debian_auditd.yml`, `linux_sshd.yml`). One upstream rule targeting both servers produces two Data-Stream-specific compiled targets.
3. **Custom Detection Query (`rules/custom/{network,web,host}/*.json`):** Output of `scripts/prepare_custom_rules.py` for behavioral detections (port scans, brute force, directory enumeration, ModSecurity body inspection, SSRF correlation, host persistence/privesc) expressed in ES\|QL (`type: esql`) or Lucene (`type: query`).
4. **Kibana Detection Rule (Kibana Saved Object / Rule API):** Deployed via `scripts/deploy_kibana_rules.py` to `/api/detection_engine/rules`.
   - Sigma-derived Lucene rules are deployed via Kibana's query rule API and therefore display **`Custom Query Rule`** in the Kibana UI. This is purely a Kibana rule-type representation and **does not** make them custom rules; their Sigma UUID, `sigma` tag, and `rule_type="sigma"` classification are preserved.
   - Custom threshold/correlation rules use Kibana's **`ES|QL Rule`** (`type: esql`) or **`Custom Query Rule`** (`type: query`).
5. **Normalized Alert (`catalog/all_55_audit.json`):** Output of `normalizer/normalizer.py` converting raw `.alerts-security.alerts-default` documents into Pydantic `AlertSchema` records (`rule_type="sigma"` or `rule_type="custom"`), or quarantining them via `MissingSourceIPError` when no genuine `source.ip` exists.

---

## 4. Repository Component Map

| Path | Responsibility |
|---|---|
| `rules/sigma/upstream/` | 19 unmodified upstream SigmaHQ YAML rules |
| `rules/sigma/compiled/` | 28 compiled Sigma target JSON payloads + ES DSL |
| `rules/custom/{network,web,host}/` | 27 custom rule JSON definitions (9 Network, 7 Web, 11 Host) |
| `pipelines/pysigma/` | 5 `pySigma` processing pipelines for ECS/Auditd/SSHD/Zeek mapping |
| `pipelines/ingest/` | `siem_host_normalization.json` (`siem-host-normalization-v1`) |
| `backups/pre_ingest_pipeline/` | Pre-change JSON backups of templates, pipelines, and index settings |
| `scripts/` | Compilation, validation, Kibana deployment, audit, and pipeline lifecycle scripts |
| `normalizer/` | `schema.py` (mirror), `normalizer.py`, and `test_normalizer.py` |
| `catalog/` | Authoritative manifests (`detection_catalog.json`, `detection_catalog.md`, `all_55_audit.json`, `deployed_*.json`) |
