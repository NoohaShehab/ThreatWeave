# Hybrid SIEM Detection Engine — Technical Documentation

This documentation covers the architecture, deployment, host ingest normalization, alert normalization contract, validation results, and complete 55-target rule reference for the `siem-detection-engine` project.

> **Scope Note:** Detection queries execute inside **Elasticsearch 9.5.7** and **Kibana 9.5.7 Security Detection Engine**. Python scripts in this repository handle offline Sigma compilation, query dry-run validation, Kibana API deployment, auditing, controlled lab testing, and alert normalization into the Backend Pydantic contract.

---

## System Snapshot (Phase 6 Verified State)

| Metric | Verified Value | Authoritative Source |
|---|---:|---|
| Total deployed targets | **55** (`28` Sigma + `27` Custom) | [detection_catalog.json](../catalog/detection_catalog.json) |
| Upstream Sigma rules / Custom use cases | `19` Sigma YAML / `21` Custom use cases | `rules/sigma/upstream/`, `rules/custom/` |
| Kibana rule status | **55 / 55** enabled, `status=succeeded`, `0` duplicates | [all_55_audit.json](../catalog/all_55_audit.json) |
| Live Positive Validated targets | **34** (`18` Sigma + `16` Custom) | [detection_catalog.md](../catalog/detection_catalog.md) |
| Historical Validated targets | **5** (`SIG-H-01`, `H-02` x2, `H-04`, `H-05`) | [detection_catalog.md](../catalog/detection_catalog.md) |
| Negative Tested Only targets | **16** (`14` Auth/Host + `2` `N-05` targets) | [detection_catalog.md](../catalog/detection_catalog.md) |
| Total alerts in `.alerts-security.alerts-default` | **580** (`568` Pydantic PASS, `12` historical quarantines, `0` errors) | [all_55_audit.json](../catalog/all_55_audit.json) |
| Normalizer unit tests (`test_normalizer.py`) | **4 / 4** passed | [test_normalizer.py](../normalizer/test_normalizer.py) |
| Host ingest pipeline | `siem-host-normalization-v1` (`final_pipeline`) | [siem_host_normalization.json](../pipelines/ingest/siem_host_normalization.json) |

---

## Table of Contents

### 1. Architecture & Normalization
- [Detection Engine Architecture](architecture/detection-engine-architecture.md) — Component design, Elasticsearch/Kibana vs Python separation, Data Stream mappings, pySigma conversion, and rule artifact stages.
- [Detection Lifecycle](architecture/detection-lifecycle.md) — End-to-end event ingestion, scheduled rule execution, alert generation, and evidence preservation.
- [Alert Normalization & Schema Contract](architecture/alert-normalization.md) — `AlertSchema` Pydantic contract, `alert_id` deduplication, `source.ip` extraction, and `MissingSourceIPError` quarantine.

### 2. Detection Rules Reference (All 55 Targets)
- [Detection Rules Catalog (55 Targets)](rules/detection-rules-catalog.md) — Complete master coverage matrix for all 28 Sigma and 27 Custom targets.
- [Sigma Rules](rules/sigma-rules.md) — Upstream SigmaHQ provenance, UUID preservation, pySigma pipelines, and Kibana `Custom Query Rule` distinction.
- [Custom Rules Overview](rules/custom-rules.md) — Design of the 27 custom ES\|QL and Lucene targets across 21 use cases.
- [Network Detection Rules (`SIG-N-*`, `N-01`–`N-05`)](rules/network-rules.md) — Full per-target documentation, queries, and validation evidence for all 21 network targets.
- [Web Application Detection Rules (`SIG-W-*`, `W-01`–`W-07`)](rules/web-rules.md) — Full per-target documentation, ModSecurity/Apache queries, and `W-04` SSRF correlation.
- [Host & Authentication Detection Rules (`SIG-A-*`, `SIG-H-*`, `H-01`–`H-09`)](rules/host-rules.md) — Full per-target documentation for all 21 host/SSH/Auditd/Sysmon targets.

### 3. Deployment & Ingest Operations
- [Deployment Overview](deployment/deployment-overview.md) — Staged batch strategy, prerequisites, keystore encryption key setup, and manifest tracking.
- [Kibana Rule Deployment](deployment/kibana-rule-deployment.md) — API deployment via `deploy_kibana_rules.py`, `PUT` vs `POST` semantics, schedules, and verification.
- [Host Normalization Pipeline (`siem-host-normalization-v1`)](deployment/host-normalization-pipeline.md) — `final_pipeline` attachment on templates and active backing indices, field extraction, and live vs simulated checks.

### 4. Validation & Limitations
- [Validation Strategy](validation/validation-strategy.md) — Positive, negative, regression, historical replay, and pipeline simulation methodology.
- [Phase 6 Final Results](validation/phase-6-final-results.md) — Reconciled Phase 6 metrics, `W-04` SSRF hardening, `N-05` telemetry analysis, and latency statistics.
- [Known Limitations](validation/known-limitations.md) — Unvalidated host targets, lab service diversity, SSRF correlation scope, and telemetry boundaries.

### 5. Maintenance & Recovery
- [Troubleshooting Guide](maintenance/troubleshooting.md) — Diagnosing Kibana API errors, mapping mismatches, missing `source.ip`, and ingest issues.
- [Rollback and Recovery](maintenance/rollback-and-recovery.md) — Non-destructive ingest pipeline rollback, template restoration, and rule recovery.
