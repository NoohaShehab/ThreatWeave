# Deployment Overview

The Detection Engine was deployed incrementally in controlled batches onto **Elasticsearch 9.5.7** and **Kibana 9.5.7**, preserving all pre-existing Data Streams, Filebeat inputs, Zeek sensors, and Kibana dashboards.

---

## 1. Prerequisites: Kibana Encrypted Saved Objects Key

Kibana Security Detection Engine APIs require `xpack.encryptedSavedObjects.encryptionKey` to create and execute detection rules.

- **Configuration Method:** Generated via `D:\Elastic\kibana-9.5.7\bin\kibana-encryption-keys.bat generate -q` and stored **only** in `D:\Elastic\kibana-9.5.7\config\kibana.keystore` (`kibana-keystore.bat add -x -f -s`).
- **Config Preservation:** `D:\Elastic\kibana-9.5.7\config\kibana.yml` was backed up to `kibana.yml.bak.pre_detection` and left unmodified.
- **Security Rule:** The encryption key value is never printed, committed to Git, or written to documentation.

---

## 2. Deployment Workflow

```mermaid
flowchart LR
    S1["1. Prepare Sigma Rules<br/>scripts/prepare_phase1_sigma.py"] --> S2["2. Prepare Custom Rules<br/>scripts/prepare_custom_rules.py"]
    S2 --> S3["3. Deploy Staged Batches<br/>scripts/deploy_kibana_rules.py"]
    S3 --> S4["4. Apply Host Ingest Pipeline<br/>scripts/apply_ingest_pipeline.py"]
    S4 --> S5["5. Audit & Normalize Alerts<br/>scripts/audit_all_55_results.py"]
    S5 --> S6["6. Reconcile Catalog<br/>scripts/update_final_catalog.py"]
```

---

## 3. Staged Batch Manifests

| Batch Name | Contents | Targets | Manifest File |
|---|---|---:|---|
| `batch1_sigma_web_dns` | `SIG-W-01`–`SIG-W-05` + `SIG-N-01`–`SIG-N-04` | 13 | [deployed_batch1_sigma_web_dns.json](../../catalog/deployed_batch1_sigma_web_dns.json) |
| `batch1b_sigma_extra` | `SIG-N-05`–`06`, `SIG-W-06`, `SIG-A-01`–`02`, `SIG-H-01`–`05` | 15 | [deployed_batch1b_sigma_extra.json](../../catalog/deployed_batch1b_sigma_extra.json) |
| `batch2_custom_network` | `N-01`–`N-05` (`-debian`, `-webserver`, `-horizontal`) | 9 | [deployed_batch2_custom_network.json](../../catalog/deployed_batch2_custom_network.json) |
| `batch3_custom_web` | `W-01`–`W-07` | 7 | [deployed_batch3_custom_web.json](../../catalog/deployed_batch3_custom_web.json) |
| `batch4_custom_host` | `H-01`–`H-09` | 11 | [deployed_batch4_custom_host.json](../../catalog/deployed_batch4_custom_host.json) |
| **Total** | **19 Sigma + 21 Custom use cases** | **55** | — |
