# Troubleshooting Guide

Use the existing read-only diagnostic scripts before modifying any rules or pipelines. Never print or commit credentials, API keys, passwords, or `kibana.keystore` values.

---

## 1. Kibana Detection Engine API Returns `500` / Encryption Key Error
- **Symptom:** `/api/detection_engine/rules/_find` fails after a Kibana restart.
- **Check:** Run `python scripts/verify_kibana_post_restart.py` and confirm `xpack.encryptedSavedObjects.encryptionKey` exists in `D:\Elastic\kibana-9.5.7\config\kibana.keystore`.

## 2. `PUT /api/detection_engine/rules` Conflict (`both "id" and "rule_id" cannot exist`)
- **Cause:** Kibana 9.5.7 rejects `PUT` updates containing both `id` and `rule_id`.
- **Resolution:** Always deploy via `python scripts/deploy_kibana_rules.py --batch <batch_name>`, which omits `rule_id` and passes the existing `id` during `PUT`.

## 3. Rule Status Not Succeeding or Query Syntax Error
- **Check:** Inspect `execution_summary.last_execution` via `python scripts/audit_all_55_results.py`.
- **Dry-Run:** Re-run `python scripts/prepare_phase1_sigma.py` (Sigma Lucene) or `python scripts/prepare_custom_rules.py` (ES\|QL/Lucene) to test queries directly against Elasticsearch `_validate/query` and `/_query`.

## 4. Duplicate Rules in Kibana
- **Check:** Compare `total` from `GET /api/detection_engine/rules/_find?per_page=100` against `55`.
- **Prevention:** `deploy_kibana_rules.py` matches by `rule_id` and updates existing rules in-place instead of calling `POST`.

## 5. Wildcard Queries Returning `0` Hits on `logs-webserver-default`
- **Cause:** `logs-webserver-default` maps `url.original`, `user_agent.original`, `dns.question.name`, `source.ip`, and `event.dataset` as `text` + `.keyword`. Wildcards with `/` or `.` fail on analyzed `text` fields.
- **Verification:** Confirm `webserver_ecs.yml` and `zeek_webserver.yml` map to `.keyword` subfields and `prepare_phase1_sigma.py` creates a fresh `SigmaCollection.from_yaml()` per target.

## 6. Alerts Quarantined (`MissingSourceIPError`)
- **Cause 1 (Expected Guardrail):** Local host/Auditd events or aggregate rules without an originating IP are intentionally quarantined rather than fabricating `source.ip`.
- **Cause 2 (ES\|QL `.keyword` Drop):** Kibana `siem.esqlRule` drops `.keyword`-suffixed fields when writing to `.alerts-security.alerts-default`. Use `| EVAL src_ip = source.ip.keyword | STATS ... BY src_ip` in ES\|QL rules.

## 7. Host Normalization Fields Missing on New Events
- **Check:** Verify `index.final_pipeline` on `.ds-logs-debian-default-2026.12.07-000001` and `.ds-logs-webserver-default-2026.12.10-000001` is `siem-host-normalization-v1`, and test sample docs with `POST /_ingest/pipeline/siem-host-normalization-v1/_simulate`.

## 8. Alert Generation Delays
- **Context:** Standard rules run on a `5m` schedule (`N-03` runs every `15m`) plus Filebeat flush latency; observed end-to-end latency ranges from `20.05s` to `323.18s`. Wait at least one full rule interval after test traffic before auditing `.alerts-security.alerts-default`.
