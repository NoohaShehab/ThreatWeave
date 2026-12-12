# Kibana Rule Deployment

Detection rules are compiled/prepared locally and deployed to Kibana's REST API via `scripts/deploy_kibana_rules.py`.

---

## 1. Script Responsibilities

| Script | Purpose |
|---|---|
| `scripts/prepare_phase1_sigma.py` | Copies upstream Sigma YAML, compiles each target cleanly with `pySigma` `LuceneBackend` and Data-Stream pipelines, validates DSL via `POST /<ds>/_validate/query`, and writes `rules/sigma/compiled/*.json`. |
| `scripts/prepare_custom_rules.py` | Generates `rules/custom/{network,web,host}/*.json` and dry-run validates ES\|QL (`POST /_query`) and Lucene (`POST /<ds>/_validate/query`) against live ES 9.5.7. |
| `scripts/deploy_kibana_rules.py` | Reads compiled/custom JSONs for a `--batch`, checks existing rules via `GET /api/detection_engine/rules/_find?per_page=100`, creates (`POST`) or updates (`PUT`) in-place, and writes `catalog/deployed_<batch>.json`. |
| `scripts/verify_kibana_post_restart.py` | Verifies HTTP `200` across `/api/status`, `/api/detection_engine/rules/_find`, `/api/actions/connectors`, `/api/data_views`, and `/api/saved_objects/_find?type=dashboard`. |

---

## 2. Deployment Commands

```bash
# 1. Compile and dry-run validate Sigma rules
python scripts/prepare_phase1_sigma.py

# 2. Generate and dry-run validate Custom rules
python scripts/prepare_custom_rules.py

# 3. Deploy batches (idempotent: POST new rules, PUT updates in-place)
python scripts/deploy_kibana_rules.py --batch batch1_sigma_web_dns
python scripts/deploy_kibana_rules.py --batch batch1b_sigma_extra
python scripts/deploy_kibana_rules.py --batch batch2_custom_network
python scripts/deploy_kibana_rules.py --batch batch3_custom_web
python scripts/deploy_kibana_rules.py --batch batch4_custom_host

# 4. Verify Kibana health & dashboards
python scripts/verify_kibana_post_restart.py
```

---

## 3. `POST` vs `PUT` & Schedule Behavior

- **No-Duplicate Guarantee:** `deploy_kibana_rules.py` indexes existing Kibana rules by `rule_id`. When updating an existing rule, Kibana 9.5.7 rejects payloads containing both `id` and `rule_id`; `deploy_kibana_rules.py` strips `rule_id` and passes the existing UUID `id` on `PUT /api/detection_engine/rules`.
- **Schedules & Look-Back:**
  - Standard rules: `interval: "5m"`, `from: "now-6m"`, `to: "now"`.
  - `W-04`: `interval: "5m"`, `from: "now-10m"`.
  - `H-02`: `interval: "5m"`, `from: "now-16m"`.
  - `N-03`: `interval: "15m"`, `from: "now-31m"`.
- **Data Stream Targeting:** Lucene rules target explicit `index: ["logs-debian-default"]` or `["logs-webserver-default"]` (or both for `H-03`–`H-09`). ES\|QL rules embed `FROM <data_stream>` directly in the query.
