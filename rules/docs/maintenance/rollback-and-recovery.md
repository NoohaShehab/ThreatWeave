# Rollback and Recovery

All infrastructure changes in this project were designed to be non-destructive and reversible without deleting or reindexing historical Elasticsearch data.

---

## 1. Host Ingest Pipeline Rollback (`siem-host-normalization-v1`)

Pre-change JSON backups were captured in `backups/pre_ingest_pipeline/` before applying `siem-host-normalization-v1`:
- `logs-debian-template.json`
- `logs-webserver-template.json`
- `logs-webserver-apache-access.json`
- `.ds-logs-debian-default-2026.12.07-000001.settings.json`
- `.ds-logs-webserver-default-2026.12.10-000001.settings.json`

To remove `siem-host-normalization-v1` immediately and restore the original index templates:

```bash
python scripts/apply_ingest_pipeline.py --rollback
```

What `--rollback` does:
1. Sets `"index.final_pipeline": null` on `.ds-logs-debian-default-2026.12.07-000001` and `.ds-logs-webserver-default-2026.12.10-000001`.
2. Restores `logs-debian-template` and `logs-webserver-template` from `backups/pre_ingest_pipeline/` (stripping read-only `created_date_millis`/`modified_date_millis` before `PUT`).
3. Leaves `logs-webserver-apache-access` and all historical documents intact.

---

## 2. Kibana Configuration Backup

- Original `kibana.yml` backup: `D:\Elastic\kibana-9.5.7\config\kibana.yml.bak.pre_detection`.
- Encrypted saved objects key lives solely inside `D:\Elastic\kibana-9.5.7\config\kibana.keystore`. Do **not** delete `kibana.keystore` without backing it up, as Kibana Detection Engine rules depend on it to decrypt saved rule metadata.

---

## 3. Detection Rule Recovery

If any Kibana detection rule is accidentally modified or disabled, re-apply the exact version-controlled definitions idempotently:

```bash
python scripts/deploy_kibana_rules.py --batch batch1_sigma_web_dns
python scripts/deploy_kibana_rules.py --batch batch1b_sigma_extra
python scripts/deploy_kibana_rules.py --batch batch2_custom_network
python scripts/deploy_kibana_rules.py --batch batch3_custom_web
python scripts/deploy_kibana_rules.py --batch batch4_custom_host
python scripts/verify_kibana_post_restart.py
```
