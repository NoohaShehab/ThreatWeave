# Sigma Rules Architecture & Conversion

## 1. Upstream Provenance & Kibana Representation

The Detection Engine incorporates **19 upstream SigmaHQ YAML rules** stored verbatim under `rules/sigma/upstream/`, compiled into **28 Data-Stream-specific Kibana detection targets** under `rules/sigma/compiled/`.

> **Important Classification Distinction:** Because Kibana 9.5.7 deploys Sigma-compiled Lucene queries through the query rule API (`rule_type_id: siem.queryRule`, `type: query`, `language: lucene`), Kibana displays **`Custom Query Rule`** in the UI. This is solely the Kibana execution wrapper—every Sigma-derived rule preserves its original Sigma UUID (`ruleId` and `sigma_uuid:<uuid>` tag), `sigma` tag, and **`rule_type="sigma"`** in normalized `AlertSchema` output.

---

## 2. Why One Sigma Rule Produces Multiple Targets

Nine upstream rules (`SIG-N-01`–`SIG-N-06`, `SIG-A-01`, `SIG-A-02`, `SIG-H-05`) apply to **both** `fs-srv-01` (`logs-debian-default`) and `web-server` (`logs-webserver-default`). They are compiled into separate targets per Data Stream because:

1. **Mapping Differences:** `logs-debian-default` maps `event.dataset` and `dns.question.name` as `keyword`, whereas `logs-webserver-default` maps them as `text` + `.keyword` (requiring `event.dataset.keyword` for exact terms).
2. **Independent Sensor Attribution:** Separate rules ensure alerts clearly attribute detections to `fs-srv-01` vs `web-server` without cross-stream field conflicts.
3. **Collection Isolation:** In `scripts/prepare_phase1_sigma.py`, each target conversion instantiates a fresh `SigmaCollection.from_yaml(raw_yaml)` object so `pySigma` in-place pipeline mutations on target 1 never corrupt target 2.

---

## 3. `pySigma` Processing Pipelines (`pipelines/pysigma/`)

| Pipeline File | Target Logsource | Key Field Mappings / Conditions |
|---|---|---|
| `zeek_debian.yml` | `service: dns` / `category: dns` on `logs-debian-default` | `query → dns.question.name`, `answers → dns.resolved_ip`, `rejected → zeek.dns.rejected`, condition `event.dataset: zeek.dns` |
| `zeek_webserver.yml` | `service: dns` / `category: dns` on `logs-webserver-default` | `query → dns.question.name.keyword`, `id.orig_h → source.ip.keyword`, `id.resp_h → destination.ip.keyword`, condition `event.dataset.keyword: zeek.dns` |
| `webserver_ecs.yml` | `category: webserver` on `logs-webserver-default` | `cs-method → http.request.method.keyword`, `cs-uri-query/stem → url.original.keyword`, `sc-status → http.response.status_code`, `cs-user-agent → user_agent.original.keyword`, `c-ip → source.ip.keyword`, condition `log_source.keyword:(apache_access OR modsecurity)` |
| `debian_auditd.yml` | `product: linux`, `service: auditd` on `logs-debian-default` | `type → auditd.log.record_type`, `SYSCALL → auditd.log.syscall`, `exe → auditd.log.exe`, `name → auditd.log.name`, `nametype → auditd.log.nametype`, condition `log.file.path: /var/log/audit/audit.log` |
| `linux_sshd.yml` | `product: linux`, `service: sshd` on both Data Streams | Adds `log.syslog.appname: (sshd OR sshd-session)` |

---

## 4. Upstream Sigma Rule Inventory (19 Rules → 28 Targets)

| Catalog | Upstream File | Sigma UUID | Targets | Validation Status |
|---|---|---|---:|---|
| `SIG-N-01` | `net_dns_external_service_interaction_domains.yml` | `aff715fa-4dd5-497a-8db3-910bea555566` | 2 | Live Positive Validated |
| `SIG-N-02` | `zeek_dns_mining_pools.yml` | `bf74135c-18e8-4a72-a926-0e4f47888c19` | 2 | Live Positive Validated |
| `SIG-N-03` | `zeek_dns_torproxy.yml` | `a8322756-015c-42e7-afb1-436e85ed3ff5` | 2 | Live Positive Validated |
| `SIG-N-04` | `net_dns_wildcard_dns_service.yml` | `139ddcb3-ba90-4407-b0b1-1838131ce8e7` | 2 | Live Positive Validated |
| `SIG-N-05` | `net_dns_susp_telegram_api.yml` | `c64c5175-5189-431b-a55e-6d9882158251` | 2 | Live Positive Validated |
| `SIG-N-06` | `zeek_dns_nkn.yml` | `fa7703d6-0ee8-4949-889c-48c84bc15b6f` | 2 | Live Positive Validated |
| `SIG-W-01` | `web_sql_injection_in_access_logs.yml` | `5513deaf-f49a-46c2-a6c8-3f111b5cb453` | 1 | Live Positive Validated |
| `SIG-W-02` | `web_xss_in_access_logs.yml` | `65354b83-a2ea-4ea6-8414-3ab38be0d409` | 1 | Live Positive Validated |
| `SIG-W-03` | `web_path_traversal_exploitation_attempt.yml` | `7745c2ea-24a5-4290-b680-04359cb84b35` | 1 | Live Positive Validated |
| `SIG-W-04` | `web_susp_useragents.yml` | `19aa4f58-94ca-45ff-bc34-92e533c0994a` | 1 | Live Positive Validated |
| `SIG-W-05` | `web_source_code_enumeration.yml` | `953d460b-f810-420a-97a2-cfca4c98e602` | 1 | Live Positive Validated |
| `SIG-W-06` | `web_ssti_in_access_logs.yml` | `ada3bc4f-f0fd-42b9-ba91-e105e8af7342` | 1 | Live Positive Validated |
| `SIG-A-01` | `lnx_sshd_susp_ssh.yml` | `e76b413a-83d0-4b94-8e4c-85db4a5b8bdc` | 2 | Negative Tested Only |
| `SIG-A-02` | `lnx_sshd_exploit_cve_2018_15473.yml` | `4c9d903d-4939-4094-ade0-3cb748f4d7da` | 2 | Negative Tested Only |
| `SIG-H-01` | `lnx_auditd_create_account.yml` | `759d0d51-bc99-4b5e-9add-8f5b2c8e7512` | 1 | Historical Validated |
| `SIG-H-02` | `lnx_auditd_auditing_config_change.yml` | `977ef627-4539-4875-adf4-ed8f780c4922` | 1 | Negative Tested Only |
| `SIG-H-03` | `lnx_auditd_systemd_service_creation.yml` | `1bac86ba-41aa-4f62-9d6b-405eac99b485` | 1 | Negative Tested Only |
| `SIG-H-04` | `lnx_auditd_ld_so_preload_mod.yml` | `4b3cb710-5e83-4715-8c45-8b2b5b3e5751` | 1 | Negative Tested Only |
| `SIG-H-05` | `lnx_privileged_user_creation.yml` | `0ac15ec3-d24f-4246-aa2a-3077bb1cf90e` | 2 | Negative Tested Only |
