# Host Normalization Pipeline (`siem-host-normalization-v1`)

## 1. Purpose

Prior inspection showed three telemetry gaps across `logs-debian-default` and `logs-webserver-default`:
1. **Sysmon for Linux** logs arrived as raw XML inside `message` without `sysmon.*`, `process.*`, `file.*`, `source.*`, or `destination.*` fields.
2. **`web-server` Auditd** logs arrived as raw key-value `message` strings without `auditd.log.*` fields (unlike `fs-srv-01`).
3. **SSHD authentication** logs embedded `source.ip`, `user.name`, and `event.outcome` inside `message`.

`siem-host-normalization-v1` ([pipelines/ingest/siem_host_normalization.json](../../pipelines/ingest/siem_host_normalization.json)) extracts structured ECS and host fields at ingest time **while preserving the original raw `message` field**.

---

## 2. Attachment Strategy (`final_pipeline`)

Because `logs-webserver-default` already uses `logs-webserver-apache-access` as `default_pipeline` (and `logs-debian-default` had neither `default_pipeline` nor `final_pipeline`), `siem-host-normalization-v1` is attached as `index.final_pipeline` on **both** index templates and **both** active backing write indices via `scripts/apply_ingest_pipeline.py`:

- **Templates updated:** `logs-debian-template`, `logs-webserver-template` (`created_date_millis`/`modified_date_millis` stripped before `PUT`).
- **Active backing write indices updated:** `.ds-logs-debian-default-2026.12.07-000001`, `.ds-logs-webserver-default-2026.12.10-000001`.
- **Unchanged existing pipeline:** `logs-webserver-apache-access` (`4` processors: `grok`, `set`, `set`, `date`) verified untouched.

---

## 3. Conditional Processors & Normalized Fields

All three Painless processors include `if` predicates and `"ignore_failure": true` so unrelated events (Zeek, Apache access, ModSecurity, already-parsed FS Auditd) are never modified:

| Processor | Predicate | Extracted Fields |
|---|---|---|
| **Sysmon XML Parser** | `ctx.log?.syslog?.appname == 'sysmon'` | `event.code`, `sysmon.event_id`, `event.category`/`type` (`1,3,5,11,23`), `sysmon.image`, `process.executable`, `process.name`, `process.command_line`, `process.parent.*`, `user.name`, `file.path`, `source.ip`, `destination.ip`/`port`, `network.transport` |
| **Auditd KV Fallback** | `ctx.log?.file?.path == '/var/log/audit/audit.log' && ctx.auditd == null` | `auditd.log.record_type`, `sequence`, `exe`, `comm`, `name`, `nametype`, `unit`, `key`, `acct`, `uid`, `euid`, `auid`, `ses`, `pid`, `ppid`, `addr`, `terminal`, `result`, `op`, `syscall` (`59→execve`, `322→execveat`, `257→openat`, etc.) |
| **SSHD Auth Parser** | `ctx.log?.syslog?.appname == 'sshd' \|\| ctx.log?.syslog?.appname == 'sshd-session'` | `event.category: ["authentication"]`, `event.action: "ssh_login"`, `event.outcome` (`failure`/`success`), `user.name`, `source.ip`, `source.port` |

---

## 4. Verification Summary (Live vs Simulated)

| Event Type | Verification Mode | Observed Evidence (Phase 5/6) |
|---|---|---|
| Sysmon EID `1`, `3`, `5` | **Live** (`>= 00:10:26Z`) | EID 1 (`1,187` debian / `1,217` webserver), EID 3 (`288` / `513`), EID 5 (`1,103` / `1,389`) enriched live with `raw_msg=True` |
| Web-server Auditd | **Live** (`>= 00:10:26Z`) | `130` live enriched docs (`type=SERVICE_START`, `raw_msg=True`) |
| SSHD Failed Auth | **Live** (`>= 00:10:26Z`) | `6` live enriched docs per host (`source.ip`, `user.name`, `raw_msg=True`) |
| Sysmon EID `11` | **Simulated** (`_simulate`) | Enriched historical `m4` doc (`sysmon.event_id=11`, `file.path=/tmp/cf8PV7oe`, `raw_msg=True`); `0` live post-attachment |
| SSHD Accepted Auth | **Simulated** (`_simulate`) | Enriched historical `Accepted` doc (`outcome=success`, `user=m_hassan`, `src=192.168.100.1`, `raw_msg=True`); `0` live post-attachment |
| Sysmon EID `23` | **Simulated** (`_simulate` on real doc) | Enriched real historical doc `AaJd_XE0EFclqWG0Ii9r` (`sysmon.event_id=23`, `file.path=/var/www/html/siem_err2_20261210T032642Z.php`, `raw_msg=True`); `0` live post-attachment |
| Zeek / Apache / ModSecurity | **Live** (`>= 00:10:26Z`) | `2,750` Zeek `conn`, `62` Apache access, `62` ModSecurity docs unaffected |

---

## 5. Backups & Rollback

Pre-change JSON backups are stored in `backups/pre_ingest_pipeline/`:
- `logs-debian-template.json`, `logs-webserver-template.json`
- `logs-webserver-apache-access.json`
- `.ds-logs-debian-default-2026.12.07-000001.settings.json`, `.ds-logs-webserver-default-2026.12.10-000001.settings.json`

To roll back without deleting or reindexing historical data:

```bash
python scripts/apply_ingest_pipeline.py --rollback
```
