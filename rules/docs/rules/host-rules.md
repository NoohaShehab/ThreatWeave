# Host and Authentication Detection Rules (21 Targets)

This page documents all **21 Host & Authentication detection targets**: **10 Sigma-derived targets** (`SIG-A-01`, `SIG-A-02`, `SIG-H-01`–`SIG-H-05`) and **11 Custom targets** (`H-01`–`H-09`).

---

## Part A: Sigma SSHD & Auditd Rules (`SIG-A-*`, `SIG-H-*`, 10 Targets)

### 1. `SIG-A-01` — Suspicious OpenSSH Daemon Error
- **Original Sigma UUID:** `e76b413a-83d0-4b94-8e4c-85db4a5b8bdc` (`lnx_sshd_susp_ssh.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule` | **Severity / Risk / ATT&CK:** `medium` / `47` / `T1190` | **Schedule:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts |
|---|---|---|---|---|---:|
| `fs-srv-01` | `sig-a-01-fs-srv-01-e76b413a` | `d0dd9e4b-f438-4cc7-ad64-d9036116c021` | `logs-debian-default` | Negative Tested Only | 0 |
| `web-server` | `sig-a-01-web-server-e76b413a` | `d714f8be-1cc7-42bc-9dd6-0898df525c0f` | `logs-webserver-default` | Negative Tested Only | 0 |

**Technical Explanation:** Monitors `sshd`/`sshd-session` journald logs for fatal protocol/crypto errors (`error in libcrypto`, `Corrupted MAC on input`, `bad client public DH value`, etc.) indicative of SSH exploit attempts. Routine SSH auth produced `0` false positives; positive exploitation was not safely triggered.

```lucene
(log.syslog.appname:(sshd OR sshd\-session)) AND ((log.syslog.appname:(sshd OR sshd\-session)) AND (*unexpected\ internal\ error* OR *unknown\ or\ unsupported\ key\ type* OR *invalid\ certificate\ signing\ key* OR *invalid\ elliptic\ curve\ value* OR *incorrect\ signature* OR *error\ in\ libcrypto* OR *unexpected\ bytes\ remain\ after\ decoding* OR *fatal\:\ buffer_get_string\:\ bad\ string* OR *Local\:\ crc32\ compensation\ attack* OR *bad\ client\ public\ DH\ value* OR *Corrupted\ MAC\ on\ input*))
```

---

### 2. `SIG-A-02` — SSHD Error Message CVE-2018-15473
- **Original Sigma UUID:** `4c9d903d-4939-4094-ade0-3cb748f4d7da` (`lnx_sshd_exploit_cve_2018_15473.yml`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1589` | **Schedule:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts |
|---|---|---|---|---|---:|
| `fs-srv-01` | `sig-a-02-fs-srv-01-4c9d903d` | `e4fe02bd-1dd6-4d5c-9073-4362d267c5b7` | `logs-debian-default` | Negative Tested Only | 0 |
| `web-server` | `sig-a-02-web-server-4c9d903d` | `35662c99-23d1-4499-a064-c217288a11f2` | `logs-webserver-default` | Negative Tested Only | 0 |

**Technical Explanation:** Detects the exact `buffer_get_ret` preauth error string emitted by OpenSSH username enumeration exploits targeting CVE-2018-15473. `0` false positives on normal SSH traffic; positive exploit not executed.

```lucene
(log.syslog.appname:(sshd OR sshd\-session)) AND ((log.syslog.appname:(sshd OR sshd\-session)) AND *error\:\ buffer_get_ret\:\ trying\ to\ get\ more\ bytes\ 1907\ than\ in\ buffer\ 308\ \[preauth\]*)
```

---

### 3. `SIG-H-01` — Creation Of An User Account
- **Internal ID / Kibana ID:** `sig-h-01-fs-srv-01-759d0d51` / `ead44eb2-bef3-4874-8154-fc0bd0b37dfa` (`logs-debian-default`)
- **Sigma UUID / Source:** `759d0d51-bc99-4b5e-9add-8f5b2c8e7512` (`lnx_auditd_create_account.yml`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1136` | **Validation / Alerts:** `Historical Validated` (3 historical ES hits; 0 live post-deployment)
- **Explanation:** Detects `auditd.log.record_type:ADD_USER` or `SYSCALL` with `auditd.log.exe:*/useradd` in `/var/log/audit/audit.log`. **Limitation:** Does not carry a `source.ip` field (quarantined if fired without network context).

```lucene
log.file.path:\/var\/log\/audit\/audit.log AND (log.file.path:\/var\/log\/audit\/audit.log AND ((auditd.log.record_type:SYSCALL AND auditd.log.exe:*\/useradd) OR auditd.log.record_type:ADD_USER))
```

---

### 4. `SIG-H-02` — Auditing Configuration Changes on Linux Host
- **Internal ID / Kibana ID:** `sig-h-02-fs-srv-01-977ef627` / `d5c71f8f-e6f9-4a79-ab8f-b51caab866e5` (`logs-debian-default`)
- **Sigma UUID / Source:** `977ef627-4539-4875-adf4-ed8f780c4922` (`lnx_auditd_auditing_config_change.yml`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1685` | **Validation / Alerts:** `Negative Tested Only` / `0`
- **Explanation:** Detects Auditd `PATH` events touching `/etc/audit/*`, `/etc/libaudit.conf`, or `/etc/audisp/*`. Not positively triggered to avoid altering production auditd rules.

```lucene
log.file.path:\/var\/log\/audit\/audit.log AND (log.file.path:\/var\/log\/audit\/audit.log AND (auditd.log.record_type:PATH AND (auditd.log.name:(\/etc\/audit\/* OR \/etc\/libaudit.conf OR \/etc\/audisp\/*))))
```

---

### 5. `SIG-H-03` — Systemd Service Creation
- **Internal ID / Kibana ID:** `sig-h-03-fs-srv-01-1bac86ba` / `e85213a2-8294-4fba-87fa-665ffb6a79b6` (`logs-debian-default`)
- **Sigma UUID / Source:** `1bac86ba-41aa-4f62-9d6b-405eac99b485` (`lnx_auditd_systemd_service_creation.yml`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1543` | **Validation / Alerts:** `Negative Tested Only` / `0`
- **Explanation:** Detects Auditd `PATH` `CREATE` events under `/usr/lib/systemd/system/*`, `/etc/systemd/system/*`, or `*/.config/systemd/user/*`.

```lucene
log.file.path:\/var\/log\/audit\/audit.log AND (log.file.path:\/var\/log\/audit\/audit.log AND ((auditd.log.record_type:PATH AND auditd.log.nametype:CREATE) AND ((auditd.log.name:(\/usr\/lib\/systemd\/system\/* OR \/etc\/systemd\/system\/*)) OR auditd.log.name:*\/.config\/systemd\/user\/*)))
```

---

### 6. `SIG-H-04` — Modification of `ld.so.preload`
- **Internal ID / Kibana ID:** `sig-h-04-fs-srv-01-4b3cb710` / `5ba227bb-db0c-4aa8-b3a1-6577d64ff41e` (`logs-debian-default`)
- **Sigma UUID / Source:** `4b3cb710-5e83-4715-8c45-8b2b5b3e5751` (`lnx_auditd_ld_so_preload_mod.yml`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1574` | **Validation / Alerts:** `Negative Tested Only` / `0`
- **Explanation:** Detects Auditd `PATH` access/modification targeting `/etc/ld.so.preload` (shared library hijacking). Not positively triggered to avoid risking host stability.

```lucene
log.file.path:\/var\/log\/audit\/audit.log AND (log.file.path:\/var\/log\/audit\/audit.log AND (auditd.log.record_type:PATH AND auditd.log.name:\/etc\/ld.so.preload))
```

---

### 7. `SIG-H-05` — Privileged User Has Been Created
- **Original Sigma UUID:** `0ac15ec3-d24f-4246-aa2a-3077bb1cf90e` (`lnx_privileged_user_creation.yml`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1136`, `T1098` | **Schedule:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts |
|---|---|---|---|---|---:|
| `fs-srv-01` | `sig-h-05-fs-srv-01-0ac15ec3` | `f6b362ba-f992-46ea-b28d-2d454b2f0ec4` | `logs-debian-default` | Negative Tested Only | 0 |
| `web-server` | `sig-h-05-web-server-0ac15ec3` | `78eb48f0-7fc9-4f33-b748-e9eae71dda1c` | `logs-webserver-default` | Negative Tested Only | 0 |

**Technical Explanation:** Matches `*new user*` combined with `GID=0,`, `UID=0,`, `GID=10,`, or `GID=27,` (`sudo`/`wheel`). No privileged user was created during testing.

```lucene
*new\ user* AND (*GID\=0,* OR *UID\=0,* OR *GID\=10,* OR *GID\=27,*)
```

---

## Part B: Custom Host Rules (`H-01` – `H-09`, 11 Targets)

### 8. `H-01` — SSH Brute Force (`H-01-debian`, `H-01-webserver`)
- **Rule Type / Kibana Type:** `Custom` / `ES|QL Rule` | **Severity / Risk / ATT&CK:** `high` / `73` / `T1110` | **Schedule:** `5m` / `now-6m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts | Normalizer / Pydantic |
|---|---|---|---|---|---:|---|
| `fs-srv-01` | `H-01-debian` | `e412fc28-44aa-45d6-b3fd-954338357a3b` | `logs-debian-default` | Live Positive Validated | 3 | Pydantic PASS (3/3) |
| `web-server` | `H-01-webserver` | `82fde35b-405c-4c05-bb93-b1a2ee088a52` | `logs-webserver-default` | Live Positive Validated | 3 | Pydantic PASS (3/3) |

**Technical Explanation:** Uses ES\|QL `GROK` on `sshd`/`sshd-session` `message` to extract `auth_user` and `src_ip` from `Failed password` or `Invalid user` lines, alerting when `failed_attempts >= 5` in `6m`. Validated live using 6 `BatchMode=yes` invalid-user SSH probes per server (`3` alerts each, `3/3` Pydantic PASS).

```sql
-- H-01-debian
FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log.syslog.appname IN ("sshd", "sshd-session") | GROK message "(?:Failed password for (?:invalid user )?%{USERNAME:auth_user}|Invalid user %{USERNAME:auth_user}) from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | STATS failed_attempts = COUNT(*), distinct_users = COUNT_DISTINCT(auth_user) BY src_ip, host.name | WHERE failed_attempts >= 5

-- H-01-webserver
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log.syslog.appname.keyword IN ("sshd", "sshd-session") | GROK message "(?:Failed password for (?:invalid user )?%{USERNAME:auth_user}|Invalid user %{USERNAME:auth_user}) from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | STATS failed_attempts = COUNT(*), distinct_users = COUNT_DISTINCT(auth_user) BY src_ip, host.name | WHERE failed_attempts >= 5
```

---

### 9. `H-02` — Successful SSH Login After Multiple Failures (`H-02-debian`, `H-02-webserver`)
- **Rule Type / Kibana Type:** `Custom` / `ES|QL Rule` | **Severity / Risk / ATT&CK:** `high` / `73` / `T1110` | **Schedule:** `5m` / `now-16m`

| Target | Internal ID | Kibana Rule ID | Data Stream | Validation Status | Alerts |
|---|---|---|---|---|---:|
| `fs-srv-01` | `H-02-debian` | `ad14dba1-1cca-40ce-b27c-2aaa87fc2468` | `logs-debian-default` | Historical Validated | 0 |
| `web-server` | `H-02-webserver` | `0e181bf1-e023-474a-8918-84a873c8585b` | `logs-webserver-default` | Historical Validated | 0 |

**Technical Explanation:** Correlates `>=3` SSH failures followed chronologically (`last_success > first_fail`) by an `Accepted password`/`publickey` login from the same `src_ip` within `16m`. Validated via 7-day historical ES\|QL replay (`1` matching pair per host); not triggered live to avoid embedding SSH passwords in automation.

```sql
FROM logs-debian-default | WHERE @timestamp >= NOW() - 16 minutes | WHERE log.syslog.appname IN ("sshd", "sshd-session") | GROK message "(?:(?<fail_flag>Failed password for (?:invalid user )?|Invalid user )|(?<ok_flag>Accepted (?:password|publickey) for ))%{USERNAME:auth_user} from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | EVAL is_fail = CASE(fail_flag IS NOT NULL, 1, 0), is_ok = CASE(ok_flag IS NOT NULL, 1, 0), fail_ts = CASE(fail_flag IS NOT NULL, @timestamp, null), ok_ts = CASE(ok_flag IS NOT NULL, @timestamp, null) | STATS fails = SUM(is_fail), successes = SUM(is_ok), first_fail = MIN(fail_ts), last_success = MAX(ok_ts) BY src_ip, host.name | WHERE fails >= 3 AND successes >= 1 AND last_success > first_fail
```
*(Web-server variant `H-02-webserver` queries `FROM logs-webserver-default` with `log.syslog.appname.keyword`.)*

---

### 10. `H-03` through `H-09` — Cross-Host Behavioral Rules (7 Targets)

All 7 rules (`Custom Query Rule`, `5m` / `now-6m`) target both `logs-debian-default` and `logs-webserver-default`. **Limitation:** Pure local Auditd/Sysmon/sudo events without an originating remote IP lack `source.ip` and would be quarantined by `AlertSchema` unless correlated with an active session IP.

| Catalog | Kibana ID | Severity / Risk | ATT&CK | Validation Status | Summary & Query |
|---|---|---|---|---|---|
| `H-03` | `f222a3b4-e7e4-49ca-a55d-f9b260ae6e4a` | high / 73 | T1548 | Negative Tested Only | High-risk `sudo` shells (`sudo su`, `sudo -i`, `/bin/bash`), `visudo`/`sudoers`/`/etc/shadow` edits, or sudo auth failures. |
| `H-04` | `eeb01afb-4e68-4698-ad98-06f249c53663` | high / 73 | T1136 | Historical Validated (`3` hits on debian) | Cross-host user creation via `auditd.log.record_type:ADD_USER`, raw `audit.log` `useradd`/`adduser`, or `new user` syslog. |
| `H-05` | `cb0054e9-2415-4c4b-8170-cc5324092b3e` | high / 73 | T1548 | Historical Validated (`2` hits on debian) | `auditd.log.key:suid_privesc_exec`, `su` root sessions, or Sysmon EID 1 `chmod u+s`/`chmod 47*`/`setcap`. |
| `H-06` | `fa4fe90f-c959-4af2-9939-0e0a99ca3411` | high / 73 | T1059 | Negative Tested Only | Sysmon EID 1 execution from `/tmp/`, `/dev/shm/`, `/var/www/`, reverse shells (`/dev/tcp/`, `nc -e`, `bash -i`), or Auditd `euid:33` (`www-data`). |
| `H-07` | `3bb64c43-b77a-437a-a3ca-ef9148771de4` | high / 73 | T1543 | Negative Tested Only | Persistence creation/modification in `/etc/systemd/system/*`, `/etc/cron*`, `/var/spool/cron/*`, `/etc/ld.so.preload`, or `*authorized_keys*`. |
| `H-08` | `265ba744-5851-42cc-a00b-ff367177991f` | high / 73 | T1548 | Negative Tested Only | Non-standard access/modification to `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers*`, or `/etc/ssh/sshd_config`. |
| `H-09` | `accf8ccc-374a-4b80-94a0-91106118682b` | medium / 47 | T1562 | Negative Tested Only | `CREATE`/`DELETE` on `/etc/apache2/*`, `/etc/audit/*`, `/etc/filebeat/*`, `/etc/ssh/sshd_config*`, or interactive `SERVICE_STOP` (`NOT auid:unset`) on security services. |

<details>
<summary>Verbatim Lucene Queries for `H-03` – `H-09`</summary>

```lucene
# H-03
(log.syslog.appname:sudo OR log_source.keyword:sudo) AND (process.command_line:(*sudo\ su* OR *sudo\ -i* OR *sudo\ -s* OR *\/bin\/bash* OR *\/bin\/sh* OR *visudo* OR *sudoers* OR *\/etc\/shadow* OR *authorized_keys* OR *useradd* OR *usermod*) OR message:(*authentication\ failure* OR *incorrect\ password\ attempts* OR *NOT\ in\ sudoers*))

# H-04
(auditd.log.record_type:ADD_USER OR (log.file.path:*audit.log AND message:(*type=ADD_USER* OR *\/usr\/sbin\/useradd* OR *\/usr\/sbin\/adduser*)) OR (log.syslog.appname:(useradd OR adduser) AND message:*new\ user*))

# H-05
auditd.log.key:suid_privesc_exec OR (log.syslog.appname:su AND message:(*\(to\ root\)* OR *session\ opened\ for\ user\ root*)) OR (log.syslog.appname:sysmon AND message:(*<EventID>1<\/EventID>* AND (*chmod\ u\+s* OR *chmod\ 47* OR *setcap\ *)))

# H-06
(log.syslog.appname:sysmon AND message:*<EventID>1<\/EventID>* AND (sysmon.image:(\/tmp\/* OR \/dev\/shm\/* OR \/var\/www\/*) OR message:(*\/dev\/tcp\/* OR *nc\ -e* OR *python3\ -c* OR *bash\ -i* OR *base64\ -d* OR *www-data*))) OR (auditd.log.record_type:SYSCALL AND (auditd.log.euid:33 OR auditd.log.exe:(\/tmp\/* OR \/dev\/shm\/* OR \/var\/www\/*)))

# H-07
(auditd.log.name:(\/etc\/systemd\/system\/* OR \/etc\/cron* OR \/var\/spool\/cron\/* OR \/etc\/ld.so.preload OR *authorized_keys*) AND auditd.log.nametype:(CREATE OR NORMAL)) OR (log.syslog.appname:sysmon AND message:((*<EventID>11<\/EventID>* OR *<EventID>1<\/EventID>*) AND (*\/etc\/systemd\/system\/* OR *\/etc\/cron* OR *ld.so.preload* OR *authorized_keys*)))

# H-08
(auditd.log.name:(\/etc\/shadow OR \/etc\/gshadow OR \/etc\/sudoers OR \/etc\/sudoers.d\/* OR \/etc\/ssh\/sshd_config) AND NOT auditd.log.exe:(\/usr\/sbin\/sshd OR \/usr\/bin\/sudo OR \/usr\/bin\/passwd)) OR (log.file.path:*audit.log AND message:(*\/etc\/sudoers* OR *\/etc\/ssh\/sshd_config* OR *\/etc\/shadow*))

# H-09
(auditd.log.name:(\/etc\/apache2\/* OR \/etc\/audit\/* OR \/etc\/filebeat\/* OR \/etc\/ssh\/sshd_config*) AND auditd.log.nametype:(CREATE OR DELETE)) OR (auditd.log.record_type:SERVICE_STOP AND auditd.log.unit:(auditd OR filebeat OR sysmon OR zeek OR apache2 OR ssh) AND NOT auditd.log.auid:unset)
```

</details>
