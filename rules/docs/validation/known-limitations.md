# Known Limitations

1. **16 Targets Tested Negative-Only (`Negative Tested Only`):**
   - `14` Auth/Host targets (`SIG-A-01` x2, `SIG-A-02` x2, `SIG-H-02`–`04`, `SIG-H-05` x2, `H-03`, `H-06`–`09`) were not positively triggered to avoid modifying real user accounts, SSH configurations, `ld.so.preload`, systemd/cron persistence, or stopping security services, and to avoid embedding SSH passwords in automation.
   - `2` Network targets (`N-05-debian`, `N-05-webserver`) require `>=3` open service ports `<10000`, whereas the lab servers expose only port `22` (`fs-srv-01`) and ports `22, 80` (`web-server`).
2. **5 Historical-Only Positive Validations (`Historical Validated`):**
   - `SIG-H-01`, `H-02-debian`, `H-02-webserver`, `H-04`, and `H-05` matched real historical documents in Elasticsearch (`_search` / 7-day ES\|QL) rather than live post-deployment triggers.
3. **Simulated-Only Ingest Event Types:**
   - Sysmon EID `11`, SSHD `Accepted` authentication, and Sysmon EID `23` had `0` live post-attachment events and were verified via `POST /_ingest/pipeline/siem-host-normalization-v1/_simulate` on real historical documents.
4. **Narrow `W-04` SSRF Correlation Indicators:**
   - `W-04`'s `is_correlated_zeek` clause checks only outbound connections to `169.254.169.254` and DNS lookups to `*.oastify.com`, `*.interact.sh`, and `*.burpcollaborator.net`. SSRF attempts targeting other internal IPs or custom callback domains will classify as `unconfirmed_ssrf_attempt`.
5. **Local Host Rules Without `source.ip`:**
   - Pure local Auditd/Sysmon rules (`SIG-H-01`–`05`, `H-03`–`09`) do not natively populate a remote `source.ip` unless the event includes an `addr`/`SSH` session IP; if triggered on local console activity, `AlertSchema` normalization will quarantine them via `MissingSourceIPError`.
6. **VMware Bridged NIC Visibility:**
   - Both Debian VMs share the bridged LAN segment, so DNS lookups sent to one host are observed by Zeek on both sensors (`SIG-N-*` fires on both Data Streams). `N-04-horizontal` mitigates double-counting by scoping to `observer.name == "fs-srv-01"`.
7. **Catalog Query Field Sync:**
   - `catalog/detection_catalog.json` retains the pre-Phase-5 `query` and `description` strings for `N-01..03-webserver`, `W-04`, `W-06`, and `W-07`; the live deployed queries are stored in `rules/custom/*/*.json` and Kibana.
