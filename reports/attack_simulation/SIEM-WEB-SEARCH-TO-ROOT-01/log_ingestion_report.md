# Log Collection and Ingestion Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Validation Window:** `2026-12-18T00:43:00Z` onward  
**Data Streams:** `logs-webserver-default`, `logs-debian-default`

---

## Stage-by-Stage Ingestion Coverage Matrix

| Stage | Expected Log Source | ES Index / Data Stream | Docs Observed | Timestamps & Host Attribution | Scenario Metadata (`scenario_id`, `labels.simulation`) | Status |
|---|---|---|---|---|---|---|
| `STAGE-01` Baseline | Apache Access | `logs-webserver-default` | `4` (`ThreatWeave-Baseline`) | Preserved (`@timestamp` UTC) | Not extracted as top-level ECS fields | **Ingested** |
| `STAGE-02` Recon | Apache / Zeek | `logs-webserver-default`, `logs-debian-default` | `0` for `tw_recon_probe_1` query; Zeek `conn` observed (`192.168.100.128`) | Preserved | Query params only in `url.original` where logged | **Partial** |
| `STAGE-03` Search Input | ModSecurity / Apache | `logs-webserver-default` | `73` (`source.ip: 192.168.100.128`) | Preserved | Present in `url.original` string, not structured `labels.simulation` | **Ingested** |
| `STAGE-04` LFI | ModSecurity (`modsecurity.audit`) | `logs-webserver-default` | `58` (`source.ip: 192.168.100.128`) | Preserved | Present in `url.original` string, not structured `labels.simulation` | **Ingested** |
| `STAGE-05` Path Traversal | ModSecurity (`modsecurity.audit`) | `logs-webserver-default` | `58` (`source.ip: 192.168.100.128`) | Preserved | Present in `url.original` string, not structured `labels.simulation` | **Ingested** |
| `STAGE-06` File Upload | ModSecurity (`modsecurity.audit`) | `logs-webserver-default` | `58` (`source.ip: 192.168.100.128`) | Preserved | Present in `url.original` string; no file-hash telemetry (DVWA 302 before write) | **Partial** |
| `STAGE-07` Reverse Conn Sim | Apache + Zeek DNS | `logs-webserver-default`, `logs-debian-default` | `67` (`logs-webserver-default`) | Preserved | Not structured as `labels.simulation` on live Zeek/Apache | **Ingested** |
| `STAGE-08` Cross-Host SSH | `sshd` auth + Zeek | `logs-debian-default` | `183` (incl. `Accepted password for m_hassan from 192.168.100.130`) | Preserved | N/A (live authorized SSH) | **Ingested** |
| `STAGE-09` PrivEsc Sim | Synthetic ES Doc | `logs-debian-default` | `1` (`AaKGmoquEepj-X_iuGgW`) | Preserved | `scenario_id`, `stage_id`, `chain_id`, `labels.simulation: true` preserved | **Ingested** |
| `STAGE-10` Root Proof Sim | Synthetic ES Doc | `logs-debian-default` | `1` (`AaKGmoquEepj-X_uuRyH`) | Preserved | `scenario_id`, `stage_id`, `chain_id`, `labels.simulation: true` preserved | **Ingested** |

---

## Key Ingestion Findings
* **ECS Compatibility:** `source.ip`, `@timestamp`, `event.module`, `url.original`, and `http.response.status_code` are properly mapped in `logs-webserver-default` and `logs-debian-default`.
* **Metadata Gap:** Live Apache/ModSecurity/Zeek pipelines do not parse `scenario_id` or `labels.simulation` from query strings into structured ECS fields; only synthetic ES documents (`STAGE-09`, `STAGE-10`) retain them at the document level.
