# Infrastructure Inventory — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Generated (UTC):** `2026-12-18T00:42:00Z`  
**Phase:** Phase 1 (Read-Only Discovery)  
**Evidence Basis:** Direct SSH inspection, Windows host process/network inspection, Elasticsearch/Kibana API queries, and repository configuration files.

---

## 1. Host Inventory

| Role | Hostname | OS / Version | Network Interfaces & IPs | Listening Services / Agents (Observed) |
|---|---|---|---|---|
| **Attacker Machine** | `kali` | Kali GNU/Linux Rolling `2025.2` (`6.12.25-amd64`) | `eth0`: `192.168.100.128/24`<br>`eth1`: `192.168.220.138/24`<br>`tailscale0`: link-local only | Authorized tools verified: `curl`, `wget`, `python3`, `nc`, `ncat`, `nmap`, `gobuster`, `ffuf`, `nikto`, `sqlmap`, `hydra`, `ssh` |
| **Linux Server 1 (Web Host)** | `web-server` | Debian GNU/Linux `13 (trixie)` (`6.12.117+deb13-amd64`) | `ens33`: `192.168.100.130/24`<br>`ens37`: `192.168.220.136/24`<br>`tailscale0`: `100.90.215.105/32` | `apache2` (`80` — inferred via HTTP 200 on `127.0.0.1`, DVWA at `/var/www/html/dvwa`), MySQL (`127.0.0.1:3306`), `sshd` (`22`), `auditd`, `filebeat`, `zeek`, `sysmon` |
| **Linux Server 2 (File / Auth Host)** | `FS-SRV-01` | Debian GNU/Linux `13 (trixie)` (`6.12.117+deb13-amd64`) | `ens33`: `192.168.100.129/24`<br>`ens37`: `192.168.220.137/24`<br>`tailscale0`: `100.73.235.62/32` | `sshd` (`22`), `auditd`, `filebeat`, `zeek`, `sysmon`; `apache2` & `nginx` inactive. Local shell users: `root`, `victim`, `m_hassan` |
| **SIEM / Elastic Host (Local Windows)** | `DESKTOP-8UDV0N9` | Windows (local workspace host) | `Wi-Fi`: `192.168.100.3`<br>`Tailscale`: `100.109.153.126`<br>`VMnet1`: `192.168.204.1`<br>`VMnet8`: `192.168.255.1` | Elasticsearch `9.5.7` (`:9200`, `:9300`), Kibana `9.5.7` (`127.0.0.1:5601`), `python scripts/alert_forwarder.py --interval 5` (PID `25300`) |
| **ThreatWeave App Host (Remote Tailscale)** | *(Remote host)* | *(Not directly inspected via OS shell)* | `100.123.184.55` | FastAPI Backend (`:8080`, `GET /health` -> `ok`), Frontend (`:5173`, TCP open) |

---

## 2. Elasticsearch & Kibana State (Observed)

* **Elasticsearch Version:** `9.5.7` (cluster `elasticsearch`, 1 node, `status: yellow` — 66 active primary shards, 4 unassigned replica shards).
* **Data Streams:**
  * `logs-debian-default` (`.ds-logs-debian-default-2026.12.07-000001`: `591,639` docs)
  * `logs-webserver-default` (`.ds-logs-webserver-default-2026.12.10-000001`: `546,903` docs)
  * Internal Kibana streams: `.items-default`, `.kibana_change_history`, `.lists-default`, `.workflows-events`
* **Ingest Pipelines (Custom):**
  * `siem-host-normalization-v1` (3 `script` processors)
  * `logs-webserver-apache-access` (`grok`, `set`, `set`, `date`)
* **Kibana Detection Engine Rules:** `55` total rules deployed (`53` enabled, `2` disabled: `N-03-debian`, `N-03-webserver`).

---

## 3. ThreatWeave Application State (Observed)

* **Local Windows Docker / Backend / Frontend:** Docker Desktop daemon is not running on `DESKTOP-8UDV0N9`; local ports `5432`, `6379`, `8080`, `5173` are not listening.
* **Remote App Server (`100.123.184.55`):**
  * `http://100.123.184.55:8080/health` returns `{"status": "ok", "service": "ThreatWeave Backend"}`.
  * `POST /api/v1/auth/login` succeeded (`200`).
  * `GET /api/v1/alerts` returned `0` alerts (`alerts: 0, duplicates_collapsed: 0, in_progress: 0, completed: 0, failed: 0`).
  * `GET /api/v1/incidents` returned `0` incidents.
* **Configured vs Active Forwarder Target (CRITICAL DISCREPANCY):**
  * `.env` on `DESKTOP-8UDV0N9` sets `SIEM_ALERT_INGEST_URL=http://100.119.107.99:8080/api/v1/alerts`, which **timed out** during connectivity check.
  * `alert_forwarder.py` (PID `25300`) is running without `--url`, so it is currently posting to the unreachable `100.119.107.99:8080` instead of the live `100.123.184.55:8080`.
