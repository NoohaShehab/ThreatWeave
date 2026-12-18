# Execution Timeline — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Scenario ID:** `SIEM-WEB-SEARCH-TO-ROOT-01`  
**Chain ID:** `CHAIN-WS2R-20261218-01`  
**Execution Date (UTC):** `2026-12-18`

| Stage | Name | Start (UTC) | End (UTC) | Action & Observed Result | Evidence Type |
|---|---|---|---|---|---|
| `STAGE-01` | Baseline | `00:43:34.600Z` | `00:43:35.725Z` | `kali` -> `web-server`: `GET /` (`200`), `GET /dvwa/login.php` (`200`), `getent hosts example.com` (`OK`) | `observed` |
| `STAGE-02` | Reconnaissance | `00:43:35.725Z` | `00:43:39.474Z` | `kali` -> `web-server`: 20x 404 probes (`gobuster/3.6`) + `nmap -Pn -sT` on 11 ports (`22, 80` open) | `observed` |
| `STAGE-03` | Search Input Anomaly | `00:43:39.474Z` | `00:43:40.205Z` | `kali` -> `web-server`: SQLi (`1' OR '1'='1`) & XSS (`<script>alert(1)</script>`) query params -> `302` | `observed` |
| `STAGE-04` | LFI Simulation | `00:43:40.205Z` | `00:43:40.918Z` | `kali` -> `web-server`: `?page=../../../../etc/passwd` -> `302` (logged by ModSecurity) | `observed` |
| `STAGE-05` | Path Traversal Simulation | `00:43:40.918Z` | `00:43:41.533Z` | `kali` -> `web-server`: `?page=..%2f..%2f..%2fetc%2fhosts` -> `302` (logged by ModSecurity) | `observed` |
| `STAGE-06` | File Upload | `00:43:41.533Z` | `00:43:43.460Z` | `kali` -> `web-server`: multipart upload `tw_marker_STAGE06.txt` (SHA-256 `fe99d65e...7927e696`) -> `302` | `observed` |
| `STAGE-07` | Reverse Connection Simulation | `00:43:43.460Z` | `00:43:45.486Z` | `kali` -> `web-server` SSRF param `169.254.169.254` (`200`); `web-server` DNS lookup `tw-stage07-sim.oastify.com` | `simulated` |
| `STAGE-08` | Cross-Host Activity | `00:44:28.173Z` | `00:44:31.547Z` | `web-server` -> `FS-SRV-01` (`192.168.100.129`): 1x `BatchMode=yes` denied + 1x authorized `m_hassan` SSH (`hostname; id`) | `observed` |
| `STAGE-09` | Privilege Escalation Indicators | `00:43:47.156Z` | `00:43:50.150Z` | Synthetic Auditd event (`sudo -l (SIMULATED)`, `labels.simulation: true`) indexed to `logs-debian-default` (`AaKGmoquEepj-X_iuGgW`) | `simulated` |
| `STAGE-10` | Root Identity Proof | `00:43:50.150Z` | `00:43:50.279Z` | Synthetic root marker (`uid=0`, `labels.simulation: true`) indexed to `logs-debian-default` (`AaKGmoquEepj-X_uuRyH`) | `simulated` |
