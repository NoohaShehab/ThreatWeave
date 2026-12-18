# Attack Simulation Scenario — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Scenario ID:** `SIEM-WEB-SEARCH-TO-ROOT-01`  
**Chain ID:** `CHAIN-WS2R-20261218-01`  
**Created (UTC):** `2026-12-18T00:45:00Z`  
**Authorization:** Controlled, non-destructive validation inside the authorized ThreatWeave lab (`192.168.100.0/24` & Tailscale overlay).

---

## 1. Scenario Participants

| Role | Hostname | IP |
|---|---|---|
| **Attacker Source** | `kali` | `192.168.100.128` |
| **Linux Server 1 (Web Target)** | `web-server` | `192.168.100.130` / `100.90.215.105` |
| **Linux Server 2 (Cross-Host Target)** | `FS-SRV-01` | `192.168.100.129` / `100.73.235.62` |
| **SIEM / Elastic** | `DESKTOP-8UDV0N9` | `100.109.153.126` |
| **ThreatWeave Backend & UI** | *(Remote App Host)* | `100.123.184.55` (`:8080`, `:5173`) |

---

## 2. Standard Simulation Event Schema

All synthetic/controlled events and HTTP markers carry consistent identifiers:
* `scenario_id`: `SIEM-WEB-SEARCH-TO-ROOT-01`
* `chain_id`: `CHAIN-WS2R-20261218-01`
* `stage_id`: `STAGE-01` .. `STAGE-10`
* `labels.simulation`: `true`
* `source.host` / `source.ip`: `kali` / `192.168.100.128` (or `web-server` / `192.168.100.130` for cross-host & outbound stages)
* `destination.host` / `destination.ip`: target host & IP
* `@timestamp`: ISO-8601 UTC

---

## 3. Stage Plan

| Stage ID | Stage Name | Mechanism | Safety Boundary |
|---|---|---|---|
| `STAGE-01` | **Baseline** | Benign HTTP requests (`/` , `/dvwa/login.php`), normal DNS (`example.com`), normal SSH | Zero false positives expected |
| `STAGE-02` | **Reconnaissance & Network Port Scan** | Controlled 404 path enumeration + vertical/horizontal port scan from `kali` (`192.168.100.128`) discovering `web-server` (`192.168.100.130`) and `FS-SRV-01` (`192.168.100.129`) | Limited rate, no DoS |
| `STAGE-03` | **Web Login Activity** | Controlled DVWA login attempts on `http://192.168.100.130/dvwa/login.php` (`W-06` / Apache access logs) | Authorized lab account / limited rate, no credential theft |
| `STAGE-04` | **Path Traversal Simulation** | Controlled traversal URI (`/dvwa/vulnerabilities/fi/?page=..%2f..%2f..%2fetc%2fhosts&stage_id=STAGE-04`) | Harmless/blocked request only |
| `STAGE-05` | **LFI Simulation** | Safe LFI-like parameter (`?page=../../../../etc/passwd&stage_id=STAGE-05`) logged by Apache/ModSecurity | Targets non-sensitive / blocked fixture; no real file exfiltration |
| `STAGE-06` | **File Upload & Simulated Reverse Shell** | Harmless `.txt` marker upload with `SIEM-WEB-SEARCH-TO-ROOT-01` + SHA-256 hash, paired with controlled outbound callback / simulated reverse-connection telemetry (`labels.simulation: true`) | No live webshell, no executable payload, no interactive reverse shell |
| `STAGE-07` | **Cross-Host Pivot to `FS-SRV-01`** | Controlled SSH / pivot telemetry from `web-server` (`192.168.100.130`) to `FS-SRV-01` (`192.168.100.129`) using authorized lab account (`m_hassan`) | Explicit authorized account; no unauthorized lateral movement |
| `STAGE-08` | **Privilege Escalation Indicators** | Explicitly labeled synthetic Auditd/Sysmon event (`labels.simulation: true`) on `FS-SRV-01` | No real SUID/PATH exploit |
| `STAGE-09` | **Root Identity Proof** | Safe read-only `id` check via authorized admin / explicitly labeled synthetic root-identity event (`labels.simulation: true`) | Never claims compromise from synthetic proof |
| `STAGE-10` | **End-to-End SIEM Correlation & Response** | Verify Kibana detection, forwarder normalization, Redis deduplication, AI investigation, incident correlation, and recommendation-only response | Recommendation-only; human approval required |
