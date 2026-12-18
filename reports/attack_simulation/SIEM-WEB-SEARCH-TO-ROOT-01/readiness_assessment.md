# Readiness Assessment — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Generated (UTC):** `2026-12-18T00:42:00Z`  
**Phase:** Phase 1 Gate Assessment

---

## 1. What Is Working (Verified)
* **Attacker Machine (`kali` / `192.168.100.128`):** SSH access verified; all required testing tools (`curl`, `python3`, `nc`, `nmap`, `gobuster`, `ffuf`, `nikto`, `sqlmap`, `hydra`, `ssh`) installed; network reachability to `web-server`, `FS-SRV-01`, and `DESKTOP-8UDV0N9` confirmed.
* **Target Lab Hosts (`web-server` & `FS-SRV-01`):** Both Debian 13 VMs are up, reachable over Tailscale & LAN, and actively running `sshd`, `auditd`, `filebeat`, `zeek`, and `sysmon` (`apache2` + DVWA running on `web-server`).
* **SIEM Core (`DESKTOP-8UDV0N9`):** Elasticsearch `9.5.7` and Kibana `9.5.7` are running with `53/55` detection rules enabled and active `logs-webserver-default` / `logs-debian-default` data streams.
* **ThreatWeave Backend & Frontend (`100.123.184.55`):** Backend `:8080` (`/health` -> `ok`, `/api/v1/auth/login` -> `200`, `/api/v1/alerts` -> `200`) and Frontend `:5173` (TCP open) are up.

---

## 2. Critical Gaps & Missing / Broken Components Found in Phase 1
1. **Broken Forwarder Target URL (`CRITICAL`):**
   * `alert_forwarder.py` (PID `25300`) is running with `.env`'s `SIEM_ALERT_INGEST_URL=http://100.119.107.99:8080/api/v1/alerts`, which times out. The live backend is at `http://100.123.184.55:8080/api/v1/alerts`. Without fixing/restarting the forwarder to target `100.123.184.55:8080`, **zero alerts will reach the backend**.
2. **Quarantine of Local Host Alerts (`HIGH`):**
   * `rules/normalizer/normalizer.py` raises `MissingSourceIPError` when a detection has no genuine `source.ip`, quarantining it in `forwarder_quarantine.jsonl` (14 historical quarantined alerts already observed, including `H-05` and `H-06`). Local-only Auditd/Sysmon detections without a remote IP will not reach ThreatWeave unless they carry a valid `source.ip` (e.g., SSH session IP or host IP).
3. **Scenario Metadata Preservation Gap (`HIGH`):**
   * `AlertSchema` (`backend/app/schemas/alerts.py`) only defines `alert_id, rule_id, rule_type, alert_type, severity, timestamp, source.ip, target.{ip, asset}, evidence, details`. It has **no native fields** for `scenario_id`, `stage_id`, `chain_id`, or `labels.simulation`. Unless passed through `evidence`/`details` by `normalizer.py` and surfaced by the AI/UI, simulation labels will be stripped at the forwarder boundary.
4. **Disabled Rules (`MEDIUM`):**
   * `N-03-debian` and `N-03-webserver` (`Slow Port Scan`) are currently `enabled: False` in Kibana.
5. **Dual-Sensor Zeek Duplication (`MEDIUM`):**
   * Shared `192.168.100.0/24` LAN causes Zeek on both `web-server` and `FS-SRV-01` to observe the same DNS/network events, generating parallel alerts across both data streams.

---

## 3. What Cannot Currently Be Tested Without Preparation
* **End-to-End Alert Delivery to `100.123.184.55`:** Blocked until `alert_forwarder.py` is pointed to `http://100.123.184.55:8080/api/v1/alerts` (or `.env` updated and forwarder restarted).
* **UI / SSE Verification:** We can verify API endpoints directly and inspect Frontend code + live `:5173` availability, and verify state transitions via API/DB/UI.

---

## 4. Proposed Execution Plan (Phases 2–12)
1. **Prep (Minimal, Approved):** Point `alert_forwarder.py` to `http://100.123.184.55:8080/api/v1/alerts` so the live pipeline is connected.
2. **Phase 2–3:** Define `SIEM-WEB-SEARCH-TO-ROOT-01` event metadata & execute safe, non-destructive controlled telemetry across Stages 1–10 from `kali` (`192.168.100.128`) against `web-server` (`100.90.215.105` / `192.168.100.130`) and `FS-SRV-01` (`100.73.235.62` / `192.168.100.129`).
3. **Phase 4–5:** Validate ES ingestion, ECS mappings, timestamps, scenario metadata preservation, and Kibana detection coverage per stage.
4. **Phase 6:** Validate Alert Delivery & run all 8 Duplicate Prevention / Idempotency tests against `100.123.184.55:8080`.
5. **Phase 7–10:** Validate Correlation, AI Investigation, Response Recommendations (recommendation-only, no destructive execution), and Dashboard visibility/counts.
6. **Phase 11–12:** Fix/document bugs, retest failed stages, and generate all 15 final reports.
