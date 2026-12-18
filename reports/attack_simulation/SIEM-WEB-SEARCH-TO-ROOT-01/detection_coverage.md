# Detection Coverage Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Kibana Rules Deployed:** `55` (`53` enabled, `2` disabled: `N-03-debian`, `N-03-webserver`)  
**Total Kibana Alerts Fired (`>= 00:42:00Z`):** `56`

---

## Detection Coverage Matrix

| Stage | Relevant Rules | Rule Enabled? | Alerts Fired | Classification | Notes |
|---|---|---|---|---|---|
| `STAGE-01` Baseline | All rules (FP check) | Yes | `0` FPs | **Not applicable** (0 FPs) | Normal `ThreatWeave-Baseline` & `example.com` DNS produced 0 false alerts |
| `STAGE-02` Recon | `W-07`, `N-01-webserver`, `N-03-webserver` | `W-07`/`N-01`: Yes; `N-03`: **No** | `0` | **Not detected** | 20x 404s & 11-port `nmap` scan were below `W-07`/`N-01` thresholds; `N-03` is disabled |
| `STAGE-03` Search Input | `W-01`, `SIG-W-01`, `SIG-W-02` | Yes | `W-01` (1), `SIG-W-01` (2), `SIG-W-02` (2) | **Detected** | ModSecurity + Sigma web rules triggered accurately |
| `STAGE-04` LFI | `W-03`, `SIG-W-03`, `W-02` | Yes | `W-03` (2), `SIG-W-03` (2), `W-02` (1) | **Detected** | Traversal & LFI rules triggered on `../../../../etc/passwd` |
| `STAGE-05` Path Traversal | `W-03`, `SIG-W-03` | Yes | Covered in `W-03` / `SIG-W-03` | **Detected** | Same `W-03` / `SIG-W-03` coverage |
| `STAGE-06` File Upload | `W-05` | Yes | `0` | **Not detected** | Unauthenticated DVWA returned `302` before upload handler; `.txt` marker is non-executable |
| `STAGE-07` Reverse Conn Sim | `W-04`, `SIG-W-04`, `SIG-N-01` | Yes | `W-04` (1), `SIG-W-04` (40), `SIG-N-01` (4 across 2 sensors) | **Detected** | Both SSRF (`169.254.169.254`) and DNS callback (`oastify.com`) detected; `SIG-N-01` fired on both Zeek sensors |
| `STAGE-08` Cross-Host SSH | `H-01`, `H-02`, `SIG-A-01`, `SIG-A-02` | Yes | `0` | **Not detected** | Single failed + single authorized SSH login is below brute-force threshold (expected) |
| `STAGE-09` PrivEsc Sim | `H-03`, `H-05`, `SIG-H-*` | Yes | `0` | **Not detected** | Synthetic doc lacked full Auditd/Sysmon rule-specific fields (`auditd.data.*`); local rules also risk `MissingSourceIPError` quarantine |
| `STAGE-10` Root Proof Sim | `H-03`, `H-05` | Yes | `0` | **Not detected** | Synthetic marker only; no rule targets benign root identity marker |
| *(Pre-Stage Background)* | `N-04-horizontal` | Yes | `1` | **Detected** | Fired on `10.223.12.212` Tailscale UDP/41641 traffic (`fs-srv-01`) |
