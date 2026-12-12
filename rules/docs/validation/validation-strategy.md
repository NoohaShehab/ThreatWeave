# Validation Strategy

Validation across the 55 deployed targets uses five explicit evidence tiers so live detections are never conflated with historical matches or pipeline simulations:

| Status | Definition |
|---|---|
| `Deployed` | Rule exists in Kibana, is enabled, and executes with `status=succeeded`. |
| `Live Positive Validated` | Controlled, non-destructive lab traffic executed after deployment triggered the Kibana rule, generated an alert in `.alerts-security.alerts-default`, and passed `AlertSchema`. |
| `Historical Validated` | Rule query matched genuine historical events in Elasticsearch (`_search` or 7-day ES\|QL replay), without re-triggering live post-deployment. |
| `Simulated Validated` | Ingest normalization (`siem-host-normalization-v1`) verified via `POST /_ingest/pipeline/.../_simulate` on real or representative event payloads. |
| `Negative Tested Only` | Rule executed continuously in Kibana against benign traffic (`example.com`, normal DVWA browsing, routine SSH/Sysmon/Auditd) with `0` false positives; positive attack not triggered. |
| `Unvalidated` | Neither positive nor negative testing completed. |

---

## Controlled Test Suites

- **Network & Web (`scripts/validate_net_web_all.py`):**
  - **Negative DNS & HTTP:** `nslookup example.com` against both servers; normal DVWA login, `/dvwa/index.php`, `/dvwa/about.php`, `/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit`, `/dvwa/vulnerabilities/xss_r/?name=Ahmed`, `/dvwa/vulnerabilities/fi/?page=include.php`.
  - **Positive DNS (`SIG-N-01`–`SIG-N-06`):** `probe-test.oastify.com`, `pool.supportxmr.com`, `exampletest.onion`, `127.0.0.1.nip.io`, `api.telegram.org`, `mainnet-seed-0001.nkn.org`.
  - **Positive Network Scans (`N-01`–`N-04`):** 12 closed TCP ports (`18001–18012`), 8 closed UDP ports (`19001–19008`), horizontal probe (`8443` across both VMs).
  - **Positive Web (`SIG-W-01`–`06`, `W-01`–`07`):** GET SQLi/XSS/LFI/SSTI/`sqlmap`/`.git/config`, POST SQLi/CMDi bodies, multipart `.php` upload, 6 invalid `POST /dvwa/login.php` probes, 16 distinct 404 URIs, and SSRF probe `http://169.254.169.254/latest/meta-data/`.
- **Host SSH Brute Force (`H-01`):** 6 `ssh -o BatchMode=yes` invalid-user probes per server (no passwords embedded in scripts).
