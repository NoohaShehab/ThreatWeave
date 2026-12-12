# Web Application Detection Rules (13 Targets)

All **13 Web Detection targets** (`6` Sigma-derived rules `SIG-W-01`–`SIG-W-06` and `7` Custom rules `W-01`–`W-07`) monitor `logs-webserver-default` (`web-server`, Apache2 + DVWA + ModSecurity).

---

## Part A: Sigma Web Rules (`SIG-W-01` – `SIG-W-06`, 6 Targets)

### 1. `SIG-W-01` — SQL Injection Strings In URI
- **Internal ID / Kibana ID:** `sig-w-01-web-server-5513deaf` / `cf36199e-1f2e-4fa3-b593-b8213b0b8a8b`
- **Sigma UUID / Source:** `5513deaf-f49a-46c2-a6c8-3f111b5cb453` (`web_sql_injection_in_access_logs.yml`)
- **Rule Type / Kibana Type:** `Sigma` / `Custom Query Rule` | **Severity / Risk:** `high` / `73` | **ATT&CK:** `T1190`
- **Validation / Alerts / Normalizer:** `Live Positive Validated` / `10` alerts / `Pydantic PASS (10/10)`
- **Explanation:** Detects SQLi keywords (`UNION SELECT`, `information_schema.tables`, `order by`, `sleep(10)`, `'1'='1'`) in GET requests (`NOT http.response.status_code:404`) across `apache_access` and `modsecurity`. Triggered live via `/dvwa/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%201,2--&Submit=Submit` (`0` FPs on benign `id=1`).

```lucene
(log_source.keyword:(apache_access OR modsecurity)) AND ((log_source.keyword:(apache_access OR modsecurity)) AND (http.request.method.keyword:GET AND (*@@version* OR *%271%27%3D%271* OR *\=select\ * OR *\=select\(* OR *\=select%20* OR *concat_ws\(* OR *CONCAT\(0x* OR *from\ mysql.innodb_table_stats* OR *from%20mysql.innodb_table_stats* OR *group_concat\(* OR *information_schema.tables* OR *json_arrayagg\(* OR *or\ 1\=1#* OR *or%201\=1#* OR *order\ by\ * OR *order%20by%20* OR *select\ \*\ * OR *select\ database\(\)* OR *select\ version\(\)* OR *select%20\*%20* OR *select%20database\(\)* OR *select%20version\(\)* OR *select%28sleep%2810%29* OR *SELECTCHAR\(* OR *table_schema* OR *UNION\ ALL\ SELECT* OR *UNION\ SELECT* OR *UNION%20ALL%20SELECT* OR *UNION%20SELECT* OR *'1'\='1*) AND (NOT http.response.status_code:404)))
```

---

### 2. `SIG-W-02` — Cross Site Scripting Strings
- **Internal ID / Kibana ID:** `sig-w-02-web-server-65354b83` / `24065691-842e-4b28-a9ac-94eedadbd01a`
- **Sigma UUID / Source:** `65354b83-a2ea-4ea6-8414-3ab38be0d409` (`web_xss_in_access_logs.yml`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1189` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `10` / `Pydantic PASS (10/10)`
- **Explanation:** Detects reflected XSS patterns (`<script>`, `<iframe `, `javascript:alert`, `onerror=`) in non-404 GET requests. Validated live with `name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E` (`0` FPs on `name=Ahmed`).

```lucene
(log_source.keyword:(apache_access OR modsecurity)) AND ((log_source.keyword:(apache_access OR modsecurity)) AND (http.request.method.keyword:GET AND (*\=\<script\>* OR *\=%3Cscript%3E* OR *\=%253Cscript%253E* OR *\<iframe\ * OR *%3Ciframe\ * OR *\<svg\ * OR *%3Csvg\ * OR *document.cookie* OR *document.domain* OR *\ onerror\=* OR *\ onresize\=* OR *\ onload\=\"* OR *onmouseover\=* OR *$\{alert* OR *javascript\:alert* OR *javascript%3Aalert*) AND (NOT http.response.status_code:404)))
```

---

### 3. `SIG-W-03` — Path Traversal Exploitation Attempts
- **Internal ID / Kibana ID:** `sig-w-03-web-server-7745c2ea` / `c68cd236-c34c-4a87-b9c4-0beee9901f01`
- **Sigma UUID / Source:** `7745c2ea-24a5-4290-b680-04359cb84b35` (`web_path_traversal_exploitation_attempt.yml`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1190` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `8` / `Pydantic PASS (8/8)`
- **Explanation:** Detects directory traversal sequences (`../../../etc/`, URL-encoded variants) in `url.original.keyword` (mapped via `webserver_ecs.yml`). Validated live with `/dvwa/vulnerabilities/fi/?page=../../../etc/passwd` (`0` FPs on `page=include.php`).

```lucene
(log_source.keyword:(apache_access OR modsecurity)) AND ((log_source.keyword:(apache_access OR modsecurity)) AND (url.original.keyword:(*..\/..\/..\/..\/..\/lib\/password* OR *..\/..\/..\/..\/windows\/* OR *..\/..\/..\/etc\/* OR *..%252f..%252f..%252fetc%252f* OR *..%c0%af..%c0%af..%c0%afetc%c0%af* OR *%252e%252e%252fetc%252f*)))
```

---

### 4. `SIG-W-04` — Suspicious User-Agents Related To Recon Tools
- **Internal ID / Kibana ID:** `sig-w-04-web-server-19aa4f58` / `8fb33226-dd49-40f0-baf7-f4806e8c8bc2`
- **Sigma UUID / Source:** `19aa4f58-94ca-45ff-bc34-92e533c0994a` (`web_susp_useragents.yml`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1190` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `8` / `Pydantic PASS (8/8)`
- **Explanation:** Detects scanner User-Agents (`sqlmap/`, `Nikto/`, `gobuster/`, `ffuf/`, `feroxbuster/`, `Nmap Scripting Engine`, `WPScan`) against `user_agent.original.keyword`. Validated live with `User-Agent: sqlmap/1.7-lab-validation`.

```lucene
(log_source.keyword:(apache_access OR modsecurity)) AND ((log_source.keyword:(apache_access OR modsecurity)) AND (user_agent.original.keyword:(*commix\/* OR *feroxbuster\/* OR *Fuzz\ Faster\ U\ Fool* OR *GIS\ \-\ AppSec\ Team\ \-\ Project\ Vision* OR *gobuster\/* OR *Nikto\/* OR *Nmap\ Scripting\ Engine* OR *Recon\-ng\/v* OR *sqlmap\/* OR *WhatWeb\/* OR *Wfuzz\/* OR *WPScan\ v* OR *zgrab\/*)))
```

---

### 5. `SIG-W-05` — Source Code Enumeration Detection by Keyword
- **Internal ID / Kibana ID:** `sig-w-05-web-server-953d460b` / `4c4ca899-c21a-4adb-b79a-afec99e0bf7e`
- **Sigma UUID / Source:** `953d460b-f810-420a-97a2-cfca4c98e602` (`web_source_code_enumeration.yml`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1083` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `10` / `Pydantic PASS (10/10)`
- **Explanation:** Detects requests probing exposed `*.git/*` repositories. Validated live via `GET /dvwa/.git/config`.

```lucene
(log_source.keyword:(apache_access OR modsecurity)) AND ((log_source.keyword:(apache_access OR modsecurity)) AND *.git\/*)
```

---

### 6. `SIG-W-06` — Server Side Template Injection Strings
- **Internal ID / Kibana ID:** `sig-w-06-web-server-ada3bc4f` / `a02664ae-a484-4e5a-8064-1b2dfca7470a`
- **Sigma UUID / Source:** `ada3bc4f-f0fd-42b9-ba91-e105e8af7342` (`web_ssti_in_access_logs.yml`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1221` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `6` / `Pydantic PASS (6/6)`
- **Explanation:** Detects SSTI payloads (`={{`, `=${`, `freemarker.template.utility.Execute`, etc.) in non-404 GET requests. Validated live via `GET /dvwa/about.php?name=%7B%7B7%2A7%7D%7D`.

```lucene
(log_source.keyword:(apache_access OR modsecurity)) AND ((log_source.keyword:(apache_access OR modsecurity)) AND (http.request.method.keyword:GET AND (*\=\{\{* OR *\=%7B%7B* OR *\=$\{* OR *\=$%7B* OR *\=\<%\=* OR *\=%3C%25\=* OR *\=@\(* OR *freemarker.template.utility.Execute* OR *.getClass\(\).forName\('javax.script.ScriptEngineManager'\)* OR *T\(org.apache.commons.io.IOUtils\)*) AND (NOT http.response.status_code:404)))
```

---

## Part B: Custom Web Rules (`W-01` – `W-07`, 7 Targets)

### 7. `W-01` — ModSecurity SQL Injection Detection (Body & CRS Rules)
- **Rule ID / Kibana ID:** `W-01` / `37ab0e7e-b7f2-48a3-a37b-cd76da8f47aa` (`Custom Query Rule`, `5m` / `now-6m`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1190` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `6` / `Pydantic PASS (6/6)`
- **Explanation:** Complements `SIG-W-01` (GET URI) by inspecting **ModSecurity POST request bodies** (`http.request.body.content`) and CRS SQLi rule IDs (`942100`–`942440`). Validated live via POST SQLi body to `/dvwa/about.php`.

```lucene
log_source.keyword:modsecurity AND (modsecurity.rule_id.keyword:(942100 OR 942110 OR 942130 OR 942140 OR 942190 OR 942200 OR 942260 OR 942300 OR 942330 OR 942340 OR 942370 OR 942410 OR 942430 OR 942440) OR http.request.body.content:(*UNION*SELECT* OR *%271%27%3D%271* OR *%27+OR+%27* OR *1%3D1* OR *information_schema* OR *sleep%28*))
```

---

### 8. `W-02` — ModSecurity Command Injection Detection
- **Rule ID / Kibana ID:** `W-02` / `da94a199-e695-4576-85f7-195bd80151da` (`Custom Query Rule`, `5m` / `now-6m`)
- **Severity / Risk / ATT&CK:** `critical` / `99` / `T1059` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `6` / `Pydantic PASS (6/6)`
- **Explanation:** Detects OS command injection in ModSecurity POST bodies (`;`, `|`, `&&`, `whoami`, `cat /etc`) or CRS RCE rules (`932xxx`). Validated live with POST `ip=127.0.0.1;whoami`.

```lucene
log_source.keyword:modsecurity AND (modsecurity.rule_id.keyword:(932100 OR 932105 OR 932110 OR 932115 OR 932120 OR 932130 OR 932150 OR 932160) OR http.request.body.content:(*%3B* OR *%7C* OR *%26%26* OR *%60* OR *%24%28* OR *cmdi* OR *whoami* OR *cat%20%2Fetc*))
```

---

### 9. `W-03` — Web Path Traversal & LFI Exploitation (Apache + ModSecurity)
- **Rule ID / Kibana ID:** `W-03` / `56fabfa6-b0b3-475c-9635-b9c37854936c` (`Custom Query Rule`, `5m` / `now-6m`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1190` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `6` / `Pydantic PASS (6/6)`
- **Explanation:** Covers path traversal and `php://` LFI patterns across both `url.original` and ModSecurity POST `http.request.body.content`, plus CRS `930xxx`. Validated live via `../../../etc/passwd`.

```lucene
log_source.keyword:(apache_access OR modsecurity) AND (modsecurity.rule_id.keyword:(930100 OR 930110 OR 930120 OR 930130) OR url.original:(*..%2F* OR *..\/* OR *%2e%2e%2f* OR *%2fetc%2fpasswd* OR *%2fetc%2fshadow* OR *php%3a%2f%2f*) OR http.request.body.content:(*..%2F* OR *..\/* OR *%2Fetc%2Fpasswd* OR *php%3A%2F%2F*))
```

---

### 10. `W-04` — Suspicious SSRF Request & Outbound Zeek Correlation
- **Rule ID / Kibana ID:** `W-04` / `b2ede0a4-0744-4cbf-a15e-ef3fd51a438d` (`ES|QL Rule`, `5m` / `now-10m`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1190`
- **Validation / Alerts / Normalizer:** `Live Positive Validated` / `5` total (`1` post-Phase-6 fix: `unconfirmed_ssrf_attempt` with `http_ssrf_hits=2`, `outbound_zeek_hits=0`) / `Pydantic PASS post-hardening (3/5; 2 pre-hardening quarantined)`
- **Explanation:** Detects HTTP requests with embedded URL/SSRF schemes (`http://`, `file://`, `169.254.169.254`), preserves attacker `src_ip = MAX(req_src_ip)`, and checks **only** SSRF-specific outbound Zeek connections to `169.254.169.254` or OAST DNS queries (`*.oastify.com`, `*.interact.sh`, `*.burpcollaborator.net`). If `outbound_zeek_hits == 0`, classifies as `unconfirmed_ssrf_attempt` rather than `confirmed_ssrf_correlated`.
- **Limitations:** Correlation indicators (`169.254.169.254` + 3 OAST suffixes) are intentionally narrow and do not cover arbitrary external SSRF targets.

```sql
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 10 minutes | EVAL is_ssrf_http = CASE((log_source.keyword == "apache_access" OR log_source.keyword == "modsecurity") AND (url.original LIKE "*http%3A%2F%2F*" OR url.original LIKE "*http://*" OR url.original LIKE "*file%3A%2F%2F*" OR url.original LIKE "*169.254.169.254*" OR http.request.body.content LIKE "*http%3A%2F%2F*" OR http.request.body.content LIKE "*169.254.169.254*"), 1, 0), req_src_ip = CASE((log_source.keyword == "apache_access" OR log_source.keyword == "modsecurity") AND (url.original LIKE "*http%3A%2F%2F*" OR url.original LIKE "*http://*" OR url.original LIKE "*file%3A%2F%2F*" OR url.original LIKE "*169.254.169.254*" OR http.request.body.content LIKE "*http%3A%2F%2F*" OR http.request.body.content LIKE "*169.254.169.254*"), source.ip.keyword, null), is_correlated_zeek = CASE((event.dataset.keyword == "zeek.connection" AND source.ip.keyword IN ("100.90.215.105", "192.168.100.130", "192.168.220.136") AND destination.ip.keyword == "169.254.169.254") OR (event.dataset.keyword == "zeek.dns" AND source.ip.keyword IN ("100.90.215.105", "192.168.100.130", "192.168.220.136") AND (dns.question.name.keyword LIKE "*.oastify.com" OR dns.question.name.keyword LIKE "*.interact.sh" OR dns.question.name.keyword LIKE "*.burpcollaborator.net")), 1, 0) | STATS http_ssrf_hits = SUM(is_ssrf_http), outbound_zeek_hits = SUM(is_correlated_zeek), src_ip = MAX(req_src_ip) BY host.name | WHERE http_ssrf_hits >= 1 | EVAL ssrf_classification = CASE(outbound_zeek_hits >= 1, "confirmed_ssrf_correlated", "unconfirmed_ssrf_attempt")
```

---

### 11. `W-05` — Suspicious Web File Upload via ModSecurity
- **Rule ID / Kibana ID:** `W-05` / `0c86dd35-e028-48f9-9207-1ba6953942e7` (`Custom Query Rule`, `5m` / `now-6m`)
- **Severity / Risk / ATT&CK:** `high` / `73` / `T1190` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `3` / `Pydantic PASS (3/3)`
- **Explanation:** Inspects ModSecurity `multipart` uploads for `.php`/`.phtml`/`.sh` filenames, `application/x-php`, or CRS `933xxx` markers without storing binary payloads in normalized alerts. Validated live via multipart POST `filename="validation_probe.php"`.

```lucene
log_source.keyword:modsecurity AND http.request.mime_type.keyword:*multipart* AND (modsecurity.rule_id.keyword:(933100 OR 933110 OR 933150 OR 933160 OR 933180) OR http.request.body.content:(*.php* OR *.phtml* OR *.sh* OR *application\/x-php* OR *MODSEC_UPLOAD*))
```

---

### 12. `W-06` — Web Application Login Brute Force (DVWA)
- **Rule ID / Kibana ID:** `W-06` / `83e55e46-9399-414e-aae2-938d611588dc` (`ES|QL Rule`, `5m` / `now-6m`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1110` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `3` / `Pydantic PASS post-hardening (2/3; 1 pre-hardening quarantined)`
- **Explanation:** Counts `POST` requests to `*login.php*` per `src_ip` (`>=5` in `6m`). Adjusted in Phase 5 because DVWA returns HTTP `302` for both failed and valid logins. Validated live with 6 rapid invalid `POST /dvwa/login.php` requests (`0` FPs on normal single login).

```sql
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log_source.keyword == "apache_access" AND http.request.method.keyword == "POST" AND url.original LIKE "*login.php*" | EVAL src_ip = source.ip.keyword | STATS failed_logins = COUNT(*) BY src_ip, url.original.keyword, host.name | WHERE failed_logins >= 5
```

---

### 13. `W-07` — Web Directory & Path Enumeration (404 Burst)
- **Rule ID / Kibana ID:** `W-07` / `abb76de1-c459-4e30-9151-a72523d3e57e` (`ES|QL Rule`, `5m` / `now-6m`)
- **Severity / Risk / ATT&CK:** `medium` / `47` / `T1046` | **Validation / Alerts / Normalizer:** `Live Positive Validated` / `3` / `Pydantic PASS post-hardening (2/3; 1 pre-hardening quarantined)`
- **Explanation:** Counts distinct HTTP `404` URIs (`>=15` in `6m`) per `src_ip`, excluding static assets (`.css`, `.js`, `.png`, `.jpg`, `.ico`). Validated live via 16 distinct `/dvwa/siem_dir_probe_*` requests (`0` FPs on normal browsing).

```sql
FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log_source.keyword == "apache_access" AND http.response.status_code == 404 AND NOT url.original LIKE "*.css*" AND NOT url.original LIKE "*.js*" AND NOT url.original LIKE "*.png*" AND NOT url.original LIKE "*.jpg*" AND NOT url.original LIKE "*.ico*" | EVAL src_ip = source.ip.keyword | STATS distinct_paths = COUNT_DISTINCT(url.original.keyword), total_404 = COUNT(*) BY src_ip, host.name | WHERE distinct_paths >= 15
```
