"""Generate and live-validate Phase 2 (N-01..N-05), Phase 3 (W-01..W-07), and Phase 4 (H-01..H-09) custom rules on ES 9.5.7."""
import json
import os
from es_client import SiemClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_esql_rule(rule_id, name, desc, severity, risk_score, index_list, interval, from_win, esql_query, tags, mitre_tactic, mitre_tech):
    return {
        "rule_id": rule_id,
        "name": name,
        "type": "esql",
        "language": "esql",
        "description": desc,
        "enabled": True,
        "severity": severity,
        "risk_score": risk_score,
        "index": index_list,
        "interval": interval,
        "from": from_win,
        "to": "now",
        "max_signals": 100,
        "query": esql_query,
        "tags": sorted(set(tags + ["custom", f"catalog:{rule_id}"])),
        "threat": [
            {
                "framework": "MITRE ATT&CK",
                "tactic": {"id": mitre_tactic["id"], "name": mitre_tactic["name"], "reference": f"https://attack.mitre.org/tactics/{mitre_tactic['id']}"},
                "technique": [{"id": mitre_tech["id"], "name": mitre_tech["name"], "reference": f"https://attack.mitre.org/techniques/{mitre_tech['id']}", "subtechnique": []}],
            }
        ],
    }


def make_query_rule(rule_id, name, desc, severity, risk_score, index_list, interval, from_win, lucene_query, tags, mitre_tactic, mitre_tech):
    return {
        "rule_id": rule_id,
        "name": name,
        "type": "query",
        "language": "lucene",
        "description": desc,
        "enabled": True,
        "severity": severity,
        "risk_score": risk_score,
        "index": index_list,
        "interval": interval,
        "from": from_win,
        "to": "now",
        "max_signals": 100,
        "query": lucene_query,
        "tags": sorted(set(tags + ["custom", f"catalog:{rule_id}"])),
        "threat": [
            {
                "framework": "MITRE ATT&CK",
                "tactic": {"id": mitre_tactic["id"], "name": mitre_tactic["name"], "reference": f"https://attack.mitre.org/tactics/{mitre_tactic['id']}"},
                "technique": [{"id": mitre_tech["id"], "name": mitre_tech["name"], "reference": f"https://attack.mitre.org/techniques/{mitre_tech['id']}", "subtechnique": []}],
            }
        ],
    }


TACTIC_DISCOVERY = {"id": "TA0007", "name": "Discovery"}
TACTIC_INITIAL = {"id": "TA0001", "name": "Initial Access"}
TACTIC_EXEC = {"id": "TA0002", "name": "Execution"}
TACTIC_CRED = {"id": "TA0006", "name": "Credential Access"}
TACTIC_PRIV = {"id": "TA0004", "name": "Privilege Escalation"}
TACTIC_PERSIST = {"id": "TA0003", "name": "Persistence"}
TACTIC_DEF = {"id": "TA0005", "name": "Defense Evasion"}

TECH_SCAN = {"id": "T1046", "name": "Network Service Discovery"}
TECH_EXPLOIT_PUB = {"id": "T1190", "name": "Exploit Public-Facing Application"}
TECH_BRUTE = {"id": "T1110", "name": "Brute Force"}
TECH_CMD = {"id": "T1059", "name": "Command and Scripting Interpreter"}
TECH_PRIVESC = {"id": "T1548", "name": "Abuse Elevation Control Mechanism"}
TECH_ACCT = {"id": "T1136", "name": "Create Account"}
TECH_PERSIST_SVC = {"id": "T1543", "name": "Create or Modify System Process"}
TECH_MOD_DEF = {"id": "T1562", "name": "Impair Defenses"}

CUSTOM_RULES = {
    "network": [
        # N-01 TCP Vertical Port Scan (per DS because source.ip is ip vs text+.keyword)
        make_esql_rule(
            "N-01-debian", "[N-01] TCP Vertical Port Scan (fs-srv-01)",
            "Detects one source attempting TCP connections across >=10 distinct ports in REJ/S0/RSTOS0/SH states on fs-srv-01.",
            "medium", 47, ["logs-debian-default"], "1m", "now-2m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND network.transport == "tcp" AND zeek.connection.state IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name == "fs-srv-01" | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 10',
            ["network", "zeek", "port-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        make_esql_rule(
            "N-01-webserver", "[N-01] TCP Vertical Port Scan (web-server)",
            "Detects one source attempting TCP connections across >=10 distinct ports in REJ/S0/RSTOS0/SH states on web-server.",
            "medium", 47, ["logs-webserver-default"], "1m", "now-2m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset.keyword == "zeek.connection" AND network.transport.keyword == "tcp" AND zeek.connection.state.keyword IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name.keyword == "web-server" | EVAL src_ip = source.ip.keyword, dst_ip = destination.ip.keyword | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY src_ip, dst_ip, observer.name.keyword | WHERE distinct_ports >= 10',
            ["network", "zeek", "port-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        # N-02 UDP Vertical Port Scan (excluding multicast/mDNS/SSDP/DHCP/NTP noise)
        make_esql_rule(
            "N-02-debian", "[N-02] UDP Vertical Port Scan (fs-srv-01)",
            "Detects one source probing >=6 distinct UDP ports in S0 state on fs-srv-01, excluding multicast/broadcast and mDNS/SSDP/NTP/DHCP.",
            "medium", 47, ["logs-debian-default"], "1m", "now-2m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND network.transport == "udp" AND zeek.connection.state == "S0" AND observer.name == "fs-srv-01" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT CIDR_MATCH(destination.ip, "224.0.0.0/4", "ff00::/8", "255.255.255.255/32") | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_probes = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 6',
            ["network", "zeek", "udp-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        make_esql_rule(
            "N-02-webserver", "[N-02] UDP Vertical Port Scan (web-server)",
            "Detects one source probing >=6 distinct UDP ports in S0 state on web-server, excluding multicast/broadcast and mDNS/SSDP/NTP/DHCP.",
            "medium", 47, ["logs-webserver-default"], "1m", "now-2m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset.keyword == "zeek.connection" AND network.transport.keyword == "udp" AND zeek.connection.state.keyword == "S0" AND observer.name.keyword == "web-server" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT destination.ip.keyword LIKE "224.*" AND NOT destination.ip.keyword LIKE "239.*" AND NOT destination.ip.keyword LIKE "ff02::*" | EVAL src_ip = source.ip.keyword, dst_ip = destination.ip.keyword | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_probes = COUNT(*) BY src_ip, dst_ip, observer.name.keyword | WHERE distinct_ports >= 6',
            ["network", "zeek", "udp-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        # N-03 Slow Port Scan (30m window, >=5 distinct ports)
        make_esql_rule(
            "N-03-debian", "[N-03] Slow Port Scan (fs-srv-01)",
            "Detects low-and-slow scanning across >=5 distinct ports over a 30-minute window on fs-srv-01.",
            "medium", 47, ["logs-debian-default"], "5m", "now-31m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 31 minutes | WHERE event.dataset == "zeek.connection" AND zeek.connection.state IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name == "fs-srv-01" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT CIDR_MATCH(destination.ip, "224.0.0.0/4", "ff00::/8") | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 5',
            ["network", "zeek", "slow-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        make_esql_rule(
            "N-03-webserver", "[N-03] Slow Port Scan (web-server)",
            "Detects low-and-slow scanning across >=5 distinct ports over a 30-minute window on web-server.",
            "medium", 47, ["logs-webserver-default"], "5m", "now-31m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 31 minutes | WHERE event.dataset.keyword == "zeek.connection" AND zeek.connection.state.keyword IN ("REJ", "S0", "RSTOS0", "SH") AND observer.name.keyword == "web-server" AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) AND NOT destination.ip.keyword LIKE "224.*" AND NOT destination.ip.keyword LIKE "239.*" AND NOT destination.ip.keyword LIKE "ff02::*" | EVAL src_ip = source.ip.keyword, dst_ip = destination.ip.keyword | STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY src_ip, dst_ip, observer.name.keyword | WHERE distinct_ports >= 5',
            ["network", "zeek", "slow-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        # N-04 Horizontal Port Scan (scoped by observer.name to prevent VMware promiscuous double-counting; checks internal lab subnets)
        make_esql_rule(
            "N-04-horizontal", "[N-04] Horizontal Port Scan Across Monitored Hosts",
            "Detects one source probing the same destination port across >=2 distinct monitored host IPs in 5m, scoped per observer sensor.",
            "medium", 47, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND zeek.connection.state IN ("REJ", "S0", "RSTOS0", "SH", "SF") AND observer.name == "fs-srv-01" AND destination.ip IN ("192.168.100.129", "192.168.100.130", "100.73.235.62", "100.90.215.105") AND NOT destination.port IN (53, 123, 5353) AND NOT source.ip IN ("192.168.100.129", "192.168.100.130", "100.73.235.62", "100.90.215.105") | STATS distinct_targets = COUNT_DISTINCT(destination.ip), attempts = COUNT(*) BY source.ip, destination.port, observer.name | WHERE distinct_targets >= 2',
            ["network", "zeek", "horizontal-scan"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        # N-05 Service Enumeration (multi-port SF/S1/SHR connections or distinct identified services by non-server source)
        make_esql_rule(
            "N-05-debian", "[N-05] Service Enumeration Activity (fs-srv-01)",
            "Detects a source connecting to >=3 distinct well-known/registered service ports (<10000) with >=2 identified protocols or >=4 probed service ports on fs-srv-01.",
            "low", 21, ["logs-debian-default"], "1m", "now-2m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset == "zeek.connection" AND observer.name == "fs-srv-01" AND destination.ip IN ("192.168.100.129", "100.73.235.62") AND destination.port < 10000 AND source.port != 9200 AND zeek.connection.state IN ("SF", "S1", "SHR", "RSTO", "RSTR") AND NOT source.ip IN ("192.168.100.129", "100.73.235.62") | STATS distinct_ports = COUNT_DISTINCT(destination.port), services = COUNT_DISTINCT(network.protocol), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name | WHERE distinct_ports >= 4 OR (distinct_ports >= 3 AND services >= 2)',
            ["network", "zeek", "service-enum"], TACTIC_DISCOVERY, TECH_SCAN
        ),
        make_esql_rule(
            "N-05-webserver", "[N-05] Service Enumeration Activity (web-server)",
            "Detects a source connecting to >=3 distinct well-known/registered service ports (<10000) with >=2 identified protocols or >=4 probed service ports on web-server.",
            "low", 21, ["logs-webserver-default"], "1m", "now-2m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE event.dataset.keyword == "zeek.connection" AND observer.name.keyword == "web-server" AND destination.ip.keyword IN ("192.168.100.130", "100.90.215.105") AND destination.port < 10000 AND source.port != 9200 AND zeek.connection.state.keyword IN ("SF", "S1", "SHR", "RSTO", "RSTR") AND NOT source.ip.keyword IN ("192.168.100.130", "100.90.215.105") | STATS distinct_ports = COUNT_DISTINCT(destination.port), services = COUNT_DISTINCT(network.protocol.keyword), total_conns = COUNT(*) BY source.ip.keyword, destination.ip.keyword, observer.name.keyword | WHERE distinct_ports >= 4 OR (distinct_ports >= 3 AND services >= 2)',
            ["network", "zeek", "service-enum"], TACTIC_DISCOVERY, TECH_SCAN
        ),
    ],
    "web": [
        # W-01 SQL Injection (Custom ModSecurity body + CRS SQLi rules complement Sigma SIG-W-01 GET URI rule)
        make_query_rule(
            "W-01", "[W-01] ModSecurity SQL Injection Detection (Body & CRS Rules)",
            "Detects SQL injection via ModSecurity CRS SQLi rule IDs (942xxx) or POST body SQLi indicators while ignoring normal DVWA navigation.",
            "high", 73, ["logs-webserver-default"], "1m", "now-2m",
            'log_source.keyword:modsecurity AND (modsecurity.rule_id.keyword:(942100 OR 942110 OR 942130 OR 942140 OR 942190 OR 942200 OR 942260 OR 942300 OR 942330 OR 942340 OR 942370 OR 942410 OR 942430 OR 942440) OR http.request.body.content:(*UNION*SELECT* OR *%271%27%3D%271* OR *%27+OR+%27* OR *1%3D1* OR *information_schema* OR *sleep%28*))',
            ["web", "modsecurity", "sqli"], TACTIC_INITIAL, TECH_EXPLOIT_PUB
        ),
        # W-02 Command Injection (ModSecurity body + CRS RCE 932xxx)
        make_query_rule(
            "W-02", "[W-02] ModSecurity Command Injection Detection",
            "Detects OS command injection attempts in ModSecurity POST request bodies or CRS RCE rules (932xxx).",
            "critical", 99, ["logs-webserver-default"], "1m", "now-2m",
            'log_source.keyword:modsecurity AND (modsecurity.rule_id.keyword:(932100 OR 932105 OR 932110 OR 932115 OR 932120 OR 932130 OR 932150 OR 932160) OR http.request.body.content:(*%3B* OR *%7C* OR *%26%26* OR *%60* OR *%24%28* OR *cmdi* OR *whoami* OR *cat%20%2Fetc*))',
            ["web", "modsecurity", "command-injection"], TACTIC_EXEC, TECH_CMD
        ),
        # W-03 Path Traversal / LFI (Apache + ModSecurity body + CRS 930xxx)
        make_query_rule(
            "W-03", "[W-03] Web Path Traversal & LFI Exploitation (Apache + ModSecurity)",
            "Detects path traversal and Local File Inclusion patterns across Apache URI and ModSecurity POST bodies.",
            "high", 73, ["logs-webserver-default"], "1m", "now-2m",
            'log_source.keyword:(apache_access OR modsecurity) AND (modsecurity.rule_id.keyword:(930100 OR 930110 OR 930120 OR 930130) OR url.original:(*..%2F* OR *..\\/* OR *%2e%2e%2f* OR *%2fetc%2fpasswd* OR *%2fetc%2fshadow* OR *php%3a%2f%2f*) OR http.request.body.content:(*..%2F* OR *..\\/* OR *%2Fetc%2Fpasswd* OR *php%3A%2F%2F*))',
            ["web", "modsecurity", "path-traversal", "lfi"], TACTIC_INITIAL, TECH_EXPLOIT_PUB
        ),
        # W-04 SSRF Attempt & Zeek Outbound Correlation (requires SSRF-specific destination/OAST correlation, never routine background traffic)
        make_esql_rule(
            "W-04", "[W-04] Suspicious SSRF Request & Outbound Zeek Correlation",
            "Detects HTTP requests carrying URL/SSRF parameter schemes, preserves originating src_ip, and correlates only SSRF-specific outbound Zeek connections (169.254.169.254) or OAST DNS lookups.",
            "high", 73, ["logs-webserver-default"], "1m", "now-10m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 10 minutes | EVAL is_ssrf_http = CASE((log_source.keyword == "apache_access" OR log_source.keyword == "modsecurity") AND (url.original LIKE "*http%3A%2F%2F*" OR url.original LIKE "*http://*" OR url.original LIKE "*file%3A%2F%2F*" OR url.original LIKE "*169.254.169.254*" OR http.request.body.content LIKE "*http%3A%2F%2F*" OR http.request.body.content LIKE "*169.254.169.254*"), 1, 0), req_src_ip = CASE((log_source.keyword == "apache_access" OR log_source.keyword == "modsecurity") AND (url.original LIKE "*http%3A%2F%2F*" OR url.original LIKE "*http://*" OR url.original LIKE "*file%3A%2F%2F*" OR url.original LIKE "*169.254.169.254*" OR http.request.body.content LIKE "*http%3A%2F%2F*" OR http.request.body.content LIKE "*169.254.169.254*"), source.ip.keyword, null), is_correlated_zeek = CASE((event.dataset.keyword == "zeek.connection" AND source.ip.keyword IN ("100.90.215.105", "192.168.100.130", "192.168.220.136") AND destination.ip.keyword == "169.254.169.254") OR (event.dataset.keyword == "zeek.dns" AND source.ip.keyword IN ("100.90.215.105", "192.168.100.130", "192.168.220.136") AND (dns.question.name.keyword LIKE "*.oastify.com" OR dns.question.name.keyword LIKE "*.interact.sh" OR dns.question.name.keyword LIKE "*.burpcollaborator.net")), 1, 0) | STATS http_ssrf_hits = SUM(is_ssrf_http), outbound_zeek_hits = SUM(is_correlated_zeek), src_ip = MAX(req_src_ip) BY host.name | WHERE http_ssrf_hits >= 1 | EVAL ssrf_classification = CASE(outbound_zeek_hits >= 1, "confirmed_ssrf_correlated", "unconfirmed_ssrf_attempt")',
            ["web", "ssrf", "correlation"], TACTIC_INITIAL, TECH_EXPLOIT_PUB
        ),
        # W-05 Suspicious File Upload (ModSecurity multipart excluding binary blob storage)
        make_query_rule(
            "W-05", "[W-05] Suspicious Web File Upload via ModSecurity",
            "Detects suspicious multipart file upload attempts (executable/script filenames or CRS 933xxx/upload markers) on web-server.",
            "high", 73, ["logs-webserver-default"], "1m", "now-2m",
            'log_source.keyword:modsecurity AND http.request.mime_type.keyword:*multipart* AND (modsecurity.rule_id.keyword:(933100 OR 933110 OR 933150 OR 933160 OR 933180) OR http.request.body.content:(*.php* OR *.phtml* OR *.sh* OR *application\\/x-php* OR *MODSEC_UPLOAD*))',
            ["web", "modsecurity", "file-upload"], TACTIC_PERSIST, TECH_EXPLOIT_PUB
        ),
        # W-06 Web Login Brute Force (DVWA returns 302 on both failed and valid login POSTs)
        make_esql_rule(
            "W-06", "[W-06] Web Application Login Brute Force (DVWA)",
            "Detects >=5 POST login attempts against login endpoints per source IP in 5m.",
            "medium", 47, ["logs-webserver-default"], "1m", "now-2m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log_source.keyword == "apache_access" AND http.request.method.keyword == "POST" AND url.original LIKE "*login.php*" | EVAL src_ip = source.ip.keyword | STATS failed_logins = COUNT(*) BY src_ip, url.original.keyword, host.name | WHERE failed_logins >= 5',
            ["web", "brute-force"], TACTIC_CRED, TECH_BRUTE
        ),
        # W-07 Web Directory Enumeration
        make_esql_rule(
            "W-07", "[W-07] Web Directory & Path Enumeration (404 Burst)",
            "Detects >=15 distinct HTTP 404 URI probes per source IP in 5m, excluding static asset extensions.",
            "medium", 47, ["logs-webserver-default"], "1m", "now-2m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log_source.keyword == "apache_access" AND http.response.status_code == 404 AND NOT url.original LIKE "*.css*" AND NOT url.original LIKE "*.js*" AND NOT url.original LIKE "*.png*" AND NOT url.original LIKE "*.jpg*" AND NOT url.original LIKE "*.ico*" | EVAL src_ip = source.ip.keyword | STATS distinct_paths = COUNT_DISTINCT(url.original.keyword), total_404 = COUNT(*) BY src_ip, host.name | WHERE distinct_paths >= 15',
            ["web", "dir-enum", "recon"], TACTIC_DISCOVERY, TECH_SCAN
        ),
    ],
    "host": [
        # H-01 SSH Brute Force (works on BOTH DS right now via ES|QL GROK + post-pipeline)
        make_esql_rule(
            "H-01-debian", "[H-01] SSH Brute Force (fs-srv-01)",
            "Detects >=5 failed SSH password / invalid user authentication attempts from a single IP against fs-srv-01 in 5m.",
            "high", 73, ["logs-debian-default"], "1m", "now-2m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log.syslog.appname IN ("sshd", "sshd-session") | GROK message "(?:Failed password for (?:invalid user )?%{USERNAME:auth_user}|Invalid user %{USERNAME:auth_user}) from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | STATS failed_attempts = COUNT(*), distinct_users = COUNT_DISTINCT(auth_user) BY src_ip, host.name | WHERE failed_attempts >= 5',
            ["host", "ssh", "brute-force"], TACTIC_CRED, TECH_BRUTE
        ),
        make_esql_rule(
            "H-01-webserver", "[H-01] SSH Brute Force (web-server)",
            "Detects >=5 failed SSH password / invalid user authentication attempts from a single IP against web-server in 5m.",
            "high", 73, ["logs-webserver-default"], "1m", "now-2m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 6 minutes | WHERE log.syslog.appname.keyword IN ("sshd", "sshd-session") | GROK message "(?:Failed password for (?:invalid user )?%{USERNAME:auth_user}|Invalid user %{USERNAME:auth_user}) from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | STATS failed_attempts = COUNT(*), distinct_users = COUNT_DISTINCT(auth_user) BY src_ip, host.name | WHERE failed_attempts >= 5',
            ["host", "ssh", "brute-force"], TACTIC_CRED, TECH_BRUTE
        ),
        # H-02 Successful SSH Login After Failures
        make_esql_rule(
            "H-02-debian", "[H-02] Successful SSH Login After Multiple Failures (fs-srv-01)",
            "Detects >=3 SSH failures followed chronologically by an Accepted SSH login from the same IP within 15m on fs-srv-01.",
            "high", 73, ["logs-debian-default"], "1m", "now-16m",
            'FROM logs-debian-default | WHERE @timestamp >= NOW() - 16 minutes | WHERE log.syslog.appname IN ("sshd", "sshd-session") | GROK message "(?:(?<fail_flag>Failed password for (?:invalid user )?|Invalid user )|(?<ok_flag>Accepted (?:password|publickey) for ))%{USERNAME:auth_user} from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | EVAL is_fail = CASE(fail_flag IS NOT NULL, 1, 0), is_ok = CASE(ok_flag IS NOT NULL, 1, 0), fail_ts = CASE(fail_flag IS NOT NULL, @timestamp, null), ok_ts = CASE(ok_flag IS NOT NULL, @timestamp, null) | STATS fails = SUM(is_fail), successes = SUM(is_ok), first_fail = MIN(fail_ts), last_success = MAX(ok_ts) BY src_ip, host.name | WHERE fails >= 3 AND successes >= 1 AND last_success > first_fail',
            ["host", "ssh", "credential-compromise"], TACTIC_INITIAL, TECH_BRUTE
        ),
        make_esql_rule(
            "H-02-webserver", "[H-02] Successful SSH Login After Multiple Failures (web-server)",
            "Detects >=3 SSH failures followed chronologically by an Accepted SSH login from the same IP within 15m on web-server.",
            "high", 73, ["logs-webserver-default"], "1m", "now-16m",
            'FROM logs-webserver-default | WHERE @timestamp >= NOW() - 16 minutes | WHERE log.syslog.appname.keyword IN ("sshd", "sshd-session") | GROK message "(?:(?<fail_flag>Failed password for (?:invalid user )?|Invalid user )|(?<ok_flag>Accepted (?:password|publickey) for ))%{USERNAME:auth_user} from %{IP:src_ip} port %{INT}" | WHERE src_ip IS NOT NULL | EVAL is_fail = CASE(fail_flag IS NOT NULL, 1, 0), is_ok = CASE(ok_flag IS NOT NULL, 1, 0), fail_ts = CASE(fail_flag IS NOT NULL, @timestamp, null), ok_ts = CASE(ok_flag IS NOT NULL, @timestamp, null) | STATS fails = SUM(is_fail), successes = SUM(is_ok), first_fail = MIN(fail_ts), last_success = MAX(ok_ts) BY src_ip, host.name | WHERE fails >= 3 AND successes >= 1 AND last_success > first_fail',
            ["host", "ssh", "credential-compromise"], TACTIC_INITIAL, TECH_BRUTE
        ),
        # H-03 Suspicious Sudo Activity (excludes benign routine sudo ethtool/whoami checks)
        make_query_rule(
            "H-03", "[H-03] Suspicious Sudo Privilege Activity",
            "Detects high-risk sudo commands (interactive root shells, sudoers/passwd/shadow/ssh modifications, or authentication failures).",
            "high", 73, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            '(log.syslog.appname:sudo OR log_source.keyword:sudo) AND (process.command_line:(*sudo\\ su* OR *sudo\\ -i* OR *sudo\\ -s* OR *\\/bin\\/bash* OR *\\/bin\\/sh* OR *visudo* OR *sudoers* OR *\\/etc\\/shadow* OR *authorized_keys* OR *useradd* OR *usermod*) OR message:(*authentication\\ failure* OR *incorrect\\ password\\ attempts* OR *NOT\\ in\\ sudoers*))',
            ["host", "sudo", "privesc"], TACTIC_PRIV, TECH_PRIVESC
        ),
        # H-04 New User Creation (Auditd + useradd/adduser syslog; complements SIG-H-01 & SIG-H-05)
        make_query_rule(
            "H-04", "[H-04] New User Account Creation (Cross-Host)",
            "Detects user account creation across Auditd and systemd/useradd logs on both fs-srv-01 and web-server.",
            "high", 73, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            '(auditd.log.record_type:ADD_USER OR (log.file.path:*audit.log AND message:(*type=ADD_USER* OR *\\/usr\\/sbin\\/useradd* OR *\\/usr\\/sbin\\/adduser*)) OR (log.syslog.appname:(useradd OR adduser) AND message:*new\\ user*))',
            ["host", "user-creation"], TACTIC_PERSIST, TECH_ACCT
        ),
        # H-05 Privilege Escalation (SUID/execve privesc, su to root, setuid/cap abuse)
        make_query_rule(
            "H-05", "[H-05] Host Privilege Escalation Indicators",
            "Detects Auditd SUID execution keys, PAM su-to-root escalation, or Sysmon/command setuid privilege escalation.",
            "high", 73, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            'auditd.log.key:suid_privesc_exec OR (log.syslog.appname:su AND message:(*\\(to\\ root\\)* OR *session\\ opened\\ for\\ user\\ root*)) OR (log.syslog.appname:sysmon AND message:(*<EventID>1<\\/EventID>* AND (*chmod\\ u\\+s* OR *chmod\\ 47* OR *setcap\\ *)))',
            ["host", "privesc"], TACTIC_PRIV, TECH_PRIVESC
        ),
        # H-06 Suspicious Process Execution (Sysmon EventID 1 + Auditd suspicious paths)
        make_query_rule(
            "H-06", "[H-06] Suspicious Process Execution (Sysmon EID 1 & Webshell/Tmp Paths)",
            "Detects execution from /tmp or /var/www, reverse shell commands, and www-data shell execution across Sysmon and Auditd.",
            "high", 73, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            '(log.syslog.appname:sysmon AND message:*<EventID>1<\\/EventID>* AND (sysmon.image:(\\/tmp\\/* OR \\/dev\\/shm\\/* OR \\/var\\/www\\/*) OR message:(*\\/dev\\/tcp\\/* OR *nc\\ -e* OR *python3\\ -c* OR *bash\\ -i* OR *base64\\ -d* OR *www-data*))) OR (auditd.log.record_type:SYSCALL AND (auditd.log.euid:33 OR auditd.log.exe:(\\/tmp\\/* OR \\/dev\\/shm\\/* OR \\/var\\/www\\/*)))',
            ["host", "sysmon", "execution"], TACTIC_EXEC, TECH_CMD
        ),
        # H-07 Persistence Detection (systemd services, cron jobs, ld.so.preload, authorized_keys)
        make_query_rule(
            "H-07", "[H-07] Host Persistence Mechanism Creation or Modification",
            "Detects creation or modification of systemd unit files, cron jobs, /etc/ld.so.preload, or SSH authorized_keys.",
            "high", 73, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            '(auditd.log.name:(\\/etc\\/systemd\\/system\\/* OR \\/etc\\/cron* OR \\/var\\/spool\\/cron\\/* OR \\/etc\\/ld.so.preload OR *authorized_keys*) AND auditd.log.nametype:(CREATE OR NORMAL)) OR (log.syslog.appname:sysmon AND message:((*<EventID>11<\\/EventID>* OR *<EventID>1<\\/EventID>*) AND (*\\/etc\\/systemd\\/system\\/* OR *\\/etc\\/cron* OR *ld.so.preload* OR *authorized_keys*)))',
            ["host", "persistence"], TACTIC_PERSIST, TECH_PERSIST_SVC
        ),
        # H-08 Sensitive File Modification (/etc/passwd, /etc/shadow, /etc/sudoers, /etc/ssh/sshd_config)
        make_query_rule(
            "H-08", "[H-08] Sensitive System Configuration File Access or Modification",
            "Detects Auditd/Sysmon access or modification targeting /etc/passwd, /etc/shadow, /etc/sudoers*, or /etc/ssh/sshd_config.",
            "high", 73, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            '(auditd.log.name:(\\/etc\\/shadow OR \\/etc\\/gshadow OR \\/etc\\/sudoers OR \\/etc\\/sudoers.d\\/* OR \\/etc\\/ssh\\/sshd_config) AND NOT auditd.log.exe:(\\/usr\\/sbin\\/sshd OR \\/usr\\/bin\\/sudo OR \\/usr\\/bin\\/passwd)) OR (log.file.path:*audit.log AND message:(*\\/etc\\/sudoers* OR *\\/etc\\/ssh\\/sshd_config* OR *\\/etc\\/shadow*))',
            ["host", "sensitive-files"], TACTIC_CRED, TECH_PRIVESC
        ),
        # H-09 Service Configuration Changes (Apache, SSHD, Auditd, Systemd, Filebeat; excludes system boot/shutdown auid=unset stops)
        make_query_rule(
            "H-09", "[H-09] Security & Service Configuration Modification",
            "Detects modifications to Apache2, SSHD, Auditd, or Filebeat configurations, or interactive stopping of security services.",
            "medium", 47, ["logs-debian-default", "logs-webserver-default"], "1m", "now-2m",
            '(auditd.log.name:(\\/etc\\/apache2\\/* OR \\/etc\\/audit\\/* OR \\/etc\\/filebeat\\/* OR \\/etc\\/ssh\\/sshd_config*) AND auditd.log.nametype:(CREATE OR DELETE)) OR (auditd.log.record_type:SERVICE_STOP AND auditd.log.unit:(auditd OR filebeat OR sysmon OR zeek OR apache2 OR ssh) AND NOT auditd.log.auid:unset)',
            ["host", "service-config"], TACTIC_DEF, TECH_MOD_DEF
        ),
    ],
}

client = SiemClient()
validation_summary = []

for domain, rules in CUSTOM_RULES.items():
    out_dir = os.path.join(ROOT, "rules", "custom", domain)
    os.makedirs(out_dir, exist_ok=True)
    for rule in rules:
        rid = rule["rule_id"]
        with open(os.path.join(out_dir, f"{rid}.json"), "w", encoding="utf-8") as f:
            json.dump(rule, f, indent=2)

        if rule["type"] == "esql":
            # Replace short 6m/10m/16m/31m window with 24h for dry-run check against existing lab telemetry
            q_24h = rule["query"].replace("6 minutes", "24 hours").replace("10 minutes", "24 hours").replace("16 minutes", "24 hours").replace("31 minutes", "24 hours")
            st_cur, res_cur = client.es("POST", "/_query", {"query": rule["query"]})
            st_24, res_24 = client.es("POST", "/_query", {"query": q_24h})
            ok = (st_cur == 200 and st_24 == 200)
            rows_cur = len(res_cur.get("values", [])) if st_cur == 200 else -1
            rows_24 = len(res_24.get("values", [])) if st_24 == 200 else -1
            err = None if ok else (res_cur if st_cur != 200 else res_24)
            validation_summary.append({"rule_id": rid, "domain": domain, "type": "esql", "valid": ok, "rows_current_window": rows_cur, "rows_24h": rows_24, "sample_24h": (res_24.get("values", [])[:2] if st_24 == 200 else []), "error": err})
            print(f"{'OK' if ok else 'ERR'}  {rid:18s} | esql  | cur={rows_cur:3d} | 24h={rows_24:3d} | {err or ''}")
        else:
            q_obj = {"query": {"bool": {"must": [{"query_string": {"query": rule["query"], "analyze_wildcard": True}}]}}}
            all_valid = True
            total_hits = 0
            per_ds = {}
            for ds in rule["index"]:
                vs, vr = client.es("POST", f"/{ds}/_validate/query", q_obj)
                cs, cr = client.es("POST", f"/{ds}/_search", {"size": 2, **q_obj, "sort": [{"@timestamp": "desc"}]})
                valid_ds = vr.get("valid", False)
                cnt = cr.get("hits", {}).get("total", {}).get("value", -1)
                all_valid = all_valid and valid_ds
                if cnt > 0:
                    total_hits += cnt
                per_ds[ds] = {"valid": valid_ds, "hits": cnt, "sample_ids": [h["_id"] for h in cr.get("hits", {}).get("hits", [])]}
            validation_summary.append({"rule_id": rid, "domain": domain, "type": "query", "valid": all_valid, "total_hits": total_hits, "per_ds": per_ds})
            print(f"{'OK' if all_valid else 'ERR'}  {rid:18s} | query | hits={total_hits:4d} | {per_ds}")

with open(os.path.join(ROOT, "catalog", "custom_rules_validation.json"), "w", encoding="utf-8") as f:
    json.dump(validation_summary, f, indent=2)
print("TOTAL CUSTOM RULE TARGETS:", len(validation_summary))
