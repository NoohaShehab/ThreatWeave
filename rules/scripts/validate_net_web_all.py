"""Comprehensive positive, negative, and regression tests for Network (SIG-N-01..06, N-01..05) and Web (SIG-W-01..06, W-01..07)."""
import http.cookiejar
import json
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

FS_IP = "192.168.100.129"
WEB_IP = "192.168.100.130"
DVWA_BASE = "http://100.90.215.105/dvwa"


def run_nslookup(domain: str, server: str) -> None:
    subprocess.run(
        ["nslookup", "-retry=1", "-timeout=1", domain, server],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=8,
    )


def tcp_probe(ip: str, port: int, timeout: float = 0.25) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((ip, port))
        return "open" if rc == 0 else f"err_{rc}"
    except Exception as e:
        return f"exc_{e}"
    finally:
        s.close()


def udp_probe(ip: str, port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"SIEM_UDP_VALIDATION_PROBE", (ip, port))
    finally:
        s.close()


def run_all() -> None:
    report = {"started_utc": datetime.now(timezone.utc).isoformat(), "network": {}, "web": {}}

    # --- 1. NETWORK & DNS NEGATIVE + POSITIVE ---
    # Negative DNS
    for srv in (FS_IP, WEB_IP):
        run_nslookup("example.com", srv)

    # Positive & Regression DNS (SIG-N-01..06)
    dns_domains = [
        ("SIG-N-01", "probe-test.oastify.com"),
        ("SIG-N-02", "pool.supportxmr.com"),
        ("SIG-N-03", "exampletest.onion"),
        ("SIG-N-04", "127.0.0.1.nip.io"),
        ("SIG-N-05", "api.telegram.org"),
        ("SIG-N-06", "mainnet-seed-0001.nkn.org"),
    ]
    for cid, dom in dns_domains:
        for srv in (FS_IP, WEB_IP):
            run_nslookup(dom, srv)
    report["network"]["dns_tested"] = [d[1] for d in dns_domains]

    # N-01 TCP Vertical Port Scan (12 closed/filtered ports -> REJ/S0) + N-03 Slow Scan (>=5 ports)
    tcp_ports = list(range(18001, 18013))
    for ip in (FS_IP, WEB_IP):
        for p in tcp_ports:
            tcp_probe(ip, p)
    report["network"]["tcp_scan_ports"] = tcp_ports

    # N-02 UDP Vertical Port Scan (8 unused ports -> S0)
    udp_ports = list(range(19001, 19009))
    for ip in (FS_IP, WEB_IP):
        for p in udp_ports:
            udp_probe(ip, p)
    report["network"]["udp_scan_ports"] = udp_ports

    # N-04 Horizontal Port Scan (same port 8443 across both monitored hosts)
    for ip in (FS_IP, WEB_IP):
        tcp_probe(ip, 8443)
    report["network"]["horizontal_port"] = 8443

    # N-05 Service Enumeration probe (multi-port connect attempts on standard ports)
    for p in (22, 80, 443, 8080):
        tcp_probe(WEB_IP, p, timeout=0.5)
        tcp_probe(FS_IP, p, timeout=0.5)

    # --- 2. WEB NEGATIVE + POSITIVE + REGRESSION ---
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.addheaders = [("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DetectionValidation/2.0")]

    # Login DVWA
    html = opener.open(f"{DVWA_BASE}/login.php", timeout=10).read().decode("utf-8", errors="replace")
    token = ""
    for line in html.splitlines():
        if "user_token" in line and "value=" in line:
            part = line.split("value=")[1]
            token = part.split("'")[1] if "'" in part else part.split('"')[1]
            break
    data = urllib.parse.urlencode({"username": "admin", "password": "password", "Login": "Login", "user_token": token}).encode()
    opener.open(urllib.request.Request(f"{DVWA_BASE}/login.php", data=data, method="POST"), timeout=10).read()

    # Negative web controls
    for p in ["/index.php", "/about.php", "/vulnerabilities/sqli/?id=1&Submit=Submit", "/vulnerabilities/xss_r/?name=Ahmed", "/vulnerabilities/fi/?page=include.php"]:
        opener.open(f"{DVWA_BASE}{p}", timeout=10).read()

    # Positive & Regression GET cases (SIG-W-01..06, W-03, W-04)
    get_cases = [
        ("SIG-W-01", "/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%201,2--&Submit=Submit", None),
        ("SIG-W-02", "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", None),
        ("SIG-W-03/W-03", "/vulnerabilities/fi/?page=../../../etc/passwd", None),
        ("SIG-W-04", "/about.php", "sqlmap/1.7-lab-validation"),
        ("SIG-W-05", "/.git/config", None),
        ("SIG-W-06", "/about.php?name=%7B%7B7%2A7%7D%7D", None),
        ("W-04", "/vulnerabilities/fi/?page=http://169.254.169.254/latest/meta-data/", None),
    ]
    for cid, p, ua in get_cases:
        req = urllib.request.Request(f"{DVWA_BASE}{p}")
        if ua:
            req.add_header("User-Agent", ua)
        try:
            opener.open(req, timeout=10).read()
        except urllib.error.HTTPError:
            pass

    # W-01 POST SQLi body
    post_sqli = urllib.parse.urlencode({"id": "1' UNION SELECT 1,2--", "Submit": "Submit"}).encode()
    opener.open(urllib.request.Request(f"{DVWA_BASE}/about.php", data=post_sqli, method="POST"), timeout=10).read()

    # W-02 POST Command Injection body
    post_cmdi = urllib.parse.urlencode({"ip": "127.0.0.1;whoami", "Submit": "Submit"}).encode()
    opener.open(urllib.request.Request(f"{DVWA_BASE}/about.php", data=post_cmdi, method="POST"), timeout=10).read()

    # W-05 Multipart File Upload (non-destructive POST to about.php with .php filename)
    boundary = "----SIEMValidationBoundary7d9"
    mp_body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="uploaded"; filename="validation_probe.php"\r\n'
        f"Content-Type: application/x-php\r\n\r\n"
        f"<?php /* MODSEC_UPLOAD harmless validation */ ?>\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    mp_req = urllib.request.Request(f"{DVWA_BASE}/about.php", data=mp_body, method="POST")
    mp_req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    opener.open(mp_req, timeout=10).read()

    # W-06 Web Login Brute Force (6 failed POSTs to /dvwa/login.php with invalid password)
    cj_bf = http.cookiejar.CookieJar()
    bf_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj_bf))
    for i in range(6):
        bf_data = urllib.parse.urlencode({"username": "admin", "password": f"wrongpass_{i}", "Login": "Login", "user_token": "invalid"}).encode()
        bf_opener.open(urllib.request.Request(f"{DVWA_BASE}/login.php", data=bf_data, method="POST"), timeout=10).read()

    # W-07 Web Directory Enumeration (16 distinct 404 URIs)
    for i in range(1, 17):
        try:
            opener.open(f"{DVWA_BASE}/siem_dir_probe_{i:02d}/", timeout=10).read()
        except urllib.error.HTTPError:
            pass

    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    run_all()
