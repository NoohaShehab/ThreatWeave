"""Run controlled Positive & Negative Web validation tests for Batch 1 (SIG-W-01..SIG-W-05)."""
import http.cookiejar
import json
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE = "http://100.90.215.105/dvwa"


def run_web_tests() -> dict:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.addheaders = [("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DetectionValidation/1.0")]

    # 1. Fetch login.php to extract user_token & PHPSESSID
    resp = opener.open(f"{BASE}/login.php", timeout=10)
    html = resp.read().decode("utf-8", errors="replace")
    token = ""
    for line in html.splitlines():
        if "user_token" in line and "value=" in line:
            part = line.split("value=")[1]
            token = part.split("'")[1] if "'" in part else part.split('"')[1]
            break

    # 2. Authenticate to DVWA lab (harmless lab credentials)
    data = urllib.parse.urlencode({"username": "admin", "password": "password", "Login": "Login", "user_token": token}).encode()
    req = urllib.request.Request(f"{BASE}/login.php", data=data, method="POST")
    login_resp = opener.open(req, timeout=10)
    _ = login_resp.read()

    t_start = datetime.now(timezone.utc).isoformat()
    results = {"started_utc": t_start, "negative": [], "positive": []}

    # 3. Negative Tests (normal browsing, must NOT trigger alerts)
    neg_paths = [
        "/index.php",
        "/about.php",
        "/vulnerabilities/sqli/?id=1&Submit=Submit",
        "/vulnerabilities/xss_r/?name=Ahmed",
        "/vulnerabilities/fi/?page=include.php",
    ]
    for p in neg_paths:
        r = opener.open(f"{BASE}{p}", timeout=10)
        results["negative"].append({"path": p, "status": r.status})

    # 4. Positive Tests (safe non-destructive patterns matching Batch 1 Sigma rules)
    pos_cases = [
        ("SIG-W-01", "/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%201,2--&Submit=Submit", None),
        ("SIG-W-02", "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", None),
        ("SIG-W-03", "/vulnerabilities/fi/?page=../../../etc/passwd", None),
        ("SIG-W-04", "/about.php", "sqlmap/1.7-lab-validation"),
        ("SIG-W-05", "/.git/config", None),
    ]
    for cid, p, ua in pos_cases:
        req = urllib.request.Request(f"{BASE}{p}")
        if ua:
            req.add_header("User-Agent", ua)
        try:
            r = opener.open(req, timeout=10)
            st = r.status
        except urllib.error.HTTPError as e:
            st = e.code
        results["positive"].append({"catalog_id": cid, "path": p, "ua": ua, "status": st})

    results["finished_utc"] = datetime.now(timezone.utc).isoformat()
    print(json.dumps(results, indent=2))
    return results


if __name__ == "__main__":
    run_web_tests()
