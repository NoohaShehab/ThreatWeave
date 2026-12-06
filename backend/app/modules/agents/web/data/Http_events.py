
DUMMY_HTTP_EVENTS = [
    # 1. SQL Injection Attempt
    {
        "event_id": "WEB-EVENT-001",
        "source_ip": "192.0.2.10",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:00:00Z",
        "request": {
            "method": "GET",
            "url": "/products?id=1%27%20OR%20%271%27=%271",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {"status_code": 200, "size": 1250}
    },

    # 2. XSS Attempt
    {
        "event_id": "WEB-EVENT-002",
        "source_ip": "192.0.2.15",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:05:00Z",
        "request": {
            "method": "GET",
            "url": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {"status_code": 200, "size": 980}
    },

    # 3. Path Traversal Attempt
    {
        "event_id": "WEB-EVENT-003",
        "source_ip": "192.0.2.20",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:10:00Z",
        "request": {
            "method": "GET",
            "url": "/download?file=../../etc/passwd",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {"status_code": 403, "size": 250}
    },

    # 4. SQLi with database error indicator
    {
        "event_id": "WEB-EVENT-004",
        "source_ip": "192.0.2.10",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:01:00Z",
        "request": {
            "method": "GET",
            "url": "/products?id=1%27%20UNION%20SELECT%20NULL--",
            "headers": {"User-Agent": "sqlmap/1.8"},
            "body": None
        },
        "response": {
            "status_code": 500,
            "size": 420,
            "body_excerpt": "Database query error"
        }
    },

    # 5. XSS payload reflected in response
    {
        "event_id": "WEB-EVENT-005",
        "source_ip": "192.0.2.15",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:06:00Z",
        "request": {
            "method": "GET",
            "url": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {
            "status_code": 200,
            "size": 1100,
            "body_excerpt": "Search results for <script>alert(1)</script>"
        }
    },

    # 6. Path Traversal blocked
    {
        "event_id": "WEB-EVENT-006",
        "source_ip": "192.0.2.20",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:11:00Z",
        "request": {
            "method": "GET",
            "url": "/download?file=..%2F..%2Fetc%2Fshadow",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {
            "status_code": 403,
            "size": 250,
            "body_excerpt": "Access denied"
        }
    },

    # 7. LFI Attempt
    {
        "event_id": "WEB-EVENT-007",
        "source_ip": "192.0.2.25",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:15:00Z",
        "request": {
            "method": "GET",
            "url": "/page?template=../../../../etc/passwd",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {"status_code": 404, "size": 300}
    },

    # 8. Suspicious HTTP behavior
    {
        "event_id": "WEB-EVENT-008",
        "source_ip": "192.0.2.30",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:20:00Z",
        "request": {
            "method": "TRACE",
            "url": "/admin",
            "headers": {"User-Agent": "UnknownClient/1.0"},
            "body": None
        },
        "response": {"status_code": 405, "size": 180}
    },

    # 9. Normal request
    {
        "event_id": "WEB-EVENT-009",
        "source_ip": "192.0.2.40",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:25:00Z",
        "request": {
            "method": "GET",
            "url": "/products?id=15",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {"status_code": 200, "size": 1500}
    },

    # 10. Repeated suspicious requests
    {
        "event_id": "WEB-EVENT-010",
        "source_ip": "192.0.2.50",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:30:00Z",
        "request": {
            "method": "GET",
            "url": "/login?redirect=../../admin",
            "headers": {"User-Agent": "Scanner/1.0"},
            "body": None
        },
        "response": {"status_code": 403, "size": 200}
    },

    # 11. Suspicious POST request
    {
        "event_id": "WEB-EVENT-011",
        "source_ip": "192.0.2.50",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:30:05Z",
        "request": {
            "method": "POST",
            "url": "/login",
            "headers": {
                "User-Agent": "Scanner/1.0",
                "Content-Type": "application/x-www-form-urlencoded"
            },
            "body": "username=admin&password=test"
        },
        "response": {"status_code": 401, "size": 220}
    },

    # 12. LFI with suspicious response content
    {
        "event_id": "WEB-EVENT-012",
        "source_ip": "192.0.2.25",
        "target": "web-server-01",
        "timestamp": "2026-11-20T10:16:00Z",
        "request": {
            "method": "GET",
            "url": "/page?template=../../../../etc/passwd",
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": None
        },
        "response": {
            "status_code": 200,
            "size": 1800,
            "body_excerpt": "root:x:0:0:root:/root:/bin/bash"
        }
    }
]
