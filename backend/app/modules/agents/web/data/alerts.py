
from datetime import datetime, timezone

from app.schemas.alerts import AlertSchema, Source, Target


DUMMY_ALERTS = [
    # 1. SQL Injection
    AlertSchema(
        alert_id="WEB-ALERT-001",
        rule_id="WEB-RULE-001",
        rule_type="web_attack",
        alert_type="SQLI_ATTEMPT",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc),
        source=Source(ip="192.0.2.10"),
        target=Target(asset="web-server-01"),
        evidence=["WEB-EVENT-001"],
        details={"endpoint": "/products"},
    ),

    # 2. XSS Attempt
    AlertSchema(
        alert_id="WEB-ALERT-002",
        rule_id="WEB-RULE-002",
        rule_type="web_attack",
        alert_type="XSS_ATTEMPT",
        severity="medium",
        timestamp=datetime(2026, 11, 20, 10, 5, tzinfo=timezone.utc),
        source=Source(ip="192.0.2.15"),
        target=Target(asset="web-server-01"),
        evidence=["WEB-EVENT-002"],
        details={"endpoint": "/search"},
    ),

    # 3. XSS Reflected
    AlertSchema(
        alert_id="WEB-ALERT-003",
        rule_id="WEB-RULE-003",
        rule_type="web_attack",
        alert_type="XSS_REFLECTED",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 6, tzinfo=timezone.utc),
        source=Source(ip="192.0.2.15"),
        target=Target(asset="web-server-01"),
        evidence=["WEB-EVENT-005"],
        details={"endpoint": "/search"},
    ),

    # 4. Path Traversal
    AlertSchema(
        alert_id="WEB-ALERT-004",
        rule_id="WEB-RULE-004",
        rule_type="web_attack",
        alert_type="PATH_TRAVERSAL_ATTEMPT",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 10, tzinfo=timezone.utc),
        source=Source(ip="192.0.2.20"),
        target=Target(asset="web-server-01"),
        evidence=["WEB-EVENT-003"],
        details={"endpoint": "/download"},
    ),

    # 5. Local File Inclusion
    AlertSchema(
        alert_id="WEB-ALERT-005",
        rule_id="WEB-RULE-005",
        rule_type="web_attack",
        alert_type="LFI_ATTEMPT",
        severity="high",
        timestamp=datetime(2026, 11, 20, 10, 15, tzinfo=timezone.utc),
        source=Source(ip="192.0.2.25"),
        target=Target(asset="web-server-01"),
        evidence=["WEB-EVENT-007", "WEB-EVENT-012"],
        details={"endpoint": "/page"},
    ),

    # 6. Suspicious HTTP Behavior
    AlertSchema(
        alert_id="WEB-ALERT-006",
        rule_id="WEB-RULE-006",
        rule_type="web_behavior",
        alert_type="SUSPICIOUS_HTTP_BEHAVIOR",
        severity="medium",
        timestamp=datetime(2026, 11, 20, 10, 20, tzinfo=timezone.utc),
        source=Source(ip="192.0.2.30"),
        target=Target(asset="web-server-01"),
        evidence=["WEB-EVENT-008"],
        details={"endpoint": "/admin"},
    ),
]
