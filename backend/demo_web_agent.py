
import json
from datetime import datetime, timezone

from app.schemas.alerts import AlertSchema
from app.modules.agents.web.agent import investigate_web_alert
from app.modules.agents.web.data.Http_events import DUMMY_HTTP_EVENTS


def create_alert(rule_type, alert_type):
    return AlertSchema(
        alert_id="ALERT-DEMO-001",
        rule_id="RULE-DEMO-001",
        rule_type=rule_type,
        alert_type=alert_type,
        severity="HIGH",
        timestamp=datetime.now(timezone.utc),
        source={"ip": "10.0.0.10"},
        target={"ip": "10.0.0.1"},
        evidence=[],
        details={},
    )


def run_demo():
    print("\n" + "=" * 60)
    print("THREATWEAVE - WEB AGENT INVESTIGATION")
    print("=" * 60)

    # SQL Injection alert
    alert = create_alert("SQLI", "SQL_INJECTION")

    # Two related SQL Injection events
    events = [
        DUMMY_HTTP_EVENTS[0],
        DUMMY_HTTP_EVENTS[3],
    ]

    print("\n[1] Incoming Alert:")
    print(f"Alert ID: {alert.alert_id}")
    print(f"Type: {alert.alert_type}")
    print(f"Severity: {alert.severity}")

    print("\n[2] Running Web Agent...")

    result = investigate_web_alert(alert, events)

    print("\n[3] Investigation Result:")
    print(json.dumps(
        result.model_dump(mode="json"),
        indent=2,
        ensure_ascii=False,
    ))

    print("\n" + "=" * 60)
    print("INVESTIGATION FINISHED")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()
