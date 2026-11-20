
from datetime import datetime, timezone
from pathlib import Path

from app.schemas.alerts import AlertSchema, Source, Target
from app.modules.agents.network.agent import investigate_network
from app.modules.agents.network.repository import DummyNetworkRepository


def main():
    fixture_path = (
        Path(__file__).resolve().parents[4]
        / "tests"
        / "fixtures"
        / "network"
        / "host_scan.json"
    )

    repository = DummyNetworkRepository(fixture_path)

    alert = AlertSchema(
        alert_id="ALT-HOST-001",
        rule_id="RULE-HOST-SCAN",
        rule_type="network",
        alert_type="host_scan",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 11, 0, 10,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.0.2.10"),
        target=Target(ip="192.0.2.21"),
    )

    result = investigate_network(
        alert=alert,
        repository=repository,
    )

    print("\n=== HOST SCAN INVESTIGATION RESULT ===")
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
