
from datetime import datetime, timezone
from pathlib import Path

from app.schemas.alerts import AlertSchema, Source, Target

from app.modules.agents.network.agent import (
    investigate_network,
)
from app.modules.agents.network.repository import (
    DummyNetworkRepository,
)


def main():
    # Dummy logs for our current port-scan scenario
    fixture_path = (
        Path(__file__).resolve().parents[4]
        / "tests"
        / "fixtures"
        / "network"
        / "port_scan.json"
    )

    repository = DummyNetworkRepository(fixture_path)

    # Simulate an alert coming from ThreatWeave
    alert = AlertSchema(
        alert_id="ALT-NET-001",
        rule_id="RULE-PORT-SCAN",
        rule_type="network",
        alert_type="port_scan",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 10, 0, 10,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.0.2.10"),
        target=Target(ip="192.0.2.20"),
    )

    # This is the entry point the Orchestrator will use
    result = investigate_network(
        alert=alert,
        repository=repository,
    )

    print("\n=== NETWORK AGENT RESULT ===")
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
