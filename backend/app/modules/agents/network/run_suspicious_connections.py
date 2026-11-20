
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
        / "suspicious_connections.json"
    )

    repository = DummyNetworkRepository(fixture_path)

    alert = AlertSchema(
        alert_id="ALT-SUSP-001",
        rule_id="RULE-SUSPICIOUS-CONNECTION",
        rule_type="network",
        alert_type="suspicious_connection",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 12, 0, 5,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.0.2.10"),
        target=Target(ip="192.0.2.20"),
    )

    result = investigate_network(
        alert=alert,
        repository=repository,
    )

    print("\n=== INVESTIGATION RESULT ===")
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
