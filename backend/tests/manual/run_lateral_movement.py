from datetime import datetime, timezone
from pathlib import Path

from app.schemas.alerts import AlertSchema, Source, Target
from app.modules.agents.network.agent import investigate_network
from app.modules.agents.network.repository import DummyNetworkRepository


def main():
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "fixtures"
        / "network"
        / "lateral_movement.json"
    )

    repository = DummyNetworkRepository(fixture_path)

    alert = AlertSchema(
        alert_id="ALT-LATERAL-001",
        rule_id="RULE-LATERAL",
        rule_type="network",
        alert_type="lateral_movement",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 16, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="192.168.1.20"),
    )

    result = investigate_network(
        alert=alert,
        repository=repository,
    )

    print("\n=== LATERAL MOVEMENT INVESTIGATION RESULT ===")
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()