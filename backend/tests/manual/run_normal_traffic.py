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
        / "normal_traffic.json"
    )

    repository = DummyNetworkRepository(fixture_path)

    alert = AlertSchema(
        alert_id="ALT-NORMAL-001",
        rule_id="RULE-NORMAL",
        rule_type="network",
        alert_type="normal_traffic",
        severity="low",
        timestamp=datetime(
            2026, 11, 20, 17, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="203.0.113.10"),
    )

    result = investigate_network(
        alert=alert,
        repository=repository,
    )

    print("\n=== NORMAL / INCONCLUSIVE TRAFFIC RESULT ===")
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()