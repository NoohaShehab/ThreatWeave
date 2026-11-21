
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
        / "possible_exfiltration.json"
    )

    repository = DummyNetworkRepository(fixture_path)

    alert = AlertSchema(
        alert_id="ALT-EXFIL-001",
        rule_id="RULE-POSSIBLE-EXFIL",
        rule_type="network",
        alert_type="possible_exfiltration",
        severity="medium",
        timestamp=datetime(
            2026, 11, 20, 14, 0,
            tzinfo=timezone.utc,
        ),
        source=Source(ip="192.168.1.10"),
        target=Target(ip="203.0.113.50"),
    )

    result = investigate_network(
        alert=alert,
        repository=repository,
    )

    print("\n=== POSSIBLE DATA EXFILTRATION RESULT ===")
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
