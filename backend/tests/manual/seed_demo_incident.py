"""Seed a demo Incident with RecommendedActions into PostgreSQL for UI/API testing."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.core.config import get_settings
from app.core.db import close_db_pool, init_db_pool
from app.modules.correlation.repositories.factory import create_findings_repository
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction


async def main() -> None:
    settings = get_settings()
    if not settings.durable_enabled:
        raise RuntimeError("DATABASE_URL must be configured to seed Postgres.")

    pool = await init_db_pool(settings.database_url)
    try:
        repo = create_findings_repository(postgres_pool=pool)
        existing = await repo.get_incident("INC-DEMO-001")
        if existing is not None:
            print("INC-DEMO-001 already exists in PostgreSQL.")
            return

        now = datetime.now(timezone.utc)
        incident = IncidentRecord(
            incident_id="INC-DEMO-001",
            title="SSH Brute Force & Web Probe on web-server",
            status="OPEN",
            severity="HIGH",
            confidence=0.92,
            confidence_rationale="Correlated web scan and repeated SSH auth failures from 185.220.101.42.",
            agent_sources=["web", "network"],
            first_observed_time=now,
            last_observed_time=now,
            summary=(
                "External host 185.220.101.42 probed DVWA endpoints on web-server "
                "and attempted SSH brute-force logins."
            ),
            confirmed_facts=[
                "Multiple HTTP 404/403 probes against DVWA on web-server.",
                "Repeated failed SSH authentication attempts from 185.220.101.42.",
            ],
            impact_assessment="No confirmed compromise; active reconnaissance and brute force.",
            recommended_actions=[
                RecommendedAction(
                    action_id="ACT-DEMO-BLOCK",
                    incident_id="INC-DEMO-001",
                    action_type="TEMPORARY_IP_BLOCK",
                    name="Temporarily block 185.220.101.42 on web-server",
                    description="Drop inbound traffic from 185.220.101.42 using iptables.",
                    target="185.220.101.42",
                    reason="Confirmed brute-force and web probing source.",
                    confidence=0.92,
                ),
                RecommendedAction(
                    action_id="ACT-DEMO-TELEM",
                    incident_id="INC-DEMO-001",
                    action_type="COLLECT_ADDITIONAL_TELEMETRY",
                    name="Collect live process telemetry on web-server",
                    description="Inspect running processes on web-server for suspicious shells.",
                    target="web-server",
                    reason="Verify no post-exploitation process is running.",
                    confidence=0.85,
                ),
                RecommendedAction(
                    action_id="ACT-DEMO-DOC",
                    incident_id="INC-DEMO-001",
                    action_type="DOCUMENT_AND_CLOSE",
                    name="Document containment outcome and close",
                    description="Record final analyst notes once containment is verified.",
                    target="web-server",
                    reason="Standard SOC closure step.",
                    confidence=0.95,
                ),
            ],
        )
        await repo.create_incident(incident)
        print("Seeded INC-DEMO-001 into PostgreSQL with 3 recommended actions.")
    finally:
        await close_db_pool()


if __name__ == "__main__":
    asyncio.run(main())
