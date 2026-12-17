"""Manual smoke-test script for the ThreatWeave Response / Action Agent."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from app.core.config import get_settings
from app.modules.agents.response import ResponseAgent
from app.modules.approvals.repository import InMemoryActionExecutionRepository
from app.modules.approvals.service import ApprovalService
from app.modules.correlation.repositories.mock_repository import MockFindingsRepository
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.recommendations import RecommendedAction
from app.modules.tool_management import create_execution_adapter


async def main() -> None:
    get_settings()
    with tempfile.TemporaryDirectory() as tmp_dir:
        repo = MockFindingsRepository(file_path=Path(tmp_dir) / "correlation.json")
        incident = IncidentRecord(
            incident_id="INC-MANUAL-001",
            title="SSH Brute Force & Lateral Probe",
            status="OPEN",
            severity="HIGH",
            confidence=0.91,
            summary="Attacker 185.220.101.42 performed SSH brute force against web-01.",
            recommended_actions=[
                RecommendedAction(
                    action_id="ACT-BLOCK-01",
                    incident_id="INC-MANUAL-001",
                    action_type="TEMPORARY_IP_BLOCK",
                    name="Block attacker IP 185.220.101.42",
                    description="Block inbound traffic from 185.220.101.42 on perimeter.",
                    target="185.220.101.42",
                    reason="Confirmed high-volume SSH brute-force attempts.",
                    confidence=0.91,
                )
            ],
        )
        await repo.create_incident(incident)

        adapter = create_execution_adapter()
        service = ApprovalService(
            findings_repository=repo,
            execution_repository=InMemoryActionExecutionRepository(),
            runner=ResponseAgent(adapter=adapter),
        )

        print(f"=== RUNNING RESPONSE AGENT (mode={adapter.mode}) ===")
        action, execution = await service.approve_and_execute(
            incident_id="INC-MANUAL-001",
            action_id="ACT-BLOCK-01",
            decided_by="soc_analyst_demo",
            decision_reason="Approved during manual smoke test",
            parameters={"ttl_seconds": 3600},
        )
        print("\n--- APPROVED & EXECUTED ---")
        print(execution.model_dump_json(indent=2))

        _, rolled_back = await service.rollback_action(
            incident_id="INC-MANUAL-001",
            action_id="ACT-BLOCK-01",
            requested_by="soc_analyst_demo",
            reason="Manual smoke test rollback",
        )
        print("\n--- ROLLED BACK ---")
        print(rolled_back.model_dump_json(indent=2))


if __name__ == "__main__":
    asyncio.run(main())
