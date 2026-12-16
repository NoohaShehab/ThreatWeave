"""Data contracts for findings, evidence references, and Correlator inputs."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.orchestration.models import (
    AgentExecutionRecord,
    FollowUpDecision,
    OrchestratorResult,
    OrchestratorStatus,
)
from app.schemas.alerts import AlertSchema


class EvidenceReference(BaseModel):
    """Traceable reference to an original telemetry or agent evidence item."""

    evidence_id: str
    agent_id: str
    result_id: str | None = None
    alert_id: str
    timestamp: datetime | None = None
    summary: str = ""
    raw_ref: dict[str, Any] = Field(default_factory=dict)
    # Provenance for follow-up investigations: the originating result that
    # triggered this follow-up and the orchestrator round that produced it.
    source_result_id: str | None = None
    orchestrator_round: int | None = None


class EntitySummary(BaseModel):
    """Normalized entities extracted from an investigation for context & search."""

    source_ips: list[str] = Field(default_factory=list)
    destination_ips: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    alert_types: list[str] = Field(default_factory=list)

    def all_ips(self) -> list[str]:
        return list(dict.fromkeys([*self.source_ips, *self.destination_ips]))


class NormalizedFinding(BaseModel):
    """Normalized investigation finding persisted and compared across correlation runs."""

    finding_id: str
    alert_id: str
    result_id: str | None = None
    agent_id: str
    agent_key: str | None = None
    orchestrator_status: OrchestratorStatus
    result_status: str = "UNKNOWN"
    alert_type: str | None = None
    rule_id: str | None = None
    rule_type: str | None = None
    severity: str | None = None
    event_time: datetime | None = None
    event_time_source: Literal["alert", "evidence", "details", "missing"] = "missing"
    ingestion_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    clock_skew_note: str | None = None
    findings: list[str] = Field(default_factory=list)
    evidence_refs: list[EvidenceReference] = Field(default_factory=list)
    entities: EntitySummary = Field(default_factory=EntitySummary)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    agent_recommended_actions: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = ""
    incident_id: str | None = None
    correlation_status: Literal["ASSIGNED", "UNASSIGNED", "UNCERTAIN"] = "UNASSIGNED"

    @field_validator("confidence", mode="before")
    @classmethod
    def _clamp_or_validate_confidence(cls, value: Any) -> float:
        num = float(value)
        if num < 0.0 or num > 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        return num

    @field_validator("ingestion_time", mode="before")
    @classmethod
    def _normalize_ingestion_time(cls, value: Any) -> Any:
        if isinstance(value, datetime) and (value.tzinfo is None or value.utcoffset() is None):
            return value.replace(tzinfo=timezone.utc)
        return value


class CorrelatorInput(BaseModel):
    """Canonical Correlator input wrapping the final Orchestrator output."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    orchestrator_result: OrchestratorResult
    alert: AlertSchema | None = None
    ingestion_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_run_id: str | None = None
    # Durable identity of the originating queue investigation (e.g. Worker
    # investigation_id), when the caller supplies one. Traceability only:
    # never invented here, and no separate database column is required
    # because it is carried inside persisted finding/result JSON details.
    investigation_id: str | None = None

    @field_validator("ingestion_time", mode="before")
    @classmethod
    def _normalize_input_ingestion_time(cls, value: Any) -> Any:
        if isinstance(value, datetime) and (value.tzinfo is None or value.utcoffset() is None):
            return value.replace(tzinfo=timezone.utc)
        return value

    @classmethod
    def from_orchestrator_output(
        cls,
        output: OrchestratorResult | dict[str, Any],
        *,
        alert: AlertSchema | None = None,
        ingestion_time: datetime | None = None,
        correlation_run_id: str | None = None,
        investigation_id: str | None = None,
    ) -> CorrelatorInput:
        """Accept either OrchestratorResult or run_orchestrator() dict envelope."""
        envelope_investigation_id: str | None = None
        if isinstance(output, OrchestratorResult):
            orch_result = output
        elif isinstance(output, dict):
            raw_inv = output.get("investigation_id")
            if isinstance(raw_inv, str) and raw_inv.strip():
                envelope_investigation_id = raw_inv.strip()
            if "report" in output and isinstance(output["report"], dict):
                orch_result = OrchestratorResult.model_validate(output["report"])
            else:
                orch_result = OrchestratorResult.model_validate(output)
        else:
            raise ValueError(
                "output must be an OrchestratorResult or a serialized orchestrator dict."
            )

        resolved_ingestion = ingestion_time or datetime.now(timezone.utc)
        if resolved_ingestion.tzinfo is None or resolved_ingestion.utcoffset() is None:
            resolved_ingestion = resolved_ingestion.replace(tzinfo=timezone.utc)

        return cls(
            orchestrator_result=orch_result,
            alert=alert,
            ingestion_time=resolved_ingestion,
            correlation_run_id=correlation_run_id,
            investigation_id=investigation_id or envelope_investigation_id,
        )


class OrchestratorContextSummary(BaseModel):
    """Summary of Orchestrator execution metadata preserved for incident reporting."""

    investigation_id: str | None = None
    alert_id: str
    status: OrchestratorStatus
    rounds_executed: int = 0
    followup_rounds_executed: int = 0
    retry_required: bool = False
    stop_reason: str | None = None
    stopped_at_stage: str | None = None
    outcomes: list[AgentExecutionRecord] = Field(default_factory=list)
    followup_decisions: list[FollowUpDecision] = Field(default_factory=list)
    # Diagnostics for results rejected at the Correlator boundary (e.g.
    # identity-mismatched payloads). Never silently discarded.
    validation_warnings: list[str] = Field(default_factory=list)
