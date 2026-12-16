"""LangGraph state and dependency injection container for the Correlator."""
from __future__ import annotations

from datetime import datetime
import os
from pathlib import Path
from typing import Any, TypedDict

from pydantic import BaseModel, ConfigDict, Field

from app.modules.correlation.llm import (
    CorrelatorLLMConfig,
    CorrelatorLLMRouterProtocol,
)
from app.modules.correlation.repositories.base import FindingsRepository
from app.modules.correlation.schemas.findings import (
    CorrelatorInput,
    NormalizedFinding,
    OrchestratorContextSummary,
)
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    UncertainRelationship,
)
from app.modules.correlation.schemas.reports import (
    CorrelationDecisionDraft,
    CorrelationResult,
    CorrelatorLLMProviderEvent,
    CorrelatorStatus,
    SearchExecutionRecord,
)
from app.modules.correlation.services.search_service import CorrelationSearchConfig
from app.modules.correlation.services.validation_service import ValidatedCorrelationPlan


def _default_max_tool_rounds() -> int:
    raw = os.getenv("CORRELATION_MAX_TOOL_ROUNDS", "3").strip()
    try:
        val = int(raw)
    except ValueError:
        return 3
    return max(0, min(10, val))


def _default_tool_timeout() -> float:
    raw = os.getenv("CORRELATION_TOOL_TIMEOUT", "10").strip()
    try:
        val = float(raw)
    except ValueError:
        return 10.0
    return val if val > 0 else 10.0


class CorrelatorDependencies(BaseModel):
    """Dependency injection container for storage, search config, reports, and LLMs."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    repository: FindingsRepository | None = None
    storage_backend: str | None = None
    postgres_pool: Any | None = None
    mock_file_path: str | Path | None = None
    reports_dir: str | Path | None = None
    search_config: CorrelationSearchConfig | None = None
    llm_config: CorrelatorLLMConfig | None = None
    llm_router: CorrelatorLLMRouterProtocol | None = None
    groq_client: Any | None = None
    gemini_client: Any | None = None
    litellm_client: Any | None = None
    enable_tool_calling: bool | None = None  # None = auto (enabled for BaseChatModel)
    max_tool_rounds: int = Field(default_factory=_default_max_tool_rounds, ge=0, le=10)
    max_tool_calls: int = Field(default=20, ge=1, le=100)
    tool_timeout_seconds: float = Field(default_factory=_default_tool_timeout, gt=0)


class CorrelatorState(TypedDict):
    """LangGraph workflow state for the ThreatWeave Correlator."""

    correlator_input: CorrelatorInput
    investigation_id: str | None
    correlation_run_id: str
    idempotency_key: str
    idempotent_replay_result: CorrelationResult | None
    partial_recovery_mode: bool
    context_summary: OrchestratorContextSummary | None
    new_findings: list[NormalizedFinding]
    anchor_time: datetime | None
    anchor_time_missing: bool
    search_round: int
    tool_rounds_used: int
    requested_lookback_seconds: int | None
    search_justification: str
    search_entities: list[str]
    candidate_findings: list[NormalizedFinding]
    candidate_incidents: list[IncidentRecord]
    search_history: list[SearchExecutionRecord]
    tool_observations: list[dict[str, Any]]
    decision_draft: CorrelationDecisionDraft | None
    validated_plan: ValidatedCorrelationPlan | None
    incidents: list[IncidentRecord]
    created_incident_ids: list[str]
    updated_incident_ids: list[str]
    unassigned_findings: list[NormalizedFinding]
    uncertain_relationships: list[UncertainRelationship]
    merge_recommendations: list[MergeRecommendation]
    llm_events: list[CorrelatorLLMProviderEvent]
    warnings: list[str]
    errors: list[str]
    status: CorrelatorStatus
    llm_failed: bool
    needs_search_expansion: bool
