"""Storage repository protocol and exceptions for the Correlator.

All operations are asynchronous: the production PostgreSQL implementation
uses the shared asyncpg pool, and the mock implementation offloads its
file IO to threads. Callers must await every repository operation.
"""
from __future__ import annotations

from datetime import datetime
import json
from typing import Any, Protocol, runtime_checkable

from app.modules.correlation.schemas.findings import EntitySummary, NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord, ReportMetadata
from app.modules.correlation.schemas.recommendations import ApprovalStatus, RecommendedAction
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    RelationshipAssessment,
    UncertainRelationship,
)
from app.modules.correlation.schemas.reports import CorrelationResult


class CorrelationRepositoryError(Exception):
    """Raised when the correlation storage backend fails to read or persist data."""


# SOC approval lifecycle transitions (shared by mock and PostgreSQL repos).
ALLOWED_APPROVAL_TRANSITIONS: dict[ApprovalStatus, set[ApprovalStatus]] = {
    "PENDING_APPROVAL": {"APPROVED", "REJECTED", "CANCELLED"},
    "APPROVED": {"EXECUTED", "FAILED", "CANCELLED"},
    "REJECTED": set(),
    "EXECUTED": set(),
    "FAILED": {"APPROVED", "CANCELLED"},
    "CANCELLED": set(),
}


def finding_matches_entities(
    finding: NormalizedFinding, entities_lower: set[str]
) -> bool:
    """Case-insensitive entity-hint match mirroring the mock repository."""
    if not entities_lower:
        return True
    haystack: set[str] = set()
    for val in (
        *finding.entities.source_ips,
        *finding.entities.destination_ips,
        *finding.entities.hosts,
        *finding.entities.usernames,
        *finding.entities.processes,
        *finding.entities.urls,
        *finding.entities.alert_types,
    ):
        if val:
            haystack.add(val.strip().lower())
    for port in finding.entities.ports:
        haystack.add(str(port))
    if finding.alert_id:
        haystack.add(finding.alert_id.strip().lower())
    return bool(haystack & entities_lower)


_PROVENANCE_DETAIL_KEYS = frozenset(
    {
        "merged_result_ids",
        "merged_result_provenance",
        "merged_confidence_values",
        "merged_detail_conflicts",
        "evidence_provenance",
        "confidence_conflict",
    }
)


_FINDING_STATUS_RANK = {
    "COMPLETED": 4,
    "PARTIAL": 3,
    "INCONCLUSIVE": 2,
    "PENDING_RETRY": 2,
    "SKIPPED": 1,
    "TIMED_OUT": 1,
    "UNKNOWN": 1,
    "FAILED": 1,
}


def _status_rank(status: Any) -> int:
    return _FINDING_STATUS_RANK.get(str(status or "").strip().upper(), 0)


def _list_identity(value: Any) -> str:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return f"s:{value!r}"
    return "j:" + json.dumps(value, sort_keys=True, default=str)


def _union_items(first: list[Any], second: list[Any]) -> list[Any]:
    merged: list[Any] = []
    seen: set[str] = set()
    for item in (*first, *second):
        key = _list_identity(item)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _prefer_nonempty(incoming: Any, existing: Any) -> Any:
    if isinstance(incoming, str):
        if incoming.strip():
            return incoming
        return existing if isinstance(existing, str) else incoming
    if incoming is None:
        return existing
    if isinstance(incoming, (list, dict)) and not incoming:
        return existing
    return incoming


def _merge_detail_dicts(
    existing_dict: dict[str, Any],
    incoming_dict: dict[str, Any],
    *,
    existing_result_id: str | None,
    incoming_result_id: str | None,
    conflicts: list[dict[str, Any]],
    prefix: str = "",
) -> dict[str, Any]:
    """Loss-aware recursive merge of detail dictionaries.

    Starts from the incoming payload (so latest values win for scalars) while
    retaining existing-only keys, unioning list collections and recursively
    merging nested dicts. Every divergent leaf/list is recorded as an explicit
    conflict instead of silently discarding history.
    """
    merged = dict(incoming_dict)
    for key, existing_value in existing_dict.items():
        field = f"{prefix}.{key}" if prefix else key
        if key not in merged:
            merged[key] = existing_value
            continue
        incoming_value = merged[key]
        if incoming_value == existing_value:
            continue
        if isinstance(existing_value, dict) and isinstance(incoming_value, dict):
            merged[key] = _merge_detail_dicts(
                existing_value,
                incoming_value,
                existing_result_id=existing_result_id,
                incoming_result_id=incoming_result_id,
                conflicts=conflicts,
                prefix=field,
            )
            continue
        if isinstance(existing_value, list) and isinstance(incoming_value, list):
            # Collection union is lossless/additive, not a conflict; repeated
            # resaves of the same payload stay byte-for-byte stable.
            merged[key] = _union_items(existing_value, incoming_value)
            continue
        conflict = {
            "field": field,
            "existing_result_id": existing_result_id,
            "existing_value": existing_value,
            "incoming_result_id": incoming_result_id,
            "incoming_value": incoming_value,
        }
        if conflict not in conflicts:
            conflicts.append(conflict)
    return merged


def _finding_provenance_entry(finding: NormalizedFinding) -> dict[str, Any]:
    details = finding.details if isinstance(finding.details, dict) else {}
    entry: dict[str, Any] = {
        "result_id": finding.result_id,
        "alert_id": finding.alert_id,
        "agent_id": finding.agent_id,
        "result_status": finding.result_status,
        "confidence": finding.confidence,
    }
    for key in (
        "orchestrator_round",
        "source_result_id",
        "followup_from_result_id",
        "parent_alert_id",
        "followup_round",
        "investigation_id",
    ):
        if details.get(key) is not None:
            entry[key] = details[key]
    return entry


def _evidence_provenance_entry(ref: Any) -> dict[str, Any]:
    return {
        "result_id": ref.result_id,
        "agent_id": ref.agent_id,
        "alert_id": ref.alert_id,
        "source_result_id": ref.source_result_id,
        "orchestrator_round": ref.orchestrator_round,
    }


def merge_finding_resave(
    existing: NormalizedFinding, incoming: NormalizedFinding
) -> NormalizedFinding:
    """Merge a re-saved finding with the previously persisted row without data loss.

    Shared by the mock and PostgreSQL repositories so a finding reprocessed
    under a later correlation status (ASSIGNED/UNASSIGNED/UNCERTAIN) or with
    additional evidence updates the single stored row instead of duplicating
    or losing data. The merge is deterministic and loss-aware:

    - collection fields (findings, recommendations, missing evidence,
      limitations, entity lists) are unioned first-seen order;
    - evidence references are unioned by evidence ID (the earliest/original
      attribution is retained and every origin is preserved in provenance);
    - confidence keeps the strongest value and the complete value history is
      preserved with an explicit ``confidence_conflict`` marker;
    - scalar statuses never regress to a weaker status on resave, and
      established metadata is retained when an incoming resave omits it;
    - detail dictionaries merge recursively, retention of existing-only keys
      and union of list values, recording explicit conflicts for divergent
      values instead of silently discarding history;
    - result/evidence provenance from earlier saves is preserved alongside
      the incoming provenance;
    - an existing incident assignment is preserved when the incoming save
      carries no assignment (a later unassigned pass must not orphan a
      finding from its incident).
    """
    # Keep the earliest/original reference attribution on repeated evidence
    # IDs; every additional origin is preserved in ``evidence_provenance``.
    merged_refs: dict[str, Any] = {
        ref.evidence_id: ref for ref in existing.evidence_refs
    }
    for ref in incoming.evidence_refs:
        merged_refs.setdefault(ref.evidence_id, ref)

    existing_details = existing.details if isinstance(existing.details, dict) else {}
    incoming_details = incoming.details if isinstance(incoming.details, dict) else {}

    data = incoming.model_dump(mode="json")

    # --- Collection fields: union rather than replace ---------------------
    data["findings"] = _union_items(existing.findings, incoming.findings)
    data["agent_recommended_actions"] = _union_items(
        existing.agent_recommended_actions, incoming.agent_recommended_actions
    )
    data["missing_evidence"] = _union_items(
        existing.missing_evidence, incoming.missing_evidence
    )
    data["limitations"] = _union_items(
        existing.limitations, incoming.limitations
    )
    merged_entities = EntitySummary(
        source_ips=_union_items(
            existing.entities.source_ips, incoming.entities.source_ips
        ),
        destination_ips=_union_items(
            existing.entities.destination_ips, incoming.entities.destination_ips
        ),
        hosts=_union_items(existing.entities.hosts, incoming.entities.hosts),
        usernames=_union_items(
            existing.entities.usernames, incoming.entities.usernames
        ),
        processes=_union_items(
            existing.entities.processes, incoming.entities.processes
        ),
        ports=_union_items(existing.entities.ports, incoming.entities.ports),
        urls=_union_items(existing.entities.urls, incoming.entities.urls),
        alert_types=_union_items(
            existing.entities.alert_types, incoming.entities.alert_types
        ),
    )
    data["entities"] = merged_entities.model_dump(mode="json")

    # --- Scalar identity / metadata: never lose established values --------
    data["finding_id"] = existing.finding_id or incoming.finding_id
    data["alert_id"] = _prefer_nonempty(existing.alert_id, incoming.alert_id)
    data["agent_id"] = _prefer_nonempty(existing.agent_id, incoming.agent_id)
    for field in (
        "result_id",
        "agent_key",
        "alert_type",
        "rule_id",
        "rule_type",
        "severity",
        "clock_skew_note",
        "idempotency_key",
    ):
        data[field] = _prefer_nonempty(getattr(incoming, field), getattr(existing, field))
    data["event_time"] = incoming.event_time or existing.event_time
    data["event_time_source"] = (
        incoming.event_time_source
        if incoming.event_time is not None
        else existing.event_time_source
    )
    data["ingestion_time"] = min(existing.ingestion_time, incoming.ingestion_time)

    # --- Statuses: strongest status wins (never downgrade on resave) ------
    existing_result_rank = _status_rank(existing.result_status)
    incoming_result_rank = _status_rank(incoming.result_status)
    data["result_status"] = (
        existing.result_status
        if existing_result_rank > incoming_result_rank
        else incoming.result_status
    )
    existing_orch_rank = _status_rank(existing.orchestrator_status)
    incoming_orch_rank = _status_rank(incoming.orchestrator_status)
    data["orchestrator_status"] = (
        existing.orchestrator_status
        if existing_orch_rank > incoming_orch_rank
        else incoming.orchestrator_status
    )

    # --- Confidence: canonical maximum with full history ------------------
    confidence_values: list[dict[str, Any]] = []
    for entry in (
        *(existing_details.get("merged_confidence_values") or []),
        *(incoming_details.get("merged_confidence_values") or []),
    ):
        if isinstance(entry, dict) and entry not in confidence_values:
            confidence_values.append(entry)
    # Only synthesize the existing row's confidence entry when it is not
    # already represented in history. Otherwise a previously merged finding
    # (whose canonical confidence is the historical maximum, not necessarily
    # its latest result's value) would re-attribute that maximum to the newest
    # result_id on every subsequent resave (unbounded history growth).
    if not any(
        entry.get("result_id") == existing.result_id
        for entry in confidence_values
    ):
        existing_entry = {
            "result_id": existing.result_id,
            "confidence": float(existing.confidence),
        }
        if existing_entry not in confidence_values:
            confidence_values.append(existing_entry)
    incoming_confidence_entry = {
        "result_id": incoming.result_id,
        "confidence": float(incoming.confidence),
    }
    if incoming_confidence_entry not in confidence_values:
        confidence_values.append(incoming_confidence_entry)
    data["confidence"] = max(
        float(existing.confidence), float(incoming.confidence)
    )

    # --- Details: recursive loss-aware merge + explicit conflicts ---------
    existing_non_provenance = {
        k: v for k, v in existing_details.items() if k not in _PROVENANCE_DETAIL_KEYS
    }
    incoming_non_provenance = {
        k: v for k, v in incoming_details.items() if k not in _PROVENANCE_DETAIL_KEYS
    }
    conflict_entries: list[dict[str, Any]] = []
    for source in (
        existing_details.get("merged_detail_conflicts") or [],
        incoming_details.get("merged_detail_conflicts") or [],
    ):
        for entry in source if isinstance(source, list) else []:
            if isinstance(entry, dict) and entry not in conflict_entries:
                conflict_entries.append(entry)
    merged_details = _merge_detail_dicts(
        existing_non_provenance,
        incoming_non_provenance,
        existing_result_id=existing.result_id,
        incoming_result_id=incoming.result_id,
        conflicts=conflict_entries,
    )
    if conflict_entries:
        merged_details["merged_detail_conflicts"] = conflict_entries

    merged_ids: list[str] = []
    for rid in (
        *(existing_details.get("merged_result_ids") or []),
        existing.result_id,
        *(incoming_details.get("merged_result_ids") or []),
        incoming.result_id,
    ):
        if rid and rid not in merged_ids:
            merged_ids.append(rid)
    if merged_ids:
        merged_details["merged_result_ids"] = merged_ids

    provenance: list[dict[str, Any]] = []
    for entry in (
        *(existing_details.get("merged_result_provenance") or []),
        *(incoming_details.get("merged_result_provenance") or []),
    ):
        if isinstance(entry, dict) and entry not in provenance:
            provenance.append(entry)
    if not any(
        entry.get("result_id") == existing.result_id for entry in provenance
    ):
        existing_provenance = _finding_provenance_entry(existing)
        if existing_provenance not in provenance:
            provenance.append(existing_provenance)
    incoming_provenance = _finding_provenance_entry(incoming)
    if incoming_provenance not in provenance:
        provenance.append(incoming_provenance)
    if provenance:
        merged_details["merged_result_provenance"] = provenance

    if confidence_values:
        merged_details["merged_confidence_values"] = confidence_values
        if len({item.get("confidence") for item in confidence_values}) > 1:
            merged_details["confidence_conflict"] = True
        elif existing_details.get("confidence_conflict") or incoming_details.get(
            "confidence_conflict"
        ):
            # A previously recorded conflict remains a historical fact even
            # when a later resave happens to carry the same winning value.
            merged_details["confidence_conflict"] = True

    evidence_provenance: dict[str, list[dict[str, Any]]] = {}
    for source in (
        existing_details.get("evidence_provenance") or {},
        incoming_details.get("evidence_provenance") or {},
    ):
        if isinstance(source, dict):
            for ev_id, origins in source.items():
                bucket = evidence_provenance.setdefault(ev_id, [])
                for origin in origins or []:
                    if origin not in bucket:
                        bucket.append(origin)
    for ref in (*existing.evidence_refs, *incoming.evidence_refs):
        bucket = evidence_provenance.setdefault(ref.evidence_id, [])
        origin = _evidence_provenance_entry(ref)
        if origin not in bucket:
            bucket.append(origin)
    if evidence_provenance:
        merged_details["evidence_provenance"] = evidence_provenance

    data["evidence_refs"] = [
        ref.model_dump(mode="json") for ref in merged_refs.values()
    ]
    data["details"] = merged_details
    if existing.incident_id and not incoming.incident_id:
        data["incident_id"] = existing.incident_id
        data["correlation_status"] = existing.correlation_status
    return NormalizedFinding.model_validate(data)


@runtime_checkable
class FindingsRepository(Protocol):
    """Abstract repository interface separating Correlator logic from storage."""

    async def search_previous_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        alert_id: str | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        """Search findings within a time range and optional entity hints."""
        ...

    async def search_historical_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        """Search historical findings across an expanded time range."""
        ...

    async def search_incidents(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        statuses: list[str] | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        """Search candidate incidents overlapping the search window."""
        ...

    async def get_finding(self, finding_id: str) -> NormalizedFinding | None:
        """Retrieve a single persisted finding by ID."""
        ...

    async def get_incident(self, incident_id: str) -> IncidentRecord | None:
        """Retrieve a single persisted incident by ID."""
        ...

    async def get_evidence_details(
        self,
        *,
        finding_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve original evidence details associated with a finding or evidence ID."""
        ...

    async def save_finding(self, finding: NormalizedFinding) -> NormalizedFinding:
        """Persist or idempotently update a normalized finding."""
        ...

    async def allocate_incident_id(self) -> str:
        """Generate the next sequential incident identifier (e.g., INC-0001)."""
        ...

    async def create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        """Persist a new incident record."""
        ...

    async def update_incident(self, incident: IncidentRecord) -> IncidentRecord:
        """Persist updates to an existing incident record."""
        ...

    async def save_relationship(
        self,
        relationship: RelationshipAssessment,
    ) -> RelationshipAssessment:
        """Persist a relationship assessment."""
        ...

    async def save_uncertain_relationship(
        self,
        uncertain: UncertainRelationship,
    ) -> UncertainRelationship:
        """Persist an explicit uncertain relationship record."""
        ...

    async def save_recommendation(
        self,
        recommendation: RecommendedAction,
    ) -> RecommendedAction:
        """Persist a recommended SOC action."""
        ...

    async def update_recommendation_approval(
        self,
        *,
        incident_id: str,
        action_id: str,
        approval_status: ApprovalStatus,
        decided_by: str,
        decision_reason: str = "",
    ) -> RecommendedAction:
        """Update SOC approval status on a persisted recommendation."""
        ...

    async def save_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        """Persist a non-destructive incident merge recommendation."""
        ...

    async def get_merge_recommendation(self, merge_id: str) -> MergeRecommendation | None:
        """Retrieve a merge recommendation by ID."""
        ...

    async def update_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        """Update an existing merge recommendation."""
        ...

    async def update_incident_report_metadata(
        self,
        incident_id: str,
        report: ReportMetadata,
    ) -> IncidentRecord:
        """Persist report metadata and path onto an incident record."""
        ...

    async def get_correlation_run(self, idempotency_key: str) -> CorrelationResult | None:
        """Return a previously completed CorrelationResult for idempotent replay."""
        ...

    async def save_correlation_run(
        self,
        idempotency_key: str,
        result: CorrelationResult,
    ) -> None:
        """Record a correlation run (any real status) by idempotency key.

        Implementations must refuse to overwrite a stored COMPLETED run
        with a non-COMPLETED result for the same key.

        Association limitation
        ----------------------
        The stored model has **one** ``investigation_id`` per
        ``idempotency_key``: there is no correlation-run/investigation join
        table, and this module may not change the database schema alone.
        Consequently identical content can only be associated with multiple
        investigations safely by making the investigation identity part of
        the key (the Correlator computes ``CORR-<alert>-<content+investigation>``
        via ``compute_orchestrator_idempotency_key``). That keeps each run's
        association truthful and replay idempotent per investigation, at the
        cost of correlating the same content once per investigation.

        If a future design needs one shared correlation run linked to many
        investigations, add an explicit association table (for example
        ``correlation_run_investigations(idempotency_key, investigation_id)``)
        rather than overwriting ``investigation_id`` in the run JSON.
        """
        ...

    async def list_findings(self) -> list[NormalizedFinding]:
        """List all persisted findings."""
        ...

    async def list_incidents(self) -> list[IncidentRecord]:
        """List all persisted incidents."""
        ...
