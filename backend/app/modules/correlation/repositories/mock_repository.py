"""JSON-backed mock implementation of FindingsRepository with atomic persistence."""
from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock, RLock
from typing import Any
from uuid import uuid4

from pydantic import ValidationError

from app.modules.correlation.repositories.base import (
    ALLOWED_APPROVAL_TRANSITIONS,
    CorrelationRepositoryError,
    finding_matches_entities,
    merge_finding_resave,
)
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import (
    IncidentAuditEntry,
    IncidentRecord,
    ReportMetadata,
)
from app.modules.correlation.schemas.recommendations import (
    ApprovalStatus,
    RecommendedAction,
)
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    RelationshipAssessment,
    UncertainRelationship,
)
from app.modules.correlation.schemas.reports import CorrelationResult

DEFAULT_MOCK_STORE_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "mock_findings.json"
)

_PATH_LOCKS_GUARD = Lock()
_PATH_LOCKS: dict[Path, RLock] = {}


def _get_path_lock(file_path: Path) -> RLock:
    resolved = file_path.resolve()
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(resolved)
        if lock is None:
            lock = RLock()
            _PATH_LOCKS[resolved] = lock
        return lock

_ALLOWED_APPROVAL_TRANSITIONS = ALLOWED_APPROVAL_TRANSITIONS


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _empty_store() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "next_incident_seq": 1,
        "findings": {},
        "incidents": {},
        "relationships": {},
        "uncertain_relationships": {},
        "recommendations": {},
        "merge_recommendations": {},
        "correlation_runs": {},
    }


def _incident_matches_entities(
    incident: IncidentRecord,
    findings_by_id: dict[str, NormalizedFinding],
    entities_lower: set[str],
) -> bool:
    if not entities_lower:
        return True
    for fid in incident.finding_ids:
        finding = findings_by_id.get(fid)
        if finding is not None and finding_matches_entities(finding, entities_lower):
            return True
    blob = " ".join(
        [incident.title, incident.summary, *incident.alert_ids]
    ).lower()
    return any(ent in blob for ent in entities_lower)


class MockFindingsRepository:
    """Thread-safe, JSON-file-backed mock implementation of FindingsRepository."""

    def __init__(self, file_path: str | Path | None = None) -> None:
        configured = file_path or os.getenv("CORRELATION_MOCK_DATA_PATH")
        self.file_path = (
            Path(configured) if configured else DEFAULT_MOCK_STORE_PATH
        )
        self._lock = _get_path_lock(self.file_path)
        self.data_quality_warnings: list[str] = []

    def acquire_lock(self) -> RLock:
        """Return the reentrant lock protecting this store file across in-process callers."""
        return self._lock

    def _read_store(self) -> dict[str, Any]:
        if not self.file_path.exists():
            return _empty_store()
        try:
            raw_text = self.file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise CorrelationRepositoryError(
                f"Failed to read correlation store {self.file_path}: {exc}"
            ) from exc

        if not raw_text.strip():
            return _empty_store()

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise CorrelationRepositoryError(
                f"Malformed JSON in correlation store {self.file_path}: {exc.msg}"
            ) from exc

        if not isinstance(data, dict):
            raise CorrelationRepositoryError(
                f"Correlation store {self.file_path} must contain a JSON object."
            )

        store = _empty_store()
        for key in store:
            if key in data:
                store[key] = data[key]
        if not isinstance(store.get("next_incident_seq"), int) or store["next_incident_seq"] < 1:
            store["next_incident_seq"] = 1
        for map_key in (
            "findings",
            "incidents",
            "relationships",
            "uncertain_relationships",
            "recommendations",
            "merge_recommendations",
            "correlation_runs",
        ):
            if not isinstance(store[map_key], dict):
                self.data_quality_warnings.append(
                    f"Corrupted section {map_key!r} in store; resetting to empty dict."
                )
                store[map_key] = {}
        return store

    def _write_store(self, store: dict[str, Any]) -> None:
        try:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.file_path.with_suffix(
                f"{self.file_path.suffix}.{uuid4().hex[:8]}.tmp"
            )
            payload = json.dumps(store, indent=2, default=str)
            tmp_path.write_text(payload, encoding="utf-8")
            os.replace(tmp_path, self.file_path)
        except OSError as exc:
            raise CorrelationRepositoryError(
                f"Failed to write correlation store {self.file_path}: {exc}"
            ) from exc

    def _parse_findings_map(
        self, raw_map: dict[str, Any]
    ) -> dict[str, NormalizedFinding]:
        parsed: dict[str, NormalizedFinding] = {}
        for key, item in raw_map.items():
            try:
                model = NormalizedFinding.model_validate(item)
                parsed[model.finding_id] = model
            except (ValidationError, TypeError, ValueError) as exc:
                self.data_quality_warnings.append(
                    f"Skipped corrupted finding record {key!r}: {type(exc).__name__}"
                )
        return parsed

    def _parse_incidents_map(
        self, raw_map: dict[str, Any]
    ) -> dict[str, IncidentRecord]:
        parsed: dict[str, IncidentRecord] = {}
        for key, item in raw_map.items():
            try:
                model = IncidentRecord.model_validate(item)
                parsed[model.incident_id] = model
            except (ValidationError, TypeError, ValueError) as exc:
                self.data_quality_warnings.append(
                    f"Skipped corrupted incident record {key!r}: {type(exc).__name__}"
                )
        return parsed

    def _sync_search_previous_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        alert_id: str | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        with self._lock:
            store = self._read_store()
            findings = list(self._parse_findings_map(store["findings"]).values())

        start_utc = _to_utc(start_time)
        end_utc = _to_utc(end_time)
        entities_lower = {
            e.strip().lower() for e in (entities or []) if isinstance(e, str) and e.strip()
        }

        matched: list[NormalizedFinding] = []
        for finding in findings:
            if alert_id and finding.alert_id != alert_id:
                continue
            ref_time = _to_utc(finding.event_time) or _to_utc(finding.ingestion_time)
            if start_utc is not None and ref_time is not None and ref_time < start_utc:
                continue
            if end_utc is not None and ref_time is not None and ref_time > end_utc:
                continue
            if not finding_matches_entities(finding, entities_lower):
                continue
            matched.append(finding)

        matched.sort(
            key=lambda f: _to_utc(f.event_time) or _to_utc(f.ingestion_time) or datetime.min.replace(tzinfo=timezone.utc),
            reverse=True,
        )
        return matched[: max(1, limit)]

    def _sync_search_historical_findings(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[NormalizedFinding]:
        return self._sync_search_previous_findings(
            start_time=start_time,
            end_time=end_time,
            entities=entities,
            limit=limit,
        )

    def _sync_search_incidents(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        statuses: list[str] | None = None,
        entities: list[str] | None = None,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        with self._lock:
            store = self._read_store()
            findings_map = self._parse_findings_map(store["findings"])
            incidents = list(self._parse_incidents_map(store["incidents"]).values())

        start_utc = _to_utc(start_time)
        end_utc = _to_utc(end_time)
        status_set = {s.upper() for s in (statuses or []) if s}
        entities_lower = {
            e.strip().lower() for e in (entities or []) if isinstance(e, str) and e.strip()
        }

        matched: list[IncidentRecord] = []
        for inc in incidents:
            # Status filtering removed: incidents have no status field.
            inc_first = _to_utc(inc.first_observed_time) or _to_utc(inc.created_at)
            inc_last = _to_utc(inc.last_observed_time) or _to_utc(inc.updated_at)
            if start_utc is not None and inc_last is not None and inc_last < start_utc:
                continue
            if end_utc is not None and inc_first is not None and inc_first > end_utc:
                continue
            if not _incident_matches_entities(inc, findings_map, entities_lower):
                continue
            matched.append(inc)

        matched.sort(
            key=lambda i: _to_utc(i.last_observed_time) or _to_utc(i.updated_at) or datetime.min.replace(tzinfo=timezone.utc),
            reverse=True,
        )
        return matched[: max(1, limit)]

    def _sync_get_finding(self, finding_id: str) -> NormalizedFinding | None:
        with self._lock:
            store = self._read_store()
            raw = store["findings"].get(finding_id)
            if raw is None:
                return None
            try:
                return NormalizedFinding.model_validate(raw)
            except (ValidationError, TypeError, ValueError) as exc:
                self.data_quality_warnings.append(
                    f"Corrupted finding {finding_id!r}: {type(exc).__name__}"
                )
                return None

    def _sync_get_incident(self, incident_id: str) -> IncidentRecord | None:
        with self._lock:
            store = self._read_store()
            raw = store["incidents"].get(incident_id)
            if raw is None:
                return None
            try:
                return IncidentRecord.model_validate(raw)
            except (ValidationError, TypeError, ValueError) as exc:
                self.data_quality_warnings.append(
                    f"Corrupted incident {incident_id!r}: {type(exc).__name__}"
                )
                return None

    def _sync_get_evidence_details(
        self,
        *,
        finding_id: str | None = None,
        evidence_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            store = self._read_store()
            findings_map = self._parse_findings_map(store["findings"])

        results: list[dict[str, Any]] = []
        if finding_id is not None:
            candidates = [findings_map[finding_id]] if finding_id in findings_map else []
        else:
            candidates = list(findings_map.values())
        for finding in candidates:
            for ref in finding.evidence_refs:
                if evidence_id and ref.evidence_id != evidence_id:
                    continue
                results.append(
                    {
                        "finding_id": finding.finding_id,
                        "alert_id": finding.alert_id,
                        "agent_id": ref.agent_id,
                        "evidence_id": ref.evidence_id,
                        "result_id": ref.result_id,
                        "source_result_id": ref.source_result_id,
                        "orchestrator_round": ref.orchestrator_round,
                        "timestamp": ref.timestamp.isoformat() if ref.timestamp else None,
                        "summary": ref.summary,
                        "raw_ref": ref.raw_ref,
                    }
                )
        return results

    def _sync_save_finding(self, finding: NormalizedFinding) -> NormalizedFinding:
        with self._lock:
            store = self._read_store()
            existing_raw = store["findings"].get(finding.finding_id)
            merged = finding
            if existing_raw is not None:
                try:
                    existing = NormalizedFinding.model_validate(existing_raw)
                except (ValidationError, TypeError, ValueError):
                    existing = None
                if existing is not None:
                    merged = merge_finding_resave(existing, finding)
            store["findings"][merged.finding_id] = merged.model_dump(mode="json")
            self._write_store(store)
        return merged

    def _sync_allocate_incident_id(self) -> str:
        with self._lock:
            store = self._read_store()
            seq = int(store.get("next_incident_seq", 1))
            existing = set(store.get("incidents", {}).keys())
            while f"INC-{seq:04d}" in existing:
                seq += 1
            incident_id = f"INC-{seq:04d}"
            store["next_incident_seq"] = seq + 1
            self._write_store(store)
            return incident_id

    def _sync_create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        with self._lock:
            store = self._read_store()
            if incident.incident_id in store["incidents"]:
                raise CorrelationRepositoryError(
                    f"Incident {incident.incident_id!r} already exists."
                )
            store["incidents"][incident.incident_id] = incident.model_dump(mode="json")
            # Advance sequence counter if manual ID matches INC-XXXX
            if incident.incident_id.startswith("INC-"):
                suffix = incident.incident_id[4:]
                if suffix.isdigit():
                    store["next_incident_seq"] = max(
                        int(store.get("next_incident_seq", 1)),
                        int(suffix) + 1,
                    )
            self._write_store(store)
        return incident

    def _sync_update_incident(self, incident: IncidentRecord) -> IncidentRecord:
        with self._lock:
            store = self._read_store()
            if incident.incident_id not in store["incidents"]:
                raise CorrelationRepositoryError(
                    f"Cannot update missing incident {incident.incident_id!r}."
                )
            store["incidents"][incident.incident_id] = incident.model_dump(mode="json")
            self._write_store(store)
        return incident

    def _sync_save_relationship(
        self,
        relationship: RelationshipAssessment,
    ) -> RelationshipAssessment:
        with self._lock:
            store = self._read_store()
            store["relationships"][relationship.relationship_id] = relationship.model_dump(
                mode="json"
            )
            self._write_store(store)
        return relationship

    def _sync_save_uncertain_relationship(
        self,
        uncertain: UncertainRelationship,
    ) -> UncertainRelationship:
        with self._lock:
            store = self._read_store()
            store["uncertain_relationships"][uncertain.uncertainty_id] = (
                uncertain.model_dump(mode="json")
            )
            self._write_store(store)
        return uncertain

    def _sync_save_recommendation(
        self,
        recommendation: RecommendedAction,
    ) -> RecommendedAction:
        with self._lock:
            store = self._read_store()
            store["recommendations"][recommendation.action_id] = (
                recommendation.model_dump(mode="json")
            )
            self._write_store(store)
        return recommendation

    def _sync_update_recommendation_approval(
        self,
        *,
        incident_id: str,
        action_id: str,
        approval_status: ApprovalStatus,
        decided_by: str,
        decision_reason: str = "",
    ) -> RecommendedAction:
        if not decided_by or not decided_by.strip():
            raise ValueError("decided_by is required for SOC approval updates.")

        with self._lock:
            store = self._read_store()
            raw_inc = store["incidents"].get(incident_id)
            if raw_inc is None:
                raise CorrelationRepositoryError(
                    f"Incident {incident_id!r} not found."
                )
            incident = IncidentRecord.model_validate(raw_inc)
            target_action: RecommendedAction | None = None
            for idx, action in enumerate(incident.recommended_actions):
                if action.action_id == action_id:
                    allowed = _ALLOWED_APPROVAL_TRANSITIONS.get(
                        action.approval_status, set()
                    )
                    if approval_status not in allowed:
                        raise ValueError(
                            f"Invalid approval status transition from "
                            f"{action.approval_status!r} to {approval_status!r}."
                        )
                    updated = action.model_copy(
                        update={
                            "approval_status": approval_status,
                            "approved_by": decided_by.strip(),
                            "decision_reason": decision_reason.strip() or None,
                            "decided_at": datetime.now(timezone.utc),
                        }
                    )
                    incident.recommended_actions[idx] = updated
                    target_action = updated
                    break

            if target_action is None:
                raise CorrelationRepositoryError(
                    f"Action {action_id!r} not found on incident {incident_id!r}."
                )

            incident.updated_at = datetime.now(timezone.utc)
            incident.audit_history.append(
                IncidentAuditEntry(
                    action="APPROVAL_UPDATED",
                    reason=(
                        f"SOC decision by {decided_by.strip()}: "
                        f"{action_id} -> {approval_status}"
                    ),
                    details={
                        "action_id": action_id,
                        "approval_status": approval_status,
                        "decided_by": decided_by.strip(),
                        "decision_reason": decision_reason.strip(),
                    },
                )
            )
            store["incidents"][incident_id] = incident.model_dump(mode="json")
            store["recommendations"][action_id] = target_action.model_dump(mode="json")
            self._write_store(store)
            return target_action

    def _sync_save_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        with self._lock:
            store = self._read_store()
            store["merge_recommendations"][proposal.merge_id] = proposal.model_dump(
                mode="json"
            )
            self._write_store(store)
        return proposal

    def _sync_get_merge_recommendation(self, merge_id: str) -> MergeRecommendation | None:
        with self._lock:
            store = self._read_store()
            raw = store.get("merge_recommendations", {}).get(merge_id)
            return MergeRecommendation.model_validate(raw) if raw is not None else None

    def _sync_update_merge_recommendation(
        self,
        proposal: MergeRecommendation,
    ) -> MergeRecommendation:
        with self._lock:
            store = self._read_store()
            if proposal.merge_id not in store.get("merge_recommendations", {}):
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {proposal.merge_id!r} not found."
                )
            store["merge_recommendations"][proposal.merge_id] = proposal.model_dump(
                mode="json"
            )
            self._write_store(store)
        return proposal

    def _sync_update_incident_report_metadata(
        self,
        incident_id: str,
        report: ReportMetadata,
    ) -> IncidentRecord:
        with self._lock:
            store = self._read_store()
            raw = store["incidents"].get(incident_id)
            if raw is None:
                raise CorrelationRepositoryError(
                    f"Incident {incident_id!r} not found for report metadata update."
                )
            incident = IncidentRecord.model_validate(raw)
            incident.report = report
            incident.updated_at = datetime.now(timezone.utc)
            audit_action = (
                "REPORT_GENERATED" if report.status == "GENERATED" else "REPORT_FAILED"
            )
            incident.audit_history.append(
                IncidentAuditEntry(
                    action=audit_action,
                    reason=(
                        f"Report {report.status.lower()} at {report.path}"
                        if report.status == "GENERATED"
                        else f"Report generation failed: {report.error_message or 'unknown error'}"
                    ),
                    details=report.model_dump(mode="json"),
                )
            )
            store["incidents"][incident_id] = incident.model_dump(mode="json")
            self._write_store(store)
            return incident

    def _sync_get_correlation_run(self, idempotency_key: str) -> CorrelationResult | None:
        if not idempotency_key:
            return None
        with self._lock:
            store = self._read_store()
            raw = store["correlation_runs"].get(idempotency_key)
            if raw is None:
                return None
            try:
                return CorrelationResult.model_validate(raw)
            except (ValidationError, TypeError, ValueError):
                return None

    def _sync_save_correlation_run(
        self,
        idempotency_key: str,
        result: CorrelationResult,
    ) -> None:
        if not idempotency_key:
            return
        with self._lock:
            store = self._read_store()
            existing_raw = store["correlation_runs"].get(idempotency_key)
            if existing_raw is not None and result.status != "COMPLETED":
                # Never overwrite a successful run with a PARTIAL/FAILED
                # replay record (mirrors the PostgreSQL guard).
                try:
                    existing_status = CorrelationResult.model_validate(
                        existing_raw
                    ).status
                except (ValidationError, TypeError, ValueError):
                    existing_status = None
                if existing_status == "COMPLETED":
                    return
            store["correlation_runs"][idempotency_key] = result.model_dump(mode="json")
            self._write_store(store)

    def _sync_list_findings(self) -> list[NormalizedFinding]:
        with self._lock:
            store = self._read_store()
            return list(self._parse_findings_map(store["findings"]).values())

    def _sync_list_incidents(self) -> list[IncidentRecord]:
        with self._lock:
            store = self._read_store()
            return list(self._parse_incidents_map(store["incidents"]).values())

    # ------------------------------------------------------------------
    # Async protocol wrappers (sync implementations run in worker threads;
    # the store lock keeps file writes atomic across threads).
    # ------------------------------------------------------------------

    async def search_previous_findings(self, **kwargs: Any) -> list[NormalizedFinding]:
        return await asyncio.to_thread(self._sync_search_previous_findings, **kwargs)

    async def search_historical_findings(self, **kwargs: Any) -> list[NormalizedFinding]:
        return await asyncio.to_thread(self._sync_search_historical_findings, **kwargs)

    async def search_incidents(self, **kwargs: Any) -> list[IncidentRecord]:
        return await asyncio.to_thread(self._sync_search_incidents, **kwargs)

    async def get_finding(self, finding_id: str) -> NormalizedFinding | None:
        return await asyncio.to_thread(self._sync_get_finding, finding_id)

    async def get_incident(self, incident_id: str) -> IncidentRecord | None:
        return await asyncio.to_thread(self._sync_get_incident, incident_id)

    async def get_evidence_details(self, **kwargs: Any) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._sync_get_evidence_details, **kwargs)

    async def save_finding(self, finding: NormalizedFinding) -> NormalizedFinding:
        return await asyncio.to_thread(self._sync_save_finding, finding)

    async def allocate_incident_id(self) -> str:
        return await asyncio.to_thread(self._sync_allocate_incident_id)

    async def create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        return await asyncio.to_thread(self._sync_create_incident, incident)

    async def update_incident(self, incident: IncidentRecord) -> IncidentRecord:
        return await asyncio.to_thread(self._sync_update_incident, incident)

    async def save_relationship(self, relationship: RelationshipAssessment) -> RelationshipAssessment:
        return await asyncio.to_thread(self._sync_save_relationship, relationship)

    async def save_uncertain_relationship(self, uncertain: UncertainRelationship) -> UncertainRelationship:
        return await asyncio.to_thread(self._sync_save_uncertain_relationship, uncertain)

    async def save_recommendation(self, recommendation: RecommendedAction) -> RecommendedAction:
        return await asyncio.to_thread(self._sync_save_recommendation, recommendation)

    async def update_recommendation_approval(self, **kwargs: Any) -> RecommendedAction:
        return await asyncio.to_thread(self._sync_update_recommendation_approval, **kwargs)

    async def save_merge_recommendation(self, proposal: MergeRecommendation) -> MergeRecommendation:
        return await asyncio.to_thread(self._sync_save_merge_recommendation, proposal)

    async def get_merge_recommendation(self, merge_id: str) -> MergeRecommendation | None:
        return await asyncio.to_thread(self._sync_get_merge_recommendation, merge_id)

    async def update_merge_recommendation(self, proposal: MergeRecommendation) -> MergeRecommendation:
        return await asyncio.to_thread(self._sync_update_merge_recommendation, proposal)

    async def update_incident_report_metadata(self, incident_id: str, report: ReportMetadata) -> IncidentRecord:
        return await asyncio.to_thread(self._sync_update_incident_report_metadata, incident_id, report)

    async def get_correlation_run(self, idempotency_key: str) -> CorrelationResult | None:
        return await asyncio.to_thread(self._sync_get_correlation_run, idempotency_key)

    async def save_correlation_run(self, idempotency_key: str, result: CorrelationResult) -> None:
        return await asyncio.to_thread(self._sync_save_correlation_run, idempotency_key, result)

    async def list_findings(self) -> list[NormalizedFinding]:
        return await asyncio.to_thread(self._sync_list_findings)

    async def list_incidents(self) -> list[IncidentRecord]:
        return await asyncio.to_thread(self._sync_list_incidents)
