"""PostgreSQL FindingsRepository over the shared asyncpg pool.

Reuses the application pool from ``app.core.db`` (never creates its own
pool/connection). Every operation is async. Writes run in transactions;
when a caller-managed transaction is active (see ``transaction()``),
individual writes join it via savepoints so one failed item rolls back
only itself while the outer transaction can still commit the rest.
"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any, AsyncIterator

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

_FINDING_COLUMNS = [
    "finding_id", "alert_id", "result_id", "agent_id", "agent_key",
    "orchestrator_status", "result_status", "alert_type", "rule_id",
    "rule_type", "severity", "event_time", "event_time_source",
    "ingestion_time", "clock_skew_note", "findings", "evidence_refs",
    "entities", "confidence", "agent_recommended_actions",
    "missing_evidence", "limitations", "details", "idempotency_key",
    "incident_id", "correlation_status",
]
_FINDING_SELECT = ", ".join(_FINDING_COLUMNS)

_INCIDENT_COLUMNS = [
    "incident_id", "title", "severity", "confidence", "confidence_rationale",
    "alert_ids", "finding_ids", "agent_sources", "first_observed_time",
    "last_observed_time", "created_at", "updated_at", "summary",
    "confirmed_facts", "hypotheses", "cross_agent_analysis",
    "impact_assessment", "unconfirmed_impact", "missing_information",
    "rejected_candidates", "historical_context_used", "attack_chain",
    "timeline", "relationship_assessments", "uncertain_relationships",
    "recommended_actions", "report", "audit_history",
    "merged_into_incident_id", "merged_source_incident_ids",
]
_INCIDENT_SELECT = ", ".join(_INCIDENT_COLUMNS)

_SEARCH_FETCH_CAP = 5000


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _json_load(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value


def _json(value: Any) -> str:
    return json.dumps(value, default=str)


_FINDING_JSON_COLUMNS = {
    "findings", "evidence_refs", "entities", "agent_recommended_actions",
    "missing_evidence", "limitations", "details",
}
_INCIDENT_JSON_COLUMNS = {
    "alert_ids", "finding_ids", "agent_sources", "confirmed_facts",
    "hypotheses", "unconfirmed_impact", "missing_information",
    "rejected_candidates", "attack_chain", "timeline",
    "relationship_assessments", "uncertain_relationships",
    "recommended_actions", "report", "audit_history",
    "merged_source_incident_ids",
}
_JSON_DICT_COLUMNS = {"entities", "details", "report"}


def _row_data(row: Any, columns: list[str], json_columns: set[str]) -> dict[str, Any]:
    """Build a model-validation dict: JSON-decode only JSONB columns."""
    data: dict[str, Any] = {}
    for column in columns:
        value = row[column]
        if column in json_columns:
            default = {} if column in _JSON_DICT_COLUMNS else []
            data[column] = _json_load(value, default)
        else:
            data[column] = value
    return data


def _is_unique_violation(exc: Exception) -> bool:
    return str(getattr(exc, "sqlstate", "") or "") == "23505"


class PostgresFindingsRepository:
    """Async PostgreSQL implementation of FindingsRepository (shared pool)."""

    def __init__(self, pool: Any = None, dsn: str | None = None) -> None:
        if pool is None:
            raise CorrelationRepositoryError(
                "PostgresFindingsRepository requires the shared asyncpg pool "
                "from app.core.db; it does not create a separate pool."
            )
        self._pool = pool
        self._tx_conn: ContextVar[Any] = ContextVar(
            "correlation_pg_tx_conn", default=None
        )

    # ------------------------------------------------------------------ util
    @asynccontextmanager
    async def _connection(self) -> AsyncIterator[Any]:
        conn = self._tx_conn.get()
        if conn is not None:
            yield conn
            return
        async with self._pool.acquire() as acquired:
            yield acquired

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[Any]:
        """Caller-managed transaction; nested calls join the outer one."""
        if self._tx_conn.get() is not None:
            yield self._tx_conn.get()
            return
        async with self._pool.acquire() as conn:
            async with conn.transaction():
                token = self._tx_conn.set(conn)
                try:
                    yield conn
                finally:
                    self._tx_conn.reset(token)

    @asynccontextmanager
    async def correlation_lock(self, idempotency_key: str) -> AsyncIterator[None]:
        """Hold a PostgreSQL advisory lock for one idempotency key.

        Serializes concurrent processing of the same finalized
        investigation so duplicate runs cannot create duplicate incidents.
        The lock is held on a dedicated pooled connection for the duration
        and always released on exit.
        """
        if not idempotency_key:
            yield
            return
        async with self._pool.acquire() as conn:
            await conn.execute(
                "SELECT pg_advisory_lock(hashtextextended($1, 0))", idempotency_key
            )
            try:
                yield
            finally:
                await conn.execute(
                    "SELECT pg_advisory_unlock(hashtextextended($1, 0))",
                    idempotency_key,
                )

    @asynccontextmanager
    async def _write_tx(self) -> AsyncIterator[Any]:
        conn = self._tx_conn.get()
        if conn is not None:
            async with conn.transaction():
                yield conn
            return
        async with self.transaction() as managed:
            yield managed

    @staticmethod
    def _wrap(op: str, exc: Exception) -> CorrelationRepositoryError:
        return CorrelationRepositoryError(
            f"PostgreSQL correlation {op} failed: {type(exc).__name__}: {exc}"
        )

    # -------------------------------------------------------------- findings
    @staticmethod
    def _finding_from_row(row: Any) -> NormalizedFinding:
        return NormalizedFinding.model_validate(
            _row_data(row, _FINDING_COLUMNS, _FINDING_JSON_COLUMNS)
        )

    @staticmethod
    def _finding_params(f: NormalizedFinding) -> tuple[Any, ...]:
        return (
            f.finding_id, f.alert_id, f.result_id, f.agent_id, f.agent_key,
            f.orchestrator_status, f.result_status, f.alert_type, f.rule_id,
            f.rule_type, f.severity, _to_utc(f.event_time), f.event_time_source,
            _to_utc(f.ingestion_time), f.clock_skew_note,
            _json(f.model_dump(mode="json")["findings"]),
            _json(f.model_dump(mode="json")["evidence_refs"]),
            _json(f.entities.model_dump(mode="json")),
            float(f.confidence),
            _json(list(f.agent_recommended_actions)),
            _json(list(f.missing_evidence)),
            _json(list(f.limitations)),
            _json(f.details),
            f.idempotency_key, f.incident_id, f.correlation_status,
        )

    _FINDING_UPSERT = (
        f"INSERT INTO correlation_findings ({_FINDING_SELECT}) VALUES "
        "($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,"
        "$16::jsonb,$17::jsonb,$18::jsonb,$19,$20::jsonb,$21::jsonb,"
        "$22::jsonb,$23::jsonb,$24,$25,$26) "
        "ON CONFLICT (finding_id) DO UPDATE SET " + ", ".join(
            f"{c} = EXCLUDED.{c}" for c in _FINDING_COLUMNS[1:]
        )
    )

    async def _upsert_finding(self, conn: Any, finding: NormalizedFinding) -> None:
        await conn.execute(self._FINDING_UPSERT, *self._finding_params(finding))

    async def save_finding(self, finding: NormalizedFinding) -> NormalizedFinding:
        try:
            async with self._write_tx() as conn:
                merged = finding
                existing_row = await conn.fetchrow(
                    f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                    "WHERE finding_id = $1",
                    finding.finding_id,
                )
                if existing_row is not None:
                    # Same merge contract as the mock repository: union
                    # evidence refs and preserve an existing assignment when
                    # the incoming save carries none.
                    merged = merge_finding_resave(
                        self._finding_from_row(existing_row), finding
                    )
                await self._upsert_finding(conn, merged)
                return merged
        except CorrelationRepositoryError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("save_finding", exc) from exc

    async def get_finding(self, finding_id: str) -> NormalizedFinding | None:
        try:
            async with self._connection() as conn:
                row = await conn.fetchrow(
                    f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                    "WHERE finding_id = $1",
                    finding_id,
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("get_finding", exc) from exc
        return self._finding_from_row(row) if row is not None else None

    async def list_findings(self) -> list[NormalizedFinding]:
        try:
            async with self._connection() as conn:
                rows = await conn.fetch(
                    f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                    "ORDER BY ingestion_time, finding_id"
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("list_findings", exc) from exc
        return [self._finding_from_row(r) for r in rows]

    async def _search_findings(
        self, *, start_time, end_time, entities, alert_id, limit
    ) -> list[NormalizedFinding]:
        entities_lower = {
            e.strip().lower() for e in (entities or []) if isinstance(e, str) and e.strip()
        }
        start_utc, end_utc = _to_utc(start_time), _to_utc(end_time)
        try:
            async with self._connection() as conn:
                rows = await conn.fetch(
                    f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                    "WHERE ($1::timestamptz IS NULL OR COALESCE(event_time, ingestion_time) >= $1) "
                    "AND ($2::timestamptz IS NULL OR COALESCE(event_time, ingestion_time) <= $2) "
                    "AND ($3::text IS NULL OR alert_id = $3) "
                    "ORDER BY COALESCE(event_time, ingestion_time) DESC, finding_id DESC "
                    "LIMIT $4",
                    start_utc, end_utc, alert_id, _SEARCH_FETCH_CAP,
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("search_findings", exc) from exc
        findings = [self._finding_from_row(r) for r in rows]
        matched = [f for f in findings if finding_matches_entities(f, entities_lower)]
        return matched[: max(1, limit)]

    async def search_previous_findings(
        self, *, start_time=None, end_time=None, entities=None, alert_id=None, limit=50
    ) -> list[NormalizedFinding]:
        return await self._search_findings(
            start_time=start_time, end_time=end_time, entities=entities,
            alert_id=alert_id, limit=limit,
        )

    async def search_historical_findings(
        self, *, start_time=None, end_time=None, entities=None, limit=50
    ) -> list[NormalizedFinding]:
        return await self._search_findings(
            start_time=start_time, end_time=end_time, entities=entities,
            alert_id=None, limit=limit,
        )

    async def get_evidence_details(
        self, *, finding_id=None, evidence_id=None
    ) -> list[dict[str, Any]]:
        try:
            async with self._connection() as conn:
                if finding_id is not None:
                    rows = await conn.fetch(
                        f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                        "WHERE finding_id = $1",
                        finding_id,
                    )
                else:
                    rows = await conn.fetch(
                        f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                        "ORDER BY ingestion_time, finding_id"
                    )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("get_evidence_details", exc) from exc
        results: list[dict[str, Any]] = []
        for row in rows:
            finding = self._finding_from_row(row)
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

    # -------------------------------------------------------------- incidents
    @staticmethod
    def _incident_from_row(row: Any) -> IncidentRecord:
        return IncidentRecord.model_validate(
            _row_data(row, _INCIDENT_COLUMNS, _INCIDENT_JSON_COLUMNS)
        )

    @staticmethod
    def _incident_params(inc: IncidentRecord) -> tuple[Any, ...]:
        dumped = inc.model_dump(mode="json")
        return (
            inc.incident_id, inc.title, inc.severity, float(inc.confidence),
            inc.confidence_rationale,
            _json(dumped["alert_ids"]), _json(dumped["finding_ids"]),
            _json(dumped["agent_sources"]),
            _to_utc(inc.first_observed_time), _to_utc(inc.last_observed_time),
            _to_utc(inc.created_at), _to_utc(inc.updated_at), inc.summary,
            _json(dumped["confirmed_facts"]), _json(dumped["hypotheses"]),
            inc.cross_agent_analysis, inc.impact_assessment,
            _json(dumped["unconfirmed_impact"]),
            _json(dumped["missing_information"]),
            _json(dumped["rejected_candidates"]),
            inc.historical_context_used,
            _json(dumped["attack_chain"]), _json(dumped["timeline"]),
            _json(dumped["relationship_assessments"]),
            _json(dumped["uncertain_relationships"]),
            _json(dumped["recommended_actions"]),
            _json(dumped["report"]), _json(dumped["audit_history"]),
            inc.merged_into_incident_id,
            _json(dumped["merged_source_incident_ids"]),
        )

    _INCIDENT_INSERT = (
        f"INSERT INTO incidents ({_INCIDENT_SELECT}) VALUES ("
        "$1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9,$10,$11,$12,$13,"
        "$14::jsonb,$15::jsonb,$16,$17,$18::jsonb,$19::jsonb,$20::jsonb,$21,"
        "$22::jsonb,$23::jsonb,$24::jsonb,$25::jsonb,$26::jsonb,$27::jsonb,"
        "$28::jsonb,$29,$30::jsonb)"
    )
    _INCIDENT_UPSERT = _INCIDENT_INSERT + " ON CONFLICT (incident_id) DO UPDATE SET " + ", ".join(
        f"{c} = EXCLUDED.{c}" for c in _INCIDENT_COLUMNS[1:]
    )

    async def _upsert_relationship(self, conn: Any, rel: RelationshipAssessment) -> None:
        await conn.execute(
            "INSERT INTO finding_relationships (relationship_id, source_finding_id, "
            "target_finding_id, target_incident_id, status, relationship_type, reasoning, "
            "supporting_evidence, contradicting_evidence, shared_entities_contextual, "
            "missing_information, confidence, assessed_at) VALUES "
            "($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb,$12,$13) "
            "ON CONFLICT (relationship_id) DO UPDATE SET "
            "source_finding_id=EXCLUDED.source_finding_id, "
            "target_finding_id=EXCLUDED.target_finding_id, "
            "target_incident_id=EXCLUDED.target_incident_id, status=EXCLUDED.status, "
            "relationship_type=EXCLUDED.relationship_type, reasoning=EXCLUDED.reasoning, "
            "supporting_evidence=EXCLUDED.supporting_evidence, "
            "contradicting_evidence=EXCLUDED.contradicting_evidence, "
            "shared_entities_contextual=EXCLUDED.shared_entities_contextual, "
            "missing_information=EXCLUDED.missing_information, "
            "confidence=EXCLUDED.confidence, assessed_at=EXCLUDED.assessed_at",
            rel.relationship_id, rel.source_finding_id, rel.target_finding_id,
            rel.target_incident_id, rel.status, rel.relationship_type, rel.reasoning,
            _json(list(rel.supporting_evidence)), _json(list(rel.contradicting_evidence)),
            _json(list(rel.shared_entities_contextual)),
            _json(list(rel.missing_information)), float(rel.confidence),
            _to_utc(rel.assessed_at),
        )

    async def _upsert_uncertain(self, conn: Any, unc: UncertainRelationship) -> None:
        await conn.execute(
            "INSERT INTO uncertain_relationships (uncertainty_id, finding_id, "
            "candidate_incident_id, candidate_finding_id, reason_for_uncertainty, "
            "supporting_evidence, contradicting_evidence, needed_evidence, recorded_at) VALUES "
            "($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9) "
            "ON CONFLICT (uncertainty_id) DO UPDATE SET "
            "finding_id=EXCLUDED.finding_id, "
            "candidate_incident_id=EXCLUDED.candidate_incident_id, "
            "candidate_finding_id=EXCLUDED.candidate_finding_id, "
            "reason_for_uncertainty=EXCLUDED.reason_for_uncertainty, "
            "supporting_evidence=EXCLUDED.supporting_evidence, "
            "contradicting_evidence=EXCLUDED.contradicting_evidence, "
            "needed_evidence=EXCLUDED.needed_evidence, recorded_at=EXCLUDED.recorded_at",
            unc.uncertainty_id, unc.finding_id, unc.candidate_incident_id,
            unc.candidate_finding_id, unc.reason_for_uncertainty,
            _json(list(unc.supporting_evidence)),
            _json(list(unc.contradicting_evidence)), _json(list(unc.needed_evidence)),
            _to_utc(unc.recorded_at),
        )

    async def _upsert_recommendation(self, conn: Any, act: RecommendedAction) -> None:
        await conn.execute(
            "INSERT INTO incident_recommendations (action_id, incident_id, action_type, "
            "name, description, target, reason, supporting_evidence, expected_benefit, "
            "risks, prerequisites, confidence, approval_status, approved_by, "
            "decision_reason, decided_at, created_at) VALUES "
            "($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb,$11::jsonb,$12,$13,$14,$15,$16,$17) "
            "ON CONFLICT (action_id) DO UPDATE SET "
            "incident_id=EXCLUDED.incident_id, action_type=EXCLUDED.action_type, "
            "name=EXCLUDED.name, description=EXCLUDED.description, target=EXCLUDED.target, "
            "reason=EXCLUDED.reason, supporting_evidence=EXCLUDED.supporting_evidence, "
            "expected_benefit=EXCLUDED.expected_benefit, risks=EXCLUDED.risks, "
            "prerequisites=EXCLUDED.prerequisites, confidence=EXCLUDED.confidence, "
            "approval_status=EXCLUDED.approval_status, approved_by=EXCLUDED.approved_by, "
            "decision_reason=EXCLUDED.decision_reason, decided_at=EXCLUDED.decided_at, "
            "created_at=EXCLUDED.created_at",
            act.action_id, act.incident_id, act.action_type, act.name, act.description,
            act.target, act.reason, _json(list(act.supporting_evidence)),
            act.expected_benefit, _json(list(act.risks)), _json(list(act.prerequisites)),
            float(act.confidence), act.approval_status, act.approved_by,
            act.decision_reason, _to_utc(act.decided_at), _to_utc(act.created_at),
        )

    async def _sync_incident_children(self, conn: Any, incident: IncidentRecord) -> None:
        await conn.execute(
            "DELETE FROM incident_findings WHERE incident_id = $1", incident.incident_id
        )
        for fid in incident.finding_ids:
            await conn.execute(
                "INSERT INTO incident_findings (incident_id, finding_id) VALUES ($1,$2) "
                "ON CONFLICT (incident_id, finding_id) DO NOTHING",
                incident.incident_id, fid,
            )
        await conn.execute(
            "DELETE FROM incident_audit WHERE incident_id = $1", incident.incident_id
        )
        for entry in incident.audit_history:
            await conn.execute(
                "INSERT INTO incident_audit (incident_id, action, reason, alert_ids, "
                "finding_ids, details, entry_timestamp) VALUES "
                "($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb,$7)",
                incident.incident_id, entry.action, entry.reason,
                _json(list(entry.alert_ids)), _json(list(entry.finding_ids)),
                _json(entry.details), _to_utc(entry.timestamp),
            )
        for rel in incident.relationship_assessments:
            await self._upsert_relationship(conn, rel)
        for unc in incident.uncertain_relationships:
            await self._upsert_uncertain(conn, unc)
        for act in incident.recommended_actions:
            await self._upsert_recommendation(conn, act)

    async def _upsert_incident(self, conn: Any, incident: IncidentRecord) -> None:
        await conn.execute(self._INCIDENT_UPSERT, *self._incident_params(incident))
        await self._sync_incident_children(conn, incident)

    async def allocate_incident_id(self) -> str:
        try:
            async with self._connection() as conn:
                while True:
                    value = await conn.fetchval(
                        "SELECT nextval('correlation_incident_seq')"
                    )
                    candidate = f"INC-{int(value):04d}"
                    exists = await conn.fetchval(
                        "SELECT 1 FROM incidents WHERE incident_id = $1", candidate
                    )
                    if exists is None:
                        return candidate
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("allocate_incident_id", exc) from exc

    async def create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        try:
            async with self._write_tx() as conn:
                existing = await conn.fetchrow(
                    "SELECT incident_id FROM incidents WHERE incident_id = $1",
                    incident.incident_id,
                )
                if existing is not None:
                    raise CorrelationRepositoryError(
                        f"Incident {incident.incident_id!r} already exists."
                    )
                await conn.execute(self._INCIDENT_INSERT, *self._incident_params(incident))
                await self._sync_incident_children(conn, incident)
        except CorrelationRepositoryError:
            raise
        except Exception as exc:  # noqa: BLE001
            if _is_unique_violation(exc):
                raise CorrelationRepositoryError(
                    f"Incident {incident.incident_id!r} already exists."
                ) from exc
            raise self._wrap("create_incident", exc) from exc
        return incident

    async def update_incident(self, incident: IncidentRecord) -> IncidentRecord:
        try:
            async with self._write_tx() as conn:
                existing = await conn.fetchrow(
                    "SELECT incident_id FROM incidents WHERE incident_id = $1 FOR UPDATE",
                    incident.incident_id,
                )
                if existing is None:
                    raise CorrelationRepositoryError(
                        f"Cannot update missing incident {incident.incident_id!r}."
                    )
                await self._upsert_incident(conn, incident)
        except CorrelationRepositoryError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("update_incident", exc) from exc
        return incident

    async def get_incident(self, incident_id: str) -> IncidentRecord | None:
        try:
            async with self._connection() as conn:
                row = await conn.fetchrow(
                    f"SELECT {_INCIDENT_SELECT} FROM incidents WHERE incident_id = $1",
                    incident_id,
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("get_incident", exc) from exc
        return self._incident_from_row(row) if row is not None else None

    async def list_incidents(self) -> list[IncidentRecord]:
        try:
            async with self._connection() as conn:
                rows = await conn.fetch(
                    f"SELECT {_INCIDENT_SELECT} FROM incidents "
                    "ORDER BY created_at, incident_id"
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("list_incidents", exc) from exc
        return [self._incident_from_row(r) for r in rows]

    async def search_incidents(
        self, *, start_time=None, end_time=None, statuses=None, entities=None, limit=50
    ) -> list[IncidentRecord]:
        try:
            async with self._connection() as conn:
                rows = await conn.fetch(
                    f"SELECT {_INCIDENT_SELECT} FROM incidents "
                    "WHERE ($1::timestamptz IS NULL OR COALESCE(last_observed_time, updated_at) >= $1) "
                    "AND ($2::timestamptz IS NULL OR COALESCE(first_observed_time, created_at) <= $2) "
                    "ORDER BY COALESCE(last_observed_time, updated_at) DESC, incident_id DESC "
                    "LIMIT $3",
                    _to_utc(start_time), _to_utc(end_time), _SEARCH_FETCH_CAP,
                )
                incidents = [self._incident_from_row(r) for r in rows]
                entities_lower = {
                    e.strip().lower()
                    for e in (entities or [])
                    if isinstance(e, str) and e.strip()
                }
                if not entities_lower:
                    return incidents[: max(1, limit)]
                wanted_ids = sorted(
                    {fid for inc in incidents for fid in inc.finding_ids}
                )
                findings_by_id: dict[str, NormalizedFinding] = {}
                if wanted_ids:
                    frows = await conn.fetch(
                        f"SELECT {_FINDING_SELECT} FROM correlation_findings "
                        "WHERE finding_id = ANY($1::text[])",
                        wanted_ids,
                    )
                    findings_by_id = {
                        f.finding_id: f for f in map(self._finding_from_row, frows)
                    }
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("search_incidents", exc) from exc

        def _matches(inc: IncidentRecord) -> bool:
            for fid in inc.finding_ids:
                finding = findings_by_id.get(fid)
                if finding is not None and finding_matches_entities(finding, entities_lower):
                    return True
            blob = " ".join([inc.title, inc.summary, *inc.alert_ids]).lower()
            return any(ent in blob for ent in entities_lower)

        return [inc for inc in incidents if _matches(inc)][: max(1, limit)]

    # ------------------------------------------------- relationships / recs
    async def save_relationship(
        self, relationship: RelationshipAssessment
    ) -> RelationshipAssessment:
        try:
            async with self._write_tx() as conn:
                await self._upsert_relationship(conn, relationship)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("save_relationship", exc) from exc
        return relationship

    async def save_uncertain_relationship(
        self, uncertain: UncertainRelationship
    ) -> UncertainRelationship:
        try:
            async with self._write_tx() as conn:
                await self._upsert_uncertain(conn, uncertain)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("save_uncertain_relationship", exc) from exc
        return uncertain

    async def save_recommendation(
        self, recommendation: RecommendedAction
    ) -> RecommendedAction:
        try:
            async with self._write_tx() as conn:
                await self._upsert_recommendation(conn, recommendation)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("save_recommendation", exc) from exc
        return recommendation

    async def update_recommendation_approval(
        self, *, incident_id, action_id, approval_status, decided_by, decision_reason=""
    ) -> RecommendedAction:
        if not decided_by or not decided_by.strip():
            raise ValueError("decided_by is required for SOC approval updates.")
        try:
            async with self._write_tx() as conn:
                row = await conn.fetchrow(
                    f"SELECT {_INCIDENT_SELECT} FROM incidents "
                    "WHERE incident_id = $1 FOR UPDATE",
                    incident_id,
                )
                if row is None:
                    raise CorrelationRepositoryError(
                        f"Incident {incident_id!r} not found."
                    )
                incident = self._incident_from_row(row)
                target_action: RecommendedAction | None = None
                for idx, action in enumerate(incident.recommended_actions):
                    if action.action_id != action_id:
                        continue
                    allowed = ALLOWED_APPROVAL_TRANSITIONS.get(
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
                await self._upsert_incident(conn, incident)
                return target_action
        except (CorrelationRepositoryError, ValueError):
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("update_recommendation_approval", exc) from exc

    # ---------------------------------------------------------------- merges
    @staticmethod
    def _merge_params(prop: MergeRecommendation) -> tuple[Any, ...]:
        return (
            prop.merge_id, prop.canonical_incident_id, prop.status, prop.reasoning,
            _json(list(prop.supporting_evidence)),
            _json(list(prop.contradicting_evidence)),
            _to_utc(prop.created_at), prop.decided_by, _to_utc(prop.decided_at),
            prop.decision_reason, _to_utc(prop.executed_at),
        )

    _MERGE_UPSERT = (
        "INSERT INTO merge_recommendations (merge_id, canonical_incident_id, status, "
        "reasoning, supporting_evidence, contradicting_evidence, created_at, decided_by, "
        "decided_at, decision_reason, executed_at) VALUES "
        "($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10,$11) "
        "ON CONFLICT (merge_id) DO UPDATE SET "
        "canonical_incident_id=EXCLUDED.canonical_incident_id, status=EXCLUDED.status, "
        "reasoning=EXCLUDED.reasoning, supporting_evidence=EXCLUDED.supporting_evidence, "
        "contradicting_evidence=EXCLUDED.contradicting_evidence, "
        "created_at=EXCLUDED.created_at, decided_by=EXCLUDED.decided_by, "
        "decided_at=EXCLUDED.decided_at, decision_reason=EXCLUDED.decision_reason, "
        "executed_at=EXCLUDED.executed_at"
    )

    async def _sync_merge_sources(self, conn: Any, prop: MergeRecommendation) -> None:
        await conn.execute(
            "DELETE FROM merge_recommendation_sources WHERE merge_id = $1", prop.merge_id
        )
        for sid in prop.source_incident_ids:
            await conn.execute(
                "INSERT INTO merge_recommendation_sources (merge_id, incident_id) VALUES ($1,$2) "
                "ON CONFLICT (merge_id, incident_id) DO NOTHING",
                prop.merge_id, sid,
            )

    async def save_merge_recommendation(
        self, proposal: MergeRecommendation
    ) -> MergeRecommendation:
        try:
            async with self._write_tx() as conn:
                await conn.execute(self._MERGE_UPSERT, *self._merge_params(proposal))
                await self._sync_merge_sources(conn, proposal)
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("save_merge_recommendation", exc) from exc
        return proposal

    async def get_merge_recommendation(self, merge_id: str) -> MergeRecommendation | None:
        try:
            async with self._connection() as conn:
                row = await conn.fetchrow(
                    "SELECT merge_id, canonical_incident_id, status, reasoning, "
                    "supporting_evidence, contradicting_evidence, created_at, decided_by, "
                    "decided_at, decision_reason, executed_at "
                    "FROM merge_recommendations WHERE merge_id = $1",
                    merge_id,
                )
                if row is None:
                    return None
                source_rows = await conn.fetch(
                    "SELECT incident_id FROM merge_recommendation_sources "
                    "WHERE merge_id = $1 ORDER BY incident_id",
                    merge_id,
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("get_merge_recommendation", exc) from exc
        data = dict(row)
        data["source_incident_ids"] = [r["incident_id"] for r in source_rows]
        for key in ("supporting_evidence", "contradicting_evidence"):
            data[key] = _json_load(data.get(key), [])
        return MergeRecommendation.model_validate(data)

    async def update_merge_recommendation(
        self, proposal: MergeRecommendation
    ) -> MergeRecommendation:
        try:
            async with self._write_tx() as conn:
                existing = await conn.fetchrow(
                    "SELECT merge_id FROM merge_recommendations WHERE merge_id = $1 FOR UPDATE",
                    proposal.merge_id,
                )
                if existing is None:
                    raise CorrelationRepositoryError(
                        f"MergeRecommendation {proposal.merge_id!r} not found."
                    )
                await conn.execute(self._MERGE_UPSERT, *self._merge_params(proposal))
                await self._sync_merge_sources(conn, proposal)
        except CorrelationRepositoryError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("update_merge_recommendation", exc) from exc
        return proposal

    # ------------------------------------------------------------ report meta
    async def update_incident_report_metadata(
        self, incident_id: str, report: ReportMetadata
    ) -> IncidentRecord:
        try:
            async with self._write_tx() as conn:
                row = await conn.fetchrow(
                    f"SELECT {_INCIDENT_SELECT} FROM incidents "
                    "WHERE incident_id = $1 FOR UPDATE",
                    incident_id,
                )
                if row is None:
                    raise CorrelationRepositoryError(
                        f"Incident {incident_id!r} not found for report metadata update."
                    )
                incident = self._incident_from_row(row)
                incident.report = report
                incident.updated_at = datetime.now(timezone.utc)
                audit_action = (
                    "REPORT_GENERATED" if report.status == "GENERATED" else "REPORT_FAILED"
                )
                incident.audit_history.append(
                    IncidentAuditEntry(
                        action=audit_action,  # type: ignore[arg-type]
                        reason=(
                            f"Report {report.status.lower()} at {report.path}"
                            if report.status == "GENERATED"
                            else f"Report generation failed: {report.error_message or 'unknown error'}"
                        ),
                        details=report.model_dump(mode="json"),
                    )
                )
                await self._upsert_incident(conn, incident)
                return incident
        except CorrelationRepositoryError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("update_incident_report_metadata", exc) from exc

    # ------------------------------------------------------------ runs
    async def get_correlation_run(self, idempotency_key: str) -> CorrelationResult | None:
        if not idempotency_key:
            return None
        try:
            async with self._connection() as conn:
                row = await conn.fetchrow(
                    "SELECT result FROM correlation_runs WHERE idempotency_key = $1",
                    idempotency_key,
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("get_correlation_run", exc) from exc
        if row is None:
            return None
        try:
            return CorrelationResult.model_validate(_json_load(row["result"], None))
        except Exception:  # noqa: BLE001 - mirror mock: corrupt run ignored
            return None

    async def save_correlation_run(
        self, idempotency_key: str, result: CorrelationResult
    ) -> None:
        if not idempotency_key:
            return
        try:
            async with self._write_tx() as conn:
                await conn.execute(
                    "INSERT INTO correlation_runs (idempotency_key, correlation_run_id, "
                    "alert_id, status, result) VALUES ($1,$2,$3,$4,$5::jsonb) "
                    "ON CONFLICT (idempotency_key) DO UPDATE SET "
                    "correlation_run_id=EXCLUDED.correlation_run_id, "
                    "alert_id=EXCLUDED.alert_id, status=EXCLUDED.status, "
                    "result=EXCLUDED.result "
                    # Never overwrite a successful run with a PARTIAL/FAILED
                    # replay record (mirrors the mock repository guard).
                    "WHERE correlation_runs.status <> 'COMPLETED' "
                    "OR EXCLUDED.status = 'COMPLETED'",
                    idempotency_key, result.correlation_run_id, result.alert_id,
                    result.status, _json(result.model_dump(mode="json")),
                )
        except Exception as exc:  # noqa: BLE001
            raise self._wrap("save_correlation_run", exc) from exc
