"""Validated persistence tools for incidents, relationships, and recommendations."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from app.modules.correlation.repositories.base import (
    CorrelationRepositoryError,
    FindingsRepository,
)
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentAuditEntry, IncidentRecord
from app.modules.correlation.schemas.recommendations import (
    ALLOWED_ACTION_TYPES,
    ActionType,
    RecommendedAction,
)
from app.modules.correlation.schemas.relationships import (
    RelationshipAssessment,
    RelationshipStatus,
    RelationshipType,
)


def _valid_evidence_for_findings(findings: list[NormalizedFinding]) -> set[str]:
    valid: set[str] = set()
    for f in findings:
        for ref in f.evidence_refs:
            valid.add(ref.evidence_id)
        if f.result_id:
            valid.add(f.result_id)
        valid.add(f.alert_id)
        valid.add(f.finding_id)
    return valid


def _validate_evidence_refs(
    refs: list[str] | None,
    valid_ids: set[str],
    context: str,
) -> list[str]:
    cleaned: list[str] = []
    for raw in refs or []:
        ref = raw.strip()
        if not ref:
            continue
        if ref not in valid_ids:
            raise CorrelationRepositoryError(
                f"Invalid evidence reference {ref!r} for {context}."
            )
        if ref not in cleaned:
            cleaned.append(ref)
    return cleaned


def create_incident_record(
    repository: FindingsRepository,
    *,
    title: str,
    summary: str,
    finding_ids: list[str],
    severity: str = "MEDIUM",
    confidence: float = 0.5,
    status: str = "OPEN",
) -> IncidentRecord:
    """Validate referenced finding IDs and create a new incident in the repository."""
    if not finding_ids:
        raise CorrelationRepositoryError(
            "Cannot create incident: finding_ids must not be empty."
        )
    if len(set(finding_ids)) != len(finding_ids):
        raise CorrelationRepositoryError(
            "Cannot create incident: duplicate finding_ids are not allowed."
        )
    if status == "MERGED":
        raise CorrelationRepositoryError(
            "Cannot create incident directly with MERGED status."
        )

    validated_findings: list[NormalizedFinding] = []
    for fid in finding_ids:
        found = repository.get_finding(fid)
        if found is None:
            raise CorrelationRepositoryError(
                f"Cannot create incident: referenced finding {fid!r} does not exist."
            )
        if found.incident_id is not None:
            raise CorrelationRepositoryError(
                f"Cannot create incident: finding {fid!r} is already assigned to {found.incident_id!r}."
            )
        validated_findings.append(found)

    incident_id = repository.allocate_incident_id()
    alert_ids = list(dict.fromkeys(f.alert_id for f in validated_findings))
    agent_sources = list(dict.fromkeys(f.agent_id for f in validated_findings))
    times = [f.event_time for f in validated_findings if f.event_time is not None]
    incident = IncidentRecord(
        incident_id=incident_id,
        title=title.strip() or "Security Incident",
        status=status,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        confidence=max(0.0, min(1.0, float(confidence))),
        alert_ids=alert_ids,
        finding_ids=[f.finding_id for f in validated_findings],
        agent_sources=agent_sources,
        first_observed_time=min(times) if times else None,
        last_observed_time=max(times) if times else None,
        summary=summary.strip(),
        audit_history=[
            IncidentAuditEntry(
                action="CREATED",
                reason="Created via create_incident_record tool.",
                alert_ids=alert_ids,
                finding_ids=[f.finding_id for f in validated_findings],
            )
        ],
    )
    created = repository.create_incident(incident)
    for found in validated_findings:
        f_data = found.model_dump()
        f_data["incident_id"] = created.incident_id
        f_data["correlation_status"] = "ASSIGNED"
        repository.save_finding(NormalizedFinding.model_validate(f_data))
    return created


def update_incident_record(
    repository: FindingsRepository,
    *,
    incident_id: str,
    summary: str | None = None,
    severity: str | None = None,
    confidence: float | None = None,
    additional_finding_ids: list[str] | None = None,
    reason: str = "Updated via update_incident_record tool.",
    allow_reopen_closed: bool = False,
) -> IncidentRecord:
    """Validate incident & finding IDs and update an existing incident safely."""
    existing = repository.get_incident(incident_id)
    if existing is None:
        raise CorrelationRepositoryError(
            f"Cannot update incident: {incident_id!r} not found."
        )
    if existing.status == "MERGED":
        raise CorrelationRepositoryError(
            f"Merged incident {incident_id!r} cannot be updated as an active incident."
        )
    if existing.status == "CLOSED" and (not allow_reopen_closed or not reason.strip()):
        raise CorrelationRepositoryError(
            f"Closed incident {incident_id!r} cannot be updated without explicit reopen authorization and reason."
        )

    raw_add_ids = list(additional_finding_ids or [])
    if len(set(raw_add_ids)) != len(raw_add_ids):
        raise CorrelationRepositoryError(
            f"Duplicate finding IDs in additional_finding_ids for {incident_id!r}."
        )

    new_findings: list[NormalizedFinding] = []
    for fid in raw_add_ids:
        found = repository.get_finding(fid)
        if found is None:
            raise CorrelationRepositoryError(
                f"Cannot attach missing finding {fid!r} to incident {incident_id!r}."
            )
        if found.incident_id is not None and found.incident_id != incident_id:
            raise CorrelationRepositoryError(
                f"Cannot attach finding {fid!r}: already assigned to incident {found.incident_id!r}."
            )
        new_findings.append(found)

    merged_fids = list(
        dict.fromkeys([*existing.finding_ids, *[f.finding_id for f in new_findings]])
    )
    merged_alerts = list(
        dict.fromkeys([*existing.alert_ids, *[f.alert_id for f in new_findings]])
    )
    merged_agents = list(
        dict.fromkeys([*existing.agent_sources, *[f.agent_id for f in new_findings]])
    )
    obs_times = [f.event_time for f in new_findings if f.event_time is not None]
    if existing.first_observed_time is not None:
        obs_times.append(existing.first_observed_time)
    if existing.last_observed_time is not None:
        obs_times.append(existing.last_observed_time)
    first_obs = min(obs_times) if obs_times else existing.first_observed_time
    last_obs = max(obs_times) if obs_times else existing.last_observed_time

    audit_entries = list(existing.audit_history)
    if existing.status == "CLOSED" and allow_reopen_closed:
        audit_entries.append(
            IncidentAuditEntry(
                action="REOPENED",
                reason=reason,
                alert_ids=[f.alert_id for f in new_findings],
                finding_ids=[f.finding_id for f in new_findings],
                details={"previous_status": existing.status},
            )
        )
    audit_entries.append(
        IncidentAuditEntry(
            action="UPDATED",
            reason=reason,
            alert_ids=[f.alert_id for f in new_findings],
            finding_ids=[f.finding_id for f in new_findings],
        )
    )

    updated_data = existing.model_dump()
    updated_data.update(
        {
            "summary": summary.strip() if summary else existing.summary,
            "severity": severity or existing.severity,
            "confidence": (
                max(0.0, min(1.0, float(confidence)))
                if confidence is not None
                else existing.confidence
            ),
            "status": (
                "OPEN"
                if existing.status == "CLOSED" and allow_reopen_closed
                else existing.status
            ),
            "finding_ids": merged_fids,
            "alert_ids": merged_alerts,
            "agent_sources": merged_agents,
            "first_observed_time": first_obs,
            "last_observed_time": last_obs,
            "updated_at": datetime.now(timezone.utc),
            "audit_history": [a.model_dump() for a in audit_entries],
        }
    )
    validated = IncidentRecord.model_validate(updated_data)
    updated_inc = repository.update_incident(validated)

    for found in new_findings:
        if found.incident_id != incident_id or found.correlation_status != "ASSIGNED":
            f_data = found.model_dump()
            f_data["incident_id"] = incident_id
            f_data["correlation_status"] = "ASSIGNED"
            repository.save_finding(NormalizedFinding.model_validate(f_data))
    return updated_inc


def save_relationship_assessment(
    repository: FindingsRepository,
    *,
    source_finding_id: str,
    target_finding_id: str | None,
    target_incident_id: str | None,
    status: RelationshipStatus,
    relationship_type: RelationshipType,
    reasoning: str,
    supporting_evidence: list[str] | None = None,
    contradicting_evidence: list[str] | None = None,
    confidence: float = 0.5,
) -> RelationshipAssessment:
    """Validate referenced IDs, evidence, and consistency, then persist a relationship assessment."""
    src_finding = repository.get_finding(source_finding_id)
    if src_finding is None:
        raise CorrelationRepositoryError(
            f"Unknown source_finding_id {source_finding_id!r}."
        )
    if target_finding_id and target_finding_id == source_finding_id:
        raise CorrelationRepositoryError(
            f"Self-referential relationship on finding {source_finding_id!r} is invalid."
        )

    referenced_findings: list[NormalizedFinding] = [src_finding]
    tgt_finding: NormalizedFinding | None = None
    if target_finding_id:
        tgt_finding = repository.get_finding(target_finding_id)
        if tgt_finding is None:
            raise CorrelationRepositoryError(
                f"Unknown target_finding_id {target_finding_id!r}."
            )
        referenced_findings.append(tgt_finding)

    tgt_incident: IncidentRecord | None = None
    if target_incident_id:
        tgt_incident = repository.get_incident(target_incident_id)
        if tgt_incident is None:
            raise CorrelationRepositoryError(
                f"Unknown target_incident_id {target_incident_id!r}."
            )
        if tgt_incident.status == "MERGED":
            raise CorrelationRepositoryError(
                f"Target incident {target_incident_id!r} is MERGED."
            )
        if target_finding_id and target_finding_id not in tgt_incident.finding_ids:
            raise CorrelationRepositoryError(
                f"Target finding {target_finding_id!r} does not belong to target incident {target_incident_id!r}."
            )
        for fid in tgt_incident.finding_ids:
            if (f := repository.get_finding(fid)) is not None:
                referenced_findings.append(f)

    valid_ev = _valid_evidence_for_findings(referenced_findings)
    clean_sup = _validate_evidence_refs(
        supporting_evidence, valid_ev, f"relationship {source_finding_id}"
    )
    clean_con = _validate_evidence_refs(
        contradicting_evidence, valid_ev, f"relationship {source_finding_id}"
    )

    assessment = RelationshipAssessment(
        relationship_id=f"REL-{uuid4().hex[:10].upper()}",
        source_finding_id=source_finding_id,
        target_finding_id=target_finding_id,
        target_incident_id=target_incident_id,
        status=status,
        relationship_type=relationship_type,
        reasoning=reasoning.strip(),
        supporting_evidence=clean_sup,
        contradicting_evidence=clean_con,
        confidence=max(0.0, min(1.0, float(confidence))),
    )
    return repository.save_relationship(assessment)


def save_recommended_action(
    repository: FindingsRepository,
    *,
    incident_id: str,
    action_type: ActionType,
    name: str,
    description: str,
    target: str,
    reason: str,
    supporting_evidence: list[str] | None = None,
    risks: list[str] | None = None,
    confidence: float = 0.5,
) -> RecommendedAction:
    """Validate incident, evidence, & action type and persist a PENDING_APPROVAL recommendation."""
    incident = repository.get_incident(incident_id)
    if incident is None:
        raise CorrelationRepositoryError(
            f"Unknown incident_id {incident_id!r} for recommendation."
        )
    if incident.status == "MERGED":
        raise CorrelationRepositoryError(
            f"Cannot attach recommendation to MERGED incident {incident_id!r}."
        )
    if action_type not in ALLOWED_ACTION_TYPES:
        raise ValueError(f"Unsupported action_type {action_type!r}.")

    inc_findings = [
        f
        for fid in incident.finding_ids
        if (f := repository.get_finding(fid)) is not None
    ]
    valid_ev = _valid_evidence_for_findings(inc_findings)
    clean_sup = _validate_evidence_refs(
        supporting_evidence, valid_ev, f"recommendation for {incident_id}"
    )

    action = RecommendedAction(
        action_id=f"ACT-{incident_id}-{uuid4().hex[:6].upper()}",
        incident_id=incident_id,
        action_type=action_type,
        name=name.strip(),
        description=description.strip(),
        target=target.strip(),
        reason=reason.strip(),
        supporting_evidence=clean_sup,
        risks=list(risks or []),
        confidence=max(0.0, min(1.0, float(confidence))),
        approval_status="PENDING_APPROVAL",
    )
    return repository.save_recommendation(action)


# Clean tool-name aliases matching architectural naming conventions
create_incident = create_incident_record
update_incident = update_incident_record
save_relationship = save_relationship_assessment
save_recommendation = save_recommended_action
