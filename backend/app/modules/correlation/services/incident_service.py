"""Deterministic incident persistence, timeline reconstruction, and SOC approvals."""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
from uuid import uuid4

from app.modules.correlation.repositories.base import (
    CorrelationRepositoryError,
    FindingsRepository,
)
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import (
    IncidentAuditEntry,
    IncidentRecord,
    TimelineEntry,
)
from app.modules.correlation.schemas.recommendations import (
    ApprovalStatus,
    RecommendedAction,
)
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    UncertainRelationship,
)
from app.modules.correlation.services.validation_service import (
    ValidatedCorrelationPlan,
    ValidatedIncidentPlan,
)


def _merge_unique(existing: list[str], incoming: list[str]) -> list[str]:
    merged = list(existing)
    seen = set(existing)
    for item in incoming:
        if item and item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def _build_timeline_for_findings(
    findings: list[NormalizedFinding],
) -> list[TimelineEntry]:
    entries: list[TimelineEntry] = []
    any_missing_time = any(f.event_time is None for f in findings)
    for f in findings:
        desc_parts = list(f.findings)
        if not desc_parts:
            desc_parts = [
                f"Agent {f.agent_id} reported status={f.result_status}"
                + (f" for {f.alert_type}" if f.alert_type else "")
            ]
        entries.append(
            TimelineEntry(
                entry_id=f"TL-{f.finding_id}",
                event_time=f.event_time,
                ingestion_time=f.ingestion_time,
                ordering_uncertain=f.event_time is None or any_missing_time,
                alert_id=f.alert_id,
                finding_id=f.finding_id,
                agent_id=f.agent_id,
                description="; ".join(desc_parts)[:500],
                evidence_refs=[ref.evidence_id for ref in f.evidence_refs],
            )
        )

    fallback = datetime.max.replace(tzinfo=timezone.utc)
    entries.sort(
        key=lambda e: (
            e.event_time or e.ingestion_time or fallback,
            e.finding_id,
        )
    )
    return entries


def _observed_bounds(
    findings: list[NormalizedFinding],
    existing_first: datetime | None = None,
    existing_last: datetime | None = None,
) -> tuple[datetime | None, datetime | None]:
    times = [f.event_time for f in findings if f.event_time is not None]
    if existing_first is not None:
        times.append(existing_first)
    if existing_last is not None:
        times.append(existing_last)
    if not times:
        return None, None
    return min(times), max(times)


def _dedup_recommendations(
    existing: list[RecommendedAction],
    incoming: list[RecommendedAction],
    incident_id: str,
) -> list[RecommendedAction]:
    result = list(existing)
    seen_keys = {
        (a.action_type, a.target.strip().lower(), a.description.strip().lower())
        for a in existing
    }
    for act in incoming:
        key = (
            act.action_type,
            act.target.strip().lower(),
            act.description.strip().lower(),
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)
        unique_id = f"ACT-{incident_id}-{uuid4().hex[:6].upper()}"
        updated_dict = act.model_dump()
        updated_dict.update(
            {
                "action_id": unique_id,
                "incident_id": incident_id,
                "approval_status": "PENDING_APPROVAL",
            }
        )
        result.append(RecommendedAction.model_validate(updated_dict))
    return result


class IncidentPersistenceService:
    """Applies validated correlation plans to the FindingsRepository."""

    def __init__(self, repository: FindingsRepository) -> None:
        self.repository = repository

    async def persist_plan(
        self,
        plan: ValidatedCorrelationPlan,
        *,
        new_findings: list[NormalizedFinding],
        candidate_findings: list[NormalizedFinding],
    ) -> tuple[
        list[IncidentRecord],
        list[str],
        list[str],
        list[NormalizedFinding],
        list[str],
    ]:
        """Persist findings, incidents, relationships, and recommendations.

        Returns:
            (touched_incidents, created_ids, updated_ids, unassigned_findings, errors)
        """
        tx_fn = getattr(self.repository, "transaction", None)
        if callable(tx_fn):
            async with tx_fn():
                return await self._persist_plan_locked(
                    plan,
                    new_findings=new_findings,
                    candidate_findings=candidate_findings,
                )

        return await self._persist_plan_locked(
            plan,
            new_findings=new_findings,
            candidate_findings=candidate_findings,
        )

    async def _persist_plan_locked(
        self,
        plan: ValidatedCorrelationPlan,
        *,
        new_findings: list[NormalizedFinding],
        candidate_findings: list[NormalizedFinding],
    ) -> tuple[
        list[IncidentRecord],
        list[str],
        list[str],
        list[NormalizedFinding],
        list[str],
    ]:
        errors: list[str] = []
        new_by_id = {f.finding_id: f for f in new_findings}
        all_findings_by_id = {
            **{f.finding_id: f for f in candidate_findings},
            **new_by_id,
        }

        # Persist all new findings first so nothing is lost even if later steps partially fail.
        for finding in new_findings:
            try:
                await self.repository.save_finding(finding)
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"Failed to persist finding {finding.finding_id}: {type(exc).__name__}: {exc}"
                )

        touched_by_id: dict[str, IncidentRecord] = {}
        created_ids: list[str] = []
        updated_ids: list[str] = []
        assigned_new_persisted: set[str] = set()

        for inc_plan in plan.incident_plans:
            try:
                if inc_plan.action == "update_existing" and inc_plan.existing_incident_id:
                    inc, was_created = await self._apply_update(
                        inc_plan, all_findings_by_id
                    )
                else:
                    inc, was_created = await self._apply_create(
                        inc_plan, all_findings_by_id
                    )
                touched_by_id[inc.incident_id] = inc
                if was_created:
                    if inc.incident_id not in created_ids:
                        created_ids.append(inc.incident_id)
                elif (
                    inc.incident_id not in created_ids
                    and inc.incident_id not in updated_ids
                ):
                    updated_ids.append(inc.incident_id)

                # Update bidirectional finding linkage for all newly assigned findings.
                for fid in inc.finding_ids:
                    if fid not in inc_plan.assigned_finding_ids and fid not in new_by_id:
                        continue
                    current_f = (
                        new_by_id.get(fid)
                        or await self.repository.get_finding(fid)
                        or all_findings_by_id.get(fid)
                    )
                    if current_f is None:
                        continue
                    if (
                        current_f.incident_id is not None
                        and current_f.incident_id != inc.incident_id
                    ):
                        raise CorrelationRepositoryError(
                            f"Finding {fid!r} is already assigned to incident {current_f.incident_id!r}."
                        )
                    f_data = current_f.model_dump()
                    f_data["incident_id"] = inc.incident_id
                    f_data["correlation_status"] = "ASSIGNED"
                    updated_finding = NormalizedFinding.model_validate(f_data)
                    all_findings_by_id[fid] = updated_finding
                    if fid in new_by_id:
                        new_by_id[fid] = updated_finding
                        assigned_new_persisted.add(fid)
                    await self.repository.save_finding(updated_finding)

                for rel in inc.relationship_assessments:
                    await self.repository.save_relationship(rel)
                for act in inc.recommended_actions:
                    await self.repository.save_recommendation(act)

            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"Failed to persist incident plan ({inc_plan.title}): {type(exc).__name__}: {exc}"
                )

        # Persist uncertain relationships
        uncertain_by_finding: dict[str, list[UncertainRelationship]] = {}
        persisted_uncertainties: list[UncertainRelationship] = []
        for unc in plan.uncertain_relationships:
            unique_unc = unc.model_copy(
                update={"uncertainty_id": f"UNC-{uuid4().hex[:8].upper()}"}
            )
            uncertain_by_finding.setdefault(unique_unc.finding_id, []).append(unique_unc)
            try:
                await self.repository.save_uncertain_relationship(unique_unc)
                persisted_uncertainties.append(unique_unc)
                if unique_unc.candidate_incident_id:
                    cand_inc = await self.repository.get_incident(unique_unc.candidate_incident_id)
                    if cand_inc is not None and cand_inc.merged_into_incident_id is None:
                        existing_unc_keys = {
                            (
                                u.finding_id,
                                u.candidate_incident_id,
                                u.candidate_finding_id,
                            )
                            for u in cand_inc.uncertain_relationships
                        }
                        ukey = (
                            unique_unc.finding_id,
                            unique_unc.candidate_incident_id,
                            unique_unc.candidate_finding_id,
                        )
                        if ukey not in existing_unc_keys:
                            cand_data = cand_inc.model_dump()
                            cand_data["uncertain_relationships"] = [
                                *[u.model_dump() for u in cand_inc.uncertain_relationships],
                                unique_unc.model_dump(),
                            ]
                            cand_data["updated_at"] = datetime.now(timezone.utc)
                            updated_cand = await self.repository.update_incident(
                                IncidentRecord.model_validate(cand_data)
                            )
                            if updated_cand.incident_id in touched_by_id:
                                touched_by_id[updated_cand.incident_id] = updated_cand
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"Failed to persist uncertain relationship {unique_unc.uncertainty_id}: {type(exc).__name__}: {exc}"
                )

        plan.uncertain_relationships[:] = persisted_uncertainties

        # Ensure every new finding not persisted into an incident is preserved in unassigned_models.
        unassigned_ids = list(plan.unassigned_finding_ids)
        for fid in new_by_id:
            if fid not in assigned_new_persisted and fid not in unassigned_ids:
                unassigned_ids.append(fid)

        unassigned_models: list[NormalizedFinding] = []
        for fid in unassigned_ids:
            if fid in new_by_id:
                status = (
                    "UNCERTAIN"
                    if fid in uncertain_by_finding
                    else "UNASSIGNED"
                )
                f_data = new_by_id[fid].model_dump()
                f_data["incident_id"] = None
                f_data["correlation_status"] = status
                updated_f = NormalizedFinding.model_validate(f_data)
                new_by_id[fid] = updated_f
                unassigned_models.append(updated_f)
                try:
                    await self.repository.save_finding(updated_f)
                except Exception as exc:  # noqa: BLE001
                    errors.append(
                        f"Failed to update unassigned finding {fid}: {type(exc).__name__}: {exc}"
                    )

        persisted_merges: list[MergeRecommendation] = []
        for prop in plan.merge_recommendations:
            try:
                unique_prop = prop.model_copy(
                    update={"merge_id": f"MRG-{uuid4().hex[:8].upper()}"}
                )
                canon = await self.repository.get_incident(unique_prop.canonical_incident_id)
                if canon is not None and canon.merged_into_incident_id is not None:
                    raise CorrelationRepositoryError(
                        f"Canonical incident {canon.incident_id!r} is already MERGED."
                    )
                await self.repository.save_merge_recommendation(unique_prop)
                persisted_merges.append(unique_prop)
                if canon is not None:
                    canon_data = canon.model_dump()
                    canon_data["audit_history"] = [
                        *[a.model_dump() for a in canon.audit_history],
                        IncidentAuditEntry(
                            action="MERGE_RECOMMENDED",
                            reason=unique_prop.reasoning,
                            details={
                                "merge_id": unique_prop.merge_id,
                                "source_incident_ids": unique_prop.source_incident_ids,
                                "status": unique_prop.status,
                            },
                        ).model_dump(),
                    ]
                    canon_data["updated_at"] = datetime.now(timezone.utc)
                    updated_canon = await self.repository.update_incident(
                        IncidentRecord.model_validate(canon_data)
                    )
                    if updated_canon.incident_id in touched_by_id:
                        touched_by_id[updated_canon.incident_id] = updated_canon
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"Failed to persist merge recommendation: {type(exc).__name__}: {exc}"
                )

        plan.merge_recommendations[:] = persisted_merges

        return (
            list(touched_by_id.values()),
            created_ids,
            updated_ids,
            unassigned_models,
            errors,
        )

    async def _apply_create(
        self,
        inc_plan: ValidatedIncidentPlan,
        all_findings_by_id: dict[str, NormalizedFinding],
    ) -> tuple[IncidentRecord, bool]:
        unique_fids = list(dict.fromkeys(inc_plan.assigned_finding_ids))
        if not unique_fids:
            raise CorrelationRepositoryError(
                "Cannot create incident with empty finding_ids."
            )

        # Guard against duplicate incident creation if findings were already persisted in a partial prior run.
        existing_inc_ids: set[str] = set()
        for fid in unique_fids:
            persisted = await self.repository.get_finding(fid)
            if persisted is not None and persisted.incident_id is not None:
                existing_inc_ids.add(persisted.incident_id)

        if len(existing_inc_ids) > 1:
            raise CorrelationRepositoryError(
                f"Findings already belong to multiple incidents ({sorted(existing_inc_ids)}); refusing to duplicate or reassign."
            )

        if len(existing_inc_ids) == 1:
            sole_inc_id = next(iter(existing_inc_ids))
            sole_inc = await self.repository.get_incident(sole_inc_id)
            if sole_inc is None:
                raise CorrelationRepositoryError(
                    f"Finding points to missing incident {sole_inc_id!r}."
                )
            if sole_inc.merged_into_incident_id is not None:
                raise CorrelationRepositoryError(
                    f"Merged incident {sole_inc_id!r} cannot be updated during create recovery."
                )
            recovered_plan = ValidatedIncidentPlan(
                action="update_existing",
                existing_incident_id=sole_inc_id,
                title=inc_plan.title,
                severity=inc_plan.severity,
                confidence=inc_plan.confidence,
                confidence_rationale=inc_plan.confidence_rationale,
                assigned_finding_ids=unique_fids,
                summary=inc_plan.summary,
                confirmed_facts=inc_plan.confirmed_facts,
                hypotheses=inc_plan.hypotheses,
                cross_agent_analysis=inc_plan.cross_agent_analysis,
                impact_assessment=inc_plan.impact_assessment,
                unconfirmed_impact=inc_plan.unconfirmed_impact,
                missing_information=inc_plan.missing_information,
                rejected_candidates=inc_plan.rejected_candidates,
                historical_context_used=inc_plan.historical_context_used,
                relationships=inc_plan.relationships,
                attack_chain=inc_plan.attack_chain,
                recommended_actions=inc_plan.recommended_actions,
            )
            return await self._apply_update(recovered_plan, all_findings_by_id)

        findings = [
            f
            for fid in unique_fids
            if (f := all_findings_by_id.get(fid) or await self.repository.get_finding(fid))
            is not None
        ]
        if len(findings) != len(unique_fids):
            missing = [
                fid for fid in unique_fids if fid not in {f.finding_id for f in findings}
            ]
            raise CorrelationRepositoryError(
                f"Cannot create incident: missing finding records {missing}."
            )

        incident_id = await self.repository.allocate_incident_id()
        alert_ids = _merge_unique([], [f.alert_id for f in findings])
        agent_sources = _merge_unique([], [f.agent_id for f in findings])
        first_obs, last_obs = _observed_bounds(findings)
        timeline = _build_timeline_for_findings(findings)
        recs = _dedup_recommendations([], inc_plan.recommended_actions, incident_id)
        unique_rels = [
            rel.model_copy(
                update={
                    "relationship_id": f"REL-{incident_id}-{uuid4().hex[:6].upper()}"
                }
            )
            for rel in inc_plan.relationships
        ]

        audit = [
            IncidentAuditEntry(
                action="CREATED",
                reason=inc_plan.historical_context_used
                or "Standalone or grouped incident created by Correlator.",
                alert_ids=alert_ids,
                finding_ids=unique_fids,
            )
        ]

        record = IncidentRecord(
            incident_id=incident_id,
            title=inc_plan.title,
            severity=inc_plan.severity,  # type: ignore[arg-type]
            confidence=inc_plan.confidence,
            confidence_rationale=inc_plan.confidence_rationale,
            alert_ids=alert_ids,
            finding_ids=unique_fids,
            agent_sources=agent_sources,
            first_observed_time=first_obs,
            last_observed_time=last_obs,
            summary=inc_plan.summary,
            confirmed_facts=inc_plan.confirmed_facts,
            hypotheses=inc_plan.hypotheses,
            cross_agent_analysis=inc_plan.cross_agent_analysis,
            impact_assessment=inc_plan.impact_assessment,
            unconfirmed_impact=inc_plan.unconfirmed_impact,
            missing_information=inc_plan.missing_information,
            rejected_candidates=inc_plan.rejected_candidates,
            historical_context_used=inc_plan.historical_context_used,
            attack_chain=inc_plan.attack_chain,
            timeline=timeline,
            relationship_assessments=unique_rels,
            recommended_actions=recs,
            audit_history=audit,
        )
        return await self.repository.create_incident(record), True

    async def _apply_update(
        self,
        inc_plan: ValidatedIncidentPlan,
        all_findings_by_id: dict[str, NormalizedFinding],
    ) -> tuple[IncidentRecord, bool]:
        assert inc_plan.existing_incident_id is not None
        existing = await self.repository.get_incident(inc_plan.existing_incident_id)
        if existing is None:
            raise CorrelationRepositoryError(
                f"Existing incident {inc_plan.existing_incident_id!r} disappeared."
            )

        if existing.merged_into_incident_id is not None:
            raise CorrelationRepositoryError(
                f"Merged incident {existing.incident_id!r} cannot be updated as an active incident."
            )

        unique_assigned = list(dict.fromkeys(inc_plan.assigned_finding_ids))
        for fid in unique_assigned:
            persisted = await self.repository.get_finding(fid)
            if (
                persisted is not None
                and persisted.incident_id is not None
                and persisted.incident_id != existing.incident_id
            ):
                raise CorrelationRepositoryError(
                    f"Finding {fid!r} already belongs to incident {persisted.incident_id!r}."
                )

        merged_finding_ids = _merge_unique(existing.finding_ids, unique_assigned)
        all_inc_findings: list[NormalizedFinding] = []
        for fid in merged_finding_ids:
            found = all_findings_by_id.get(fid) or await self.repository.get_finding(fid)
            if found is not None:
                all_inc_findings.append(found)

        alert_ids = _merge_unique(
            existing.alert_ids, [f.alert_id for f in all_inc_findings]
        )
        agent_sources = _merge_unique(
            existing.agent_sources, [f.agent_id for f in all_inc_findings]
        )
        first_obs, last_obs = _observed_bounds(
            all_inc_findings, existing.first_observed_time, existing.last_observed_time
        )
        timeline = _build_timeline_for_findings(all_inc_findings)

        existing_rels = list(existing.relationship_assessments)
        seen_rel_keys = {
            (r.source_finding_id, r.target_finding_id, r.target_incident_id, r.status)
            for r in existing_rels
        }
        for rel in inc_plan.relationships:
            rkey = (
                rel.source_finding_id,
                rel.target_finding_id,
                rel.target_incident_id,
                rel.status,
            )
            if rkey not in seen_rel_keys:
                seen_rel_keys.add(rkey)
                existing_rels.append(
                    rel.model_copy(
                        update={"relationship_id": f"REL-{existing.incident_id}-{uuid4().hex[:6].upper()}"}
                    )
                )

        merged_recs = _dedup_recommendations(
            existing.recommended_actions,
            inc_plan.recommended_actions,
            existing.incident_id,
        )

        new_audit_entries = list(existing.audit_history)
        updated_alert_ids = list(
            dict.fromkeys(
                f.alert_id
                for f in all_inc_findings
                if f.finding_id in unique_assigned
            )
        )
        new_audit_entries.append(
            IncidentAuditEntry(
                action="UPDATED",
                reason=inc_plan.historical_context_used
                or "Updated incident with newly correlated investigation findings.",
                alert_ids=updated_alert_ids,
                finding_ids=list(unique_assigned),
                details={
                    "previous_severity": existing.severity,
                    "previous_confidence": existing.confidence,
                    "new_severity": inc_plan.severity,
                    "new_confidence": inc_plan.confidence,
                },
            )
        )

        updated_data = existing.model_dump()
        updated_data.update(
            {
                "title": inc_plan.title or existing.title,
                "severity": inc_plan.severity,
                "confidence": inc_plan.confidence,
                "confidence_rationale": inc_plan.confidence_rationale or existing.confidence_rationale,
                "alert_ids": alert_ids,
                "finding_ids": merged_finding_ids,
                "agent_sources": agent_sources,
                "first_observed_time": first_obs,
                "last_observed_time": last_obs,
                "updated_at": datetime.now(timezone.utc),
                "summary": inc_plan.summary or existing.summary,
                "confirmed_facts": _merge_unique(existing.confirmed_facts, inc_plan.confirmed_facts),
                "hypotheses": inc_plan.hypotheses or existing.hypotheses,
                "cross_agent_analysis": inc_plan.cross_agent_analysis or existing.cross_agent_analysis,
                "impact_assessment": inc_plan.impact_assessment or existing.impact_assessment,
                "unconfirmed_impact": _merge_unique(existing.unconfirmed_impact, inc_plan.unconfirmed_impact),
                "missing_information": inc_plan.missing_information or existing.missing_information,
                "rejected_candidates": _merge_unique(existing.rejected_candidates, inc_plan.rejected_candidates),
                "historical_context_used": inc_plan.historical_context_used or existing.historical_context_used,
                "attack_chain": [s.model_dump() for s in (inc_plan.attack_chain or existing.attack_chain)],
                "timeline": [t.model_dump() for t in timeline],
                "relationship_assessments": [r.model_dump() for r in existing_rels],
                "recommended_actions": [a.model_dump() for a in merged_recs],
                "audit_history": [a.model_dump() for a in new_audit_entries],
            }
        )
        validated_updated = IncidentRecord.model_validate(updated_data)
        return await self.repository.update_incident(validated_updated), False

    async def set_recommendation_approval(
        self,
        *,
        incident_id: str,
        action_id: str,
        approval_status: ApprovalStatus,
        decided_by: str,
        decision_reason: str = "",
    ) -> RecommendedAction:
        """SOC Analyst approval/rejection transition (does not execute any Action Agent)."""
        return await self.repository.update_recommendation_approval(
            incident_id=incident_id,
            action_id=action_id,
            approval_status=approval_status,
            decided_by=decided_by,
            decision_reason=decision_reason,
        )

    async def reject_merge_recommendation(
        self,
        *,
        merge_id: str,
        reason: str,
        rejected_by: str | None = None,
    ) -> MergeRecommendation:
        """Explicitly reject a pending merge recommendation."""
        clean_reason = (reason or "").strip()
        if not clean_reason:
            raise CorrelationRepositoryError("Rejection reason must not be empty.")

        tx_fn = getattr(self.repository, "transaction", None)
        tx_ctx = tx_fn() if callable(tx_fn) else nullcontext()
        async with tx_ctx:
            rec = await self.repository.get_merge_recommendation(merge_id)
            if rec is None:
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {merge_id!r} not found."
                )
            if rec.status != "PENDING_REVIEW":
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {merge_id!r} is not PENDING_REVIEW (status: {rec.status})."
                )

            now = datetime.now(timezone.utc)
            actor = (rejected_by or "").strip() or "unauthenticated_caller"
            updated_rec = rec.model_copy(
                update={
                    "status": "REJECTED",
                    "decided_by": actor,
                    "decided_at": now,
                    "decision_reason": clean_reason,
                }
            )
            saved_rec = await self.repository.update_merge_recommendation(updated_rec)

            canonical = await self.repository.get_incident(rec.canonical_incident_id)
            if canonical is not None:
                audit_entry = IncidentAuditEntry(
                    timestamp=now,
                    action="MERGE_REJECTED",
                    reason=clean_reason,
                    details={
                        "merge_id": merge_id,
                        "source_incident_ids": list(rec.source_incident_ids),
                        "actor": actor,
                        "authenticated": False,
                    },
                )
                await self.repository.update_incident(
                    canonical.model_copy(
                        update={
                            "updated_at": now,
                            "audit_history": [*canonical.audit_history, audit_entry],
                        }
                    )
                )
            return saved_rec

    async def approve_merge_recommendation(
        self,
        *,
        merge_id: str,
        approved_by: str | None = None,
        reason: str = "",
        execute: bool = False,
    ) -> MergeRecommendation:
        """Explicitly approve a pending merge recommendation.

        Execution is separate from approval and never the default: the
        merge executes only when the caller explicitly passes
        ``execute=True`` after recording the human approval.
        """
        tx_fn = getattr(self.repository, "transaction", None)
        tx_ctx = tx_fn() if callable(tx_fn) else nullcontext()
        async with tx_ctx:
            rec = await self.repository.get_merge_recommendation(merge_id)
            if rec is None:
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {merge_id!r} not found."
                )
            if rec.status != "PENDING_REVIEW":
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {merge_id!r} is not PENDING_REVIEW (status: {rec.status})."
                )

            await self._validate_merge_targets(rec)

            now = datetime.now(timezone.utc)
            actor = (approved_by or "").strip() or "unauthenticated_caller"
            updated_rec = rec.model_copy(
                update={
                    "status": "APPROVED",
                    "decided_by": actor,
                    "decided_at": now,
                    "decision_reason": (reason or "").strip() or None,
                }
            )
            saved_rec = await self.repository.update_merge_recommendation(updated_rec)

            canonical = await self.repository.get_incident(rec.canonical_incident_id)
            if canonical is not None:
                audit_entry = IncidentAuditEntry(
                    timestamp=now,
                    action="MERGE_APPROVED",
                    reason=(reason or "").strip() or f"Approved merge {merge_id}",
                    details={
                        "merge_id": merge_id,
                        "source_incident_ids": list(rec.source_incident_ids),
                        "actor": actor,
                        "authenticated": False,
                    },
                )
                await self.repository.update_incident(
                    canonical.model_copy(
                        update={
                            "updated_at": now,
                            "audit_history": [*canonical.audit_history, audit_entry],
                        }
                    )
                )

            if execute:
                _, saved_rec = await self._execute_merge_locked(saved_rec, actor=actor)
            return saved_rec

    async def execute_merge(
        self,
        *,
        merge_id: str,
        executed_by: str | None = None,
    ) -> IncidentRecord:
        """Execute an approved merge recommendation atomically and idempotently."""
        tx_fn = getattr(self.repository, "transaction", None)
        tx_ctx = tx_fn() if callable(tx_fn) else nullcontext()
        async with tx_ctx:
            rec = await self.repository.get_merge_recommendation(merge_id)
            if rec is None:
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {merge_id!r} not found."
                )
            if rec.status == "EXECUTED":
                canonical = await self.repository.get_incident(rec.canonical_incident_id)
                if canonical is None:
                    raise CorrelationRepositoryError(
                        f"Canonical incident {rec.canonical_incident_id!r} not found."
                    )
                return canonical
            if rec.status != "APPROVED":
                raise CorrelationRepositoryError(
                    f"MergeRecommendation {merge_id!r} must be APPROVED before execution (status: {rec.status})."
                )
            actor = (executed_by or "").strip() or "unauthenticated_caller"
            canonical, _ = await self._execute_merge_locked(rec, actor=actor)
            return canonical

    async def _validate_merge_targets(
        self, rec: MergeRecommendation
    ) -> tuple[IncidentRecord, list[IncidentRecord]]:
        if not rec.source_incident_ids:
            raise CorrelationRepositoryError(
                f"MergeRecommendation {rec.merge_id!r} has no source_incident_ids."
            )
        if len(set(rec.source_incident_ids)) != len(rec.source_incident_ids):
            raise CorrelationRepositoryError(
                f"MergeRecommendation {rec.merge_id!r} contains duplicate source_incident_ids."
            )
        if rec.canonical_incident_id in rec.source_incident_ids:
            raise CorrelationRepositoryError(
                f"Canonical incident {rec.canonical_incident_id!r} cannot be merged into itself."
            )

        canonical = await self.repository.get_incident(rec.canonical_incident_id)
        if canonical is None:
            raise CorrelationRepositoryError(
                f"Canonical incident {rec.canonical_incident_id!r} not found."
            )
        if canonical.merged_into_incident_id is not None:
            raise CorrelationRepositoryError(
                f"Canonical incident {rec.canonical_incident_id!r} is already MERGED."
            )

        sources: list[IncidentRecord] = []
        for sid in rec.source_incident_ids:
            src = await self.repository.get_incident(sid)
            if src is None:
                raise CorrelationRepositoryError(f"Source incident {sid!r} not found.")
            if src.merged_into_incident_id is not None:
                raise CorrelationRepositoryError(
                    f"Source incident {sid!r} is already MERGED."
                )
            if canonical.incident_id in src.merged_source_incident_ids:
                raise CorrelationRepositoryError(
                    f"Circular merge reference detected between {canonical.incident_id!r} and {sid!r}."
                )
            sources.append(src)
        return canonical, sources

    async def _execute_merge_locked(
        self,
        rec: MergeRecommendation,
        *,
        actor: str,
    ) -> tuple[IncidentRecord, MergeRecommendation]:
        canonical, sources = await self._validate_merge_targets(rec)
        now = datetime.now(timezone.utc)

        transferred_finding_ids: list[str] = []
        merged_finding_ids = list(canonical.finding_ids)
        merged_alert_ids = list(canonical.alert_ids)
        merged_agent_sources = list(canonical.agent_sources)
        merged_facts = list(canonical.confirmed_facts)
        merged_hyps = list(canonical.hypotheses)
        merged_rels = list(canonical.relationship_assessments)
        merged_unrels = list(canonical.uncertain_relationships)
        merged_recs = list(canonical.recommended_actions)
        merged_source_ids = list(canonical.merged_source_incident_ids)

        for src in sources:
            merged_source_ids = _merge_unique(merged_source_ids, [src.incident_id])
            merged_finding_ids = _merge_unique(merged_finding_ids, src.finding_ids)
            merged_alert_ids = _merge_unique(merged_alert_ids, src.alert_ids)
            merged_agent_sources = _merge_unique(merged_agent_sources, src.agent_sources)
            merged_facts = _merge_unique(merged_facts, src.confirmed_facts)
            merged_hyps = _merge_unique(merged_hyps, src.hypotheses)
            merged_recs = _dedup_recommendations(
                merged_recs, src.recommended_actions, canonical.incident_id
            )

            existing_rel_keys = {
                (r.source_finding_id, r.target_finding_id, r.relationship_type)
                for r in merged_rels
            }
            for r in src.relationship_assessments:
                key = (r.source_finding_id, r.target_finding_id, r.relationship_type)
                if key not in existing_rel_keys:
                    existing_rel_keys.add(key)
                    merged_rels.append(r)

            existing_unrel_ids = {u.uncertainty_id for u in merged_unrels}
            for u in src.uncertain_relationships:
                if u.uncertainty_id not in existing_unrel_ids:
                    existing_unrel_ids.add(u.uncertainty_id)
                    merged_unrels.append(u)

            for fid in src.finding_ids:
                finding = await self.repository.get_finding(fid)
                if finding is not None and finding.incident_id != canonical.incident_id:
                    await self.repository.save_finding(
                        finding.model_copy(
                            update={"incident_id": canonical.incident_id}
                        )
                    )
                    transferred_finding_ids.append(fid)

            src_audit = IncidentAuditEntry(
                timestamp=now,
                action="MERGED",
                reason=f"Merged into canonical incident {canonical.incident_id}",
                finding_ids=list(src.finding_ids),
                details={
                    "merge_id": rec.merge_id,
                    "canonical_incident_id": canonical.incident_id,
                    "actor": actor,
                    "authenticated": False,
                },
            )
            await self.repository.update_incident(
                src.model_copy(
                    update={
                        "merged_into_incident_id": canonical.incident_id,
                        "updated_at": now,
                        "audit_history": [*src.audit_history, src_audit],
                    }
                )
            )

        all_inc_findings: list[NormalizedFinding] = []
        for fid in merged_finding_ids:
            found = await self.repository.get_finding(fid)
            if found is not None:
                all_inc_findings.append(found)

        first_obs, last_obs = _observed_bounds(
            all_inc_findings, canonical.first_observed_time, canonical.last_observed_time
        )
        timeline = _build_timeline_for_findings(all_inc_findings)

        canonical_audit = IncidentAuditEntry(
            timestamp=now,
            action="MERGED",
            reason=f"Consolidated source incidents: {', '.join(s.incident_id for s in sources)}",
            finding_ids=transferred_finding_ids,
            details={
                "merge_id": rec.merge_id,
                "source_incident_ids": [s.incident_id for s in sources],
                "actor": actor,
                "authenticated": False,
            },
        )
        updated_canonical = await self.repository.update_incident(
            canonical.model_copy(
                update={
                    "finding_ids": merged_finding_ids,
                    "alert_ids": merged_alert_ids,
                    "agent_sources": merged_agent_sources,
                    "first_observed_time": first_obs,
                    "last_observed_time": last_obs,
                    "confirmed_facts": merged_facts,
                    "hypotheses": merged_hyps,
                    "relationship_assessments": merged_rels,
                    "uncertain_relationships": merged_unrels,
                    "recommended_actions": merged_recs,
                    "merged_source_incident_ids": merged_source_ids,
                    "timeline": timeline,
                    "updated_at": now,
                    "audit_history": [*canonical.audit_history, canonical_audit],
                }
            )
        )

        executed_rec = await self.repository.update_merge_recommendation(
            rec.model_copy(update={"status": "EXECUTED", "executed_at": now})
        )
        return updated_canonical, executed_rec
