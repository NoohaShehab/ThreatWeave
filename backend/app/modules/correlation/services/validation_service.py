"""Deterministic validation and anti-hallucination guardrails for LLM decisions."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import (
    AttackChainStep,
    IncidentRecord,
)
from app.modules.correlation.schemas.recommendations import (
    ALLOWED_ACTION_TYPES,
    RecommendedAction,
)
from app.modules.correlation.schemas.relationships import (
    MergeRecommendation,
    RelationshipAssessment,
    UncertainRelationship,
)
from app.modules.correlation.schemas.reports import (
    CorrelationDecisionDraft,
)


def _clamp_confidence(value: float) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, min(1.0, num))


def _parse_iso_optional(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(slots=True)
class ValidatedIncidentPlan:
    """Validated, grounded plan for creating or updating one incident."""

    action: str  # "create_new" or "update_existing"
    existing_incident_id: str | None
    reopen_closed_incident: bool
    reopen_reason: str | None
    related_closed_incident_ids: list[str]
    title: str
    status: str
    severity: str
    confidence: float
    confidence_rationale: str
    assigned_finding_ids: list[str]
    summary: str
    confirmed_facts: list[str]
    hypotheses: list[str]
    cross_agent_analysis: str
    impact_assessment: str
    unconfirmed_impact: list[str]
    missing_information: list[str]
    rejected_candidates: list[str]
    historical_context_used: str
    relationships: list[RelationshipAssessment]
    attack_chain: list[AttackChainStep]
    recommended_actions: list[RecommendedAction]


@dataclass(slots=True)
class ValidatedCorrelationPlan:
    """Complete validated correlation plan ready for deterministic persistence."""

    incident_plans: list[ValidatedIncidentPlan] = field(default_factory=list)
    unassigned_finding_ids: list[str] = field(default_factory=list)
    uncertain_relationships: list[UncertainRelationship] = field(default_factory=list)
    merge_recommendations: list[MergeRecommendation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    analysis_summary: str = ""


def validate_correlation_draft(
    draft: CorrelationDecisionDraft,
    *,
    new_findings: list[NormalizedFinding],
    candidate_findings: list[NormalizedFinding],
    candidate_incidents: list[IncidentRecord],
) -> ValidatedCorrelationPlan:
    """Verify every ID, evidence ref, closed/merged-incident rule, and safety boundary."""
    warnings: list[str] = []

    new_by_id = {f.finding_id: f for f in new_findings}
    all_findings_by_id = {
        **{f.finding_id: f for f in candidate_findings},
        **new_by_id,
    }
    incidents_by_id = {i.incident_id: i for i in candidate_incidents}

    valid_finding_ids = set(all_findings_by_id.keys())
    valid_incident_ids = set(incidents_by_id.keys())

    def _evidence_ids_for_findings(finding_ids: Iterable[str | None]) -> set[str]:
        ids: set[str] = set()
        for fid in finding_ids:
            if not fid:
                continue
            f = all_findings_by_id.get(fid)
            if f is None:
                continue
            for ref in f.evidence_refs:
                ids.add(ref.evidence_id)
            if f.result_id:
                ids.add(f.result_id)
            ids.add(f.alert_id)
            ids.add(f.finding_id)
        return ids

    def _filter_evidence_refs(
        refs: list[str],
        context: str,
        allowed_evidence_ids: set[str],
    ) -> list[str]:
        kept: list[str] = []
        for r in refs:
            cleaned = r.strip()
            if not cleaned:
                continue
            if cleaned in allowed_evidence_ids:
                if cleaned not in kept:
                    kept.append(cleaned)
            else:
                warnings.append(
                    f"Removed hallucinated or out-of-scope evidence reference {cleaned!r} in {context}."
                )
        return kept

    assigned_new_ids: set[str] = set()
    assigned_unassigned_hist_ids: set[str] = set()
    auto_uncertain_links: list[UncertainRelationship] = []
    plans: list[ValidatedIncidentPlan] = []
    rel_counter = 1
    act_counter = 1

    for idx, dec in enumerate(draft.incident_decisions):
        action = dec.action
        existing_id = dec.existing_incident_id
        reopen = bool(dec.reopen_closed_incident)
        reopen_reason = (dec.reopen_reason or "").strip() or None
        related_closed = [
            cid for cid in dec.related_closed_incident_ids if cid in valid_incident_ids
        ]

        if action == "update_existing":
            if not existing_id or existing_id not in incidents_by_id:
                warnings.append(
                    f"Referenced unknown existing_incident_id {existing_id!r}; creating standalone incident instead."
                )
                action = "create_new"
                existing_id = None
                reopen = False
            else:
                target_inc = incidents_by_id[existing_id]
                if target_inc.status == "CLOSED":
                    if not reopen or not reopen_reason:
                        warnings.append(
                            f"Closed incident {existing_id} was not reopened without an explicit reopen_reason; creating new incident referencing it."
                        )
                        if existing_id not in related_closed:
                            related_closed.append(existing_id)
                        action = "create_new"
                        existing_id = None
                        reopen = False
                elif target_inc.status == "MERGED":
                    warnings.append(
                        f"Incident {existing_id} is already MERGED; creating new incident instead."
                    )
                    action = "create_new"
                    existing_id = None
                    reopen = False

        valid_assigned: list[str] = []
        decision_new_ids: list[str] = []
        decision_unassigned_hist_ids: list[str] = []
        for fid in dec.assigned_finding_ids:
            if fid in new_by_id:
                if fid in assigned_new_ids or fid in decision_new_ids:
                    warnings.append(
                        f"Ignored duplicate assignment of finding_id {fid!r} in incident decision #{idx + 1}."
                    )
                    continue
                valid_assigned.append(fid)
                decision_new_ids.append(fid)
            elif fid in valid_finding_ids:
                hist_f = all_findings_by_id[fid]
                if hist_f.incident_id is None:
                    if (
                        fid in assigned_unassigned_hist_ids
                        or fid in decision_unassigned_hist_ids
                    ):
                        warnings.append(
                            f"Ignored duplicate assignment of historical finding_id {fid!r} in incident decision #{idx + 1}."
                        )
                        continue
                    valid_assigned.append(fid)
                    decision_unassigned_hist_ids.append(fid)
                elif action == "update_existing" and hist_f.incident_id == existing_id:
                    if fid not in valid_assigned:
                        valid_assigned.append(fid)
                else:
                    warnings.append(
                        f"Prevented reassignment of historical finding {fid!r} already belonging to incident {hist_f.incident_id!r}."
                    )
            else:
                warnings.append(
                    f"Removed hallucinated finding_id {fid!r} from incident decision #{idx + 1}."
                )

        if not valid_assigned:
            warnings.append(
                f"Skipped empty {action} incident decision #{idx + 1} with no valid findings."
            )
            continue

        target_inc_fids = (
            set(incidents_by_id[existing_id].finding_ids)
            if action == "update_existing" and existing_id in incidents_by_id
            else set()
        )
        assignable_ids = set(decision_new_ids) | set(decision_unassigned_hist_ids)
        if not assignable_ids:
            warnings.append(
                f"Skipped incident decision #{idx + 1} containing no new or unassigned findings."
            )
            continue

        relationships: list[RelationshipAssessment] = []
        for r_idx, rel in enumerate(dec.relationships):
            src_id = rel.source_finding_id if rel.source_finding_id in valid_finding_ids else None
            if src_id is None:
                warnings.append(
                    f"Skipped relationship #{r_idx + 1} with unknown source_finding_id {rel.source_finding_id!r}."
                )
                continue
            tgt_fid = (
                rel.target_finding_id
                if rel.target_finding_id and rel.target_finding_id in valid_finding_ids
                else None
            )
            if rel.target_finding_id and tgt_fid is None:
                warnings.append(
                    f"Cleared hallucinated target_finding_id {rel.target_finding_id!r} in relationship."
                )
            tgt_iid = (
                rel.target_incident_id
                if rel.target_incident_id and rel.target_incident_id in valid_incident_ids
                else None
            )
            if rel.target_incident_id and tgt_iid is None:
                warnings.append(
                    f"Cleared hallucinated target_incident_id {rel.target_incident_id!r} in relationship."
                )
            if tgt_fid and tgt_iid:
                tgt_inc_fids = set(incidents_by_id[tgt_iid].finding_ids)
                if tgt_iid == existing_id:
                    tgt_inc_fids |= set(valid_assigned)
                if tgt_fid not in tgt_inc_fids:
                    warnings.append(
                        f"Cleared inconsistent target_incident_id {tgt_iid!r} for target_finding_id {tgt_fid!r} in relationship."
                    )
                    tgt_iid = None

            rel_status = rel.status
            if rel_status in {"CONFIRMED", "LIKELY"} and rel.relationship_type in {
                "CONTEXTUAL_ONLY",
                "NONE",
            }:
                warnings.append(
                    f"Downgraded relationship {src_id} from {rel_status} to POSSIBLE because relationship_type={rel.relationship_type} is insufficient."
                )
                rel_status = "POSSIBLE"

            rel_scope_fids: list[str] = [src_id]
            if tgt_fid:
                rel_scope_fids.append(tgt_fid)
            if tgt_iid and tgt_iid in incidents_by_id:
                rel_scope_fids.extend(incidents_by_id[tgt_iid].finding_ids)
            rel_allowed_ev = _evidence_ids_for_findings(rel_scope_fids)

            relationships.append(
                RelationshipAssessment(
                    relationship_id=f"REL-{idx + 1:02d}-{rel_counter:03d}",
                    source_finding_id=src_id,
                    target_finding_id=tgt_fid,
                    target_incident_id=tgt_iid,
                    status=rel_status,
                    relationship_type=rel.relationship_type,
                    reasoning=rel.reasoning.strip() or "No reasoning supplied.",
                    supporting_evidence=_filter_evidence_refs(
                        rel.supporting_evidence,
                        f"relationship {src_id}",
                        rel_allowed_ev,
                    ),
                    contradicting_evidence=_filter_evidence_refs(
                        rel.contradicting_evidence,
                        f"relationship {src_id}",
                        rel_allowed_ev,
                    ),
                    shared_entities_contextual=list(dict.fromkeys(rel.shared_entities_contextual)),
                    missing_information=list(dict.fromkeys(rel.missing_information)),
                    confidence=_clamp_confidence(rel.confidence),
                )
            )
            rel_counter += 1

        if action == "update_existing" and existing_id is not None:
            filtered_assigned: list[str] = []
            for fid in valid_assigned:
                if fid not in assignable_ids:
                    filtered_assigned.append(fid)
                    continue
                fid_rels = [
                    r
                    for r in relationships
                    if r.source_finding_id == fid or r.target_finding_id == fid
                ]
                if fid_rels and all(
                    r.status in {"POSSIBLE", "INSUFFICIENT_INFO", "UNRELATED"}
                    for r in fid_rels
                ):
                    statuses = ", ".join(sorted({r.status for r in fid_rels}))
                    warnings.append(
                        f"Prevented forced merge of finding {fid!r} into {existing_id!r} (relationship status: {statuses})."
                    )
                    uncertain_rels = [
                        r
                        for r in fid_rels
                        if r.status in {"POSSIBLE", "INSUFFICIENT_INFO"}
                    ]
                    if uncertain_rels and not any(
                        u.finding_id == fid for u in draft.uncertain_relationships
                    ):
                        sample = uncertain_rels[0]
                        auto_uncertain_links.append(
                            UncertainRelationship(
                                uncertainty_id=f"UNC-AUTO-{len(auto_uncertain_links) + 1:03d}",
                                finding_id=fid,
                                candidate_incident_id=existing_id,
                                candidate_finding_id=(
                                    sample.target_finding_id
                                    if sample.source_finding_id == fid
                                    else sample.source_finding_id
                                ),
                                reason_for_uncertainty=sample.reasoning,
                                supporting_evidence=list(sample.supporting_evidence),
                                contradicting_evidence=list(sample.contradicting_evidence),
                                needed_evidence=list(sample.missing_information),
                            )
                        )
                else:
                    filtered_assigned.append(fid)
            valid_assigned = filtered_assigned
            if not any(fid in assignable_ids for fid in valid_assigned):
                warnings.append(
                    f"Skipped update_existing for {existing_id!r} after removing unconfirmed findings."
                )
                continue
        elif action == "create_new" and len(valid_assigned) > 1:
            group_set = set(valid_assigned)
            filtered_group: list[str] = []
            for fid in valid_assigned:
                if not filtered_group:
                    # Keep the primary anchor finding so a valid finding isn't discarded solely
                    # because another finding has an unconfirmed link to it.
                    filtered_group.append(fid)
                    continue
                in_group_rels = [
                    r
                    for r in relationships
                    if (
                        (r.source_finding_id == fid and r.target_finding_id in group_set and r.target_finding_id != fid)
                        or (r.target_finding_id == fid and r.source_finding_id in group_set and r.source_finding_id != fid)
                    )
                ]
                if in_group_rels and all(
                    r.status in {"POSSIBLE", "INSUFFICIENT_INFO", "UNRELATED"}
                    for r in in_group_rels
                ):
                    statuses = ", ".join(sorted({r.status for r in in_group_rels}))
                    warnings.append(
                        f"Prevented forced grouping of finding {fid!r} in new incident (relationship status: {statuses})."
                    )
                    uncertain_rels = [
                        r
                        for r in in_group_rels
                        if r.status in {"POSSIBLE", "INSUFFICIENT_INFO"}
                    ]
                    if uncertain_rels and not any(
                        u.finding_id == fid for u in draft.uncertain_relationships
                    ):
                        sample = uncertain_rels[0]
                        auto_uncertain_links.append(
                            UncertainRelationship(
                                uncertainty_id=f"UNC-AUTO-{len(auto_uncertain_links) + 1:03d}",
                                finding_id=fid,
                                candidate_incident_id=None,
                                candidate_finding_id=(
                                    sample.target_finding_id
                                    if sample.source_finding_id == fid
                                    else sample.source_finding_id
                                ),
                                reason_for_uncertainty=sample.reasoning,
                                supporting_evidence=list(sample.supporting_evidence),
                                contradicting_evidence=list(sample.contradicting_evidence),
                                needed_evidence=list(sample.missing_information),
                            )
                        )
                else:
                    filtered_group.append(fid)
            valid_assigned = filtered_group
            if not any(fid in assignable_ids for fid in valid_assigned):
                warnings.append(
                    f"Skipped create_new decision #{idx + 1} after removing unconfirmed findings."
                )
                continue

        incident_scope_fids = set(valid_assigned) | target_inc_fids
        incident_allowed_ev = _evidence_ids_for_findings(incident_scope_fids)

        chain: list[AttackChainStep] = []
        for step_idx, step in enumerate(dec.attack_chain):
            step_fids = [fid for fid in step.finding_ids if fid in valid_finding_ids]
            step_alerts = list(
                dict.fromkeys(
                    all_findings_by_id[fid].alert_id for fid in step_fids
                )
            )
            step_allowed_ev = incident_allowed_ev | _evidence_ids_for_findings(step_fids)
            chain.append(
                AttackChainStep(
                    step_id=step.step_id.strip() or f"STEP-{step_idx + 1:02d}",
                    order=step.order or (step_idx + 1),
                    timestamp=_parse_iso_optional(step.timestamp),
                    timestamp_uncertain=bool(step.timestamp_uncertain),
                    alert_ids=step_alerts,
                    finding_ids=step_fids,
                    agent_source=step.agent_source.strip() or "correlator",
                    description=step.description.strip(),
                    evidence_refs=_filter_evidence_refs(
                        step.evidence_refs,
                        f"attack_chain step {step.step_id}",
                        step_allowed_ev,
                    ),
                    confidence=_clamp_confidence(step.confidence),
                    is_inferred=bool(step.is_inferred),
                    uncertainty_note=step.uncertainty_note,
                    next_step_relationship=step.next_step_relationship,
                )
            )

        recommendations: list[RecommendedAction] = []
        for rec in dec.recommended_actions:
            if rec.action_type not in ALLOWED_ACTION_TYPES:
                warnings.append(
                    f"Skipped unsupported action_type {rec.action_type!r}."
                )
                continue
            recommendations.append(
                RecommendedAction(
                    action_id=f"ACT-{idx + 1:02d}-{act_counter:03d}",
                    incident_id=existing_id or "PENDING",
                    action_type=rec.action_type,
                    name=rec.name.strip() or rec.action_type,
                    description=rec.description.strip(),
                    target=rec.target.strip() or "unspecified",
                    reason=rec.reason.strip(),
                    supporting_evidence=_filter_evidence_refs(
                        rec.supporting_evidence,
                        f"recommendation {rec.name}",
                        incident_allowed_ev,
                    ),
                    expected_benefit=rec.expected_benefit.strip(),
                    risks=[r.strip() for r in rec.risks if r.strip()],
                    prerequisites=[p.strip() for p in rec.prerequisites if p.strip()],
                    confidence=_clamp_confidence(rec.confidence),
                    approval_status="PENDING_APPROVAL",  # Safety invariant: always pending human approval
                )
            )
            act_counter += 1

        status = dec.status
        if status == "MERGED":
            status = "OPEN"
            warnings.append("Prevented direct MERGED status on incident decision; use merge proposals.")

        # Commit assigned IDs only after the entire decision passes validation.
        for fid in valid_assigned:
            if fid in new_by_id:
                assigned_new_ids.add(fid)
            elif fid in decision_unassigned_hist_ids:
                assigned_unassigned_hist_ids.add(fid)

        plans.append(
            ValidatedIncidentPlan(
                action=action,
                existing_incident_id=existing_id,
                reopen_closed_incident=reopen,
                reopen_reason=reopen_reason,
                related_closed_incident_ids=related_closed,
                title=dec.title.strip() or "Correlated Security Incident",
                status=status,
                severity=dec.severity,
                confidence=_clamp_confidence(dec.confidence),
                confidence_rationale=dec.confidence_rationale.strip(),
                assigned_finding_ids=valid_assigned,
                summary=dec.summary.strip() or "Incident summary pending analyst review.",
                confirmed_facts=[x.strip() for x in dec.confirmed_facts if x.strip()],
                hypotheses=[x.strip() for x in dec.hypotheses if x.strip()],
                cross_agent_analysis=dec.cross_agent_analysis.strip(),
                impact_assessment=dec.impact_assessment.strip(),
                unconfirmed_impact=[x.strip() for x in dec.unconfirmed_impact if x.strip()],
                missing_information=[x.strip() for x in dec.missing_information if x.strip()],
                rejected_candidates=[x.strip() for x in dec.rejected_candidates if x.strip()],
                historical_context_used=dec.historical_context_used.strip(),
                relationships=relationships,
                attack_chain=chain,
                recommended_actions=recommendations,
            )
        )

    unassigned: list[str] = []
    for fid in draft.unassigned_finding_ids:
        if fid in new_by_id and fid not in assigned_new_ids:
            if fid not in unassigned:
                unassigned.append(fid)
        elif fid not in valid_finding_ids:
            warnings.append(f"Removed hallucinated unassigned_finding_id {fid!r}.")

    # Ensure every new finding is accounted for (never silently dropped)
    for fid in new_by_id:
        if fid not in assigned_new_ids and fid not in unassigned:
            unassigned.append(fid)
            warnings.append(
                f"Finding {fid} was not assigned by LLM; preserved in unassigned_findings."
            )

    uncertain_links: list[UncertainRelationship] = list(auto_uncertain_links)
    for u_idx, link in enumerate(draft.uncertain_relationships):
        if link.finding_id not in valid_finding_ids:
            warnings.append(
                f"Removed uncertain relationship referencing unknown finding {link.finding_id!r}."
            )
            continue
        cand_inc = (
            link.candidate_incident_id
            if link.candidate_incident_id and link.candidate_incident_id in valid_incident_ids
            else None
        )
        cand_fnd = (
            link.candidate_finding_id
            if link.candidate_finding_id and link.candidate_finding_id in valid_finding_ids
            else None
        )
        if link.candidate_incident_id and cand_inc is None:
            warnings.append(
                f"Cleared hallucinated candidate_incident_id {link.candidate_incident_id!r} in uncertain link."
            )
        if link.candidate_finding_id and cand_fnd is None:
            warnings.append(
                f"Cleared hallucinated candidate_finding_id {link.candidate_finding_id!r} in uncertain link."
            )
        unc_scope_fids = [link.finding_id]
        if cand_fnd:
            unc_scope_fids.append(cand_fnd)
        if cand_inc and cand_inc in incidents_by_id:
            unc_scope_fids.extend(incidents_by_id[cand_inc].finding_ids)
        unc_allowed_ev = _evidence_ids_for_findings(unc_scope_fids)

        uncertain_links.append(
            UncertainRelationship(
                uncertainty_id=f"UNC-{u_idx + 1:03d}",
                finding_id=link.finding_id,
                candidate_incident_id=cand_inc,
                candidate_finding_id=cand_fnd,
                reason_for_uncertainty=link.reason_for_uncertainty.strip(),
                supporting_evidence=_filter_evidence_refs(
                    link.supporting_evidence,
                    f"uncertain link {link.finding_id}",
                    unc_allowed_ev,
                ),
                contradicting_evidence=_filter_evidence_refs(
                    link.contradicting_evidence,
                    f"uncertain link {link.finding_id}",
                    unc_allowed_ev,
                ),
                needed_evidence=[x.strip() for x in link.needed_evidence if x.strip()],
            )
        )

    plan_fids_by_inc: dict[str, list[str]] = {}
    for p in plans:
        if p.existing_incident_id:
            plan_fids_by_inc.setdefault(p.existing_incident_id, []).extend(
                p.assigned_finding_ids
            )

    merge_proposals: list[MergeRecommendation] = []
    for m_idx, prop in enumerate(draft.merge_proposals):
        if prop.canonical_incident_id not in valid_incident_ids:
            warnings.append(
                f"Skipped merge proposal with unknown canonical_incident_id {prop.canonical_incident_id!r}."
            )
            continue
        if incidents_by_id[prop.canonical_incident_id].status == "MERGED":
            warnings.append(
                f"Skipped merge proposal targeting already MERGED canonical_incident_id {prop.canonical_incident_id!r}."
            )
            continue
        valid_sources: list[str] = []
        for sid in prop.source_incident_ids:
            if sid not in valid_incident_ids or sid == prop.canonical_incident_id:
                continue
            if incidents_by_id[sid].status == "MERGED":
                warnings.append(
                    f"Removed already MERGED source_incident_id {sid!r} from merge proposal."
                )
                continue
            if sid not in valid_sources:
                valid_sources.append(sid)
        if not valid_sources:
            warnings.append(
                f"Skipped merge proposal #{m_idx + 1} with no valid distinct source_incident_ids."
            )
            continue

        merge_scope_fids = list(incidents_by_id[prop.canonical_incident_id].finding_ids)
        merge_scope_fids.extend(plan_fids_by_inc.get(prop.canonical_incident_id, []))
        for sid in valid_sources:
            merge_scope_fids.extend(incidents_by_id[sid].finding_ids)
            merge_scope_fids.extend(plan_fids_by_inc.get(sid, []))
        merge_allowed_ev = _evidence_ids_for_findings(merge_scope_fids)

        merge_proposals.append(
            MergeRecommendation(
                merge_id=f"MRG-{m_idx + 1:03d}",
                canonical_incident_id=prop.canonical_incident_id,
                source_incident_ids=valid_sources,
                status="PENDING_REVIEW",
                reasoning=prop.reasoning.strip() or "No reasoning supplied.",
                supporting_evidence=_filter_evidence_refs(
                    prop.supporting_evidence,
                    f"merge proposal {prop.canonical_incident_id}",
                    merge_allowed_ev,
                ),
                contradicting_evidence=_filter_evidence_refs(
                    prop.contradicting_evidence,
                    f"merge proposal {prop.canonical_incident_id}",
                    merge_allowed_ev,
                ),
            )
        )

    return ValidatedCorrelationPlan(
        incident_plans=plans,
        unassigned_finding_ids=unassigned,
        uncertain_relationships=uncertain_links,
        merge_recommendations=merge_proposals,
        warnings=warnings,
        analysis_summary=draft.analysis_summary.strip(),
    )
