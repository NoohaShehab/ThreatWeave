"""Deterministic extraction and normalization of Orchestrator outputs."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from app.modules.correlation.schemas.findings import (
    CorrelatorInput,
    EntitySummary,
    EvidenceReference,
    NormalizedFinding,
    OrchestratorContextSummary,
)
from app.modules.orchestration.models import (
    AgentExecutionRecord,
    DEFAULT_AGENT_IDS,
    OrchestratorResult,
    expected_agent_id_for_outcome,
    result_identity_mismatch,
    select_authoritative_results_detailed,
)
from app.schemas.alerts import AlertSchema
from app.schemas.investigations import InvestigationResultSchema


def _parse_timestamp(value: Any) -> tuple[datetime | None, bool]:
    """Parse ISO-8601 or datetime; returns (utc_dt, was_naive)."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            return value.replace(tzinfo=timezone.utc), True
        return value.astimezone(timezone.utc), False
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None, False
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return parsed.replace(tzinfo=timezone.utc), True
        return parsed.astimezone(timezone.utc), False
    return None, False


def _clean_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _summarize_evidence_item(item: Any) -> str:
    if isinstance(item, str):
        return item[:240]
    if not isinstance(item, dict):
        return str(item)[:240]
    parts: list[str] = []
    for key in (
        "event_type",
        "source_ip",
        "src_ip",
        "destination_ip",
        "dest_ip",
        "destination_port",
        "dest_port",
        "host",
        "username",
        "process_name",
    ):
        val = item.get(key)
        if val is not None and str(val).strip():
            parts.append(f"{key}={val}")
    req = item.get("request")
    if isinstance(req, dict):
        method = req.get("method")
        url = req.get("url")
        if method or url:
            parts.append(f"http={method or ''} {url or ''}".strip())
    resp = item.get("response")
    if isinstance(resp, dict) and resp.get("status_code") is not None:
        parts.append(f"status={resp.get('status_code')}")
    return ", ".join(parts)[:300] or "Evidence item"


def _extract_entities_from_dict(
    item: dict[str, Any],
    *,
    source_ips: list[str],
    destination_ips: list[str],
    hosts: list[str],
    usernames: list[str],
    processes: list[str],
    ports: list[int],
    urls: list[str],
) -> None:
    for key in ("source_ip", "src_ip"):
        val = _clean_str(item.get(key))
        if val and val not in source_ips:
            source_ips.append(val)
    for key in ("destination_ip", "dest_ip", "target_ip", "alert_destination_ip"):
        val = _clean_str(item.get(key))
        if val and val not in destination_ips:
            destination_ips.append(val)
    for key in ("host", "hostname", "target", "target_asset", "asset"):
        val = _clean_str(item.get(key))
        if val and val not in hosts:
            hosts.append(val)
    for key in ("username", "user"):
        val = _clean_str(item.get(key))
        if val and val not in usernames:
            usernames.append(val)
    for key in ("process_name", "process"):
        val = _clean_str(item.get(key))
        if val and val not in processes:
            processes.append(val)
    for key in ("destination_port", "dest_port", "port"):
        port = item.get(key)
        if isinstance(port, int) and not isinstance(port, bool) and port not in ports:
            ports.append(port)
    req = item.get("request")
    if isinstance(req, dict):
        url = _clean_str(req.get("url"))
        if url and url not in urls:
            urls.append(url)
    url = _clean_str(item.get("url"))
    if url and url not in urls:
        urls.append(url)


def _extract_entities(
    *,
    alert: AlertSchema | None,
    result: InvestigationResultSchema | None,
) -> EntitySummary:
    source_ips: list[str] = []
    destination_ips: list[str] = []
    hosts: list[str] = []
    usernames: list[str] = []
    processes: list[str] = []
    ports: list[int] = []
    urls: list[str] = []
    alert_types: list[str] = []

    if alert is not None:
        if getattr(alert, "source", None) is not None and alert.source.ip is not None:
            src = str(alert.source.ip)
            if src not in source_ips:
                source_ips.append(src)
        if getattr(alert, "target", None) is not None:
            if alert.target.ip is not None:
                dst = str(alert.target.ip)
                if dst not in destination_ips:
                    destination_ips.append(dst)
            if _clean_str(alert.target.asset):
                asset = alert.target.asset.strip()
                if asset not in hosts:
                    hosts.append(asset)
        if _clean_str(alert.alert_type):
            alert_types.append(alert.alert_type.strip())
        if isinstance(alert.details, dict):
            _extract_entities_from_dict(
                alert.details,
                source_ips=source_ips,
                destination_ips=destination_ips,
                hosts=hosts,
                usernames=usernames,
                processes=processes,
                ports=ports,
                urls=urls,
            )

    if result is not None:
        if isinstance(result.details, dict):
            _extract_entities_from_dict(
                result.details,
                source_ips=source_ips,
                destination_ips=destination_ips,
                hosts=hosts,
                usernames=usernames,
                processes=processes,
                ports=ports,
                urls=urls,
            )
            for key in ("alert_type", "investigation_type"):
                atype = _clean_str(result.details.get(key))
                if atype and atype not in alert_types:
                    alert_types.append(atype)
            for ip in result.details.get("unique_destination_ips", []) or []:
                ip_s = _clean_str(ip)
                if ip_s and ip_s not in destination_ips:
                    destination_ips.append(ip_s)
            for port in result.details.get("unique_destination_ports", []) or []:
                if isinstance(port, int) and not isinstance(port, bool) and port not in ports:
                    ports.append(port)

        for item in result.evidence:
            if isinstance(item, dict):
                _extract_entities_from_dict(
                    item,
                    source_ips=source_ips,
                    destination_ips=destination_ips,
                    hosts=hosts,
                    usernames=usernames,
                    processes=processes,
                    ports=ports,
                    urls=urls,
                )

    return EntitySummary(
        source_ips=source_ips,
        destination_ips=destination_ips,
        hosts=hosts,
        usernames=usernames,
        processes=processes,
        ports=ports,
        urls=urls,
        alert_types=alert_types,
    )


def _extract_event_time(
    *,
    alert: AlertSchema | None,
    result: InvestigationResultSchema | None,
    ingestion_time: datetime,
) -> tuple[datetime | None, str, str | None]:
    """Resolve event_time without substituting ingestion_time."""
    notes: list[str] = []
    event_time: datetime | None = None
    source = "missing"

    if alert is not None and getattr(alert, "timestamp", None) is not None:
        parsed, was_naive = _parse_timestamp(alert.timestamp)
        if parsed is not None:
            event_time = parsed
            source = "alert"
            if was_naive:
                notes.append("Alert timestamp was timezone-naive and normalized to UTC.")

    if event_time is None and result is not None:
        ev_times: list[datetime] = []
        for item in result.evidence:
            if isinstance(item, dict) and item.get("timestamp") is not None:
                parsed, was_naive = _parse_timestamp(item.get("timestamp"))
                if parsed is not None:
                    ev_times.append(parsed)
                    if was_naive:
                        notes.append("Evidence timestamp was timezone-naive and normalized to UTC.")
        if ev_times:
            event_time = min(ev_times)
            source = "evidence"

    if event_time is None and result is not None and isinstance(result.details, dict):
        candidates: list[Any] = [
            result.details.get("first_seen"),
            result.details.get("timestamp"),
        ]
        tw = result.details.get("time_window")
        if isinstance(tw, dict):
            candidates.append(tw.get("start"))
        for cand in candidates:
            parsed, was_naive = _parse_timestamp(cand)
            if parsed is not None:
                event_time = parsed
                source = "details"
                if was_naive:
                    notes.append("Details timestamp was timezone-naive and normalized to UTC.")
                break

    if event_time is not None:
        skew_seconds = (event_time - ingestion_time).total_seconds()
        if skew_seconds > 60:
            notes.append(
                f"Event timestamp is {int(skew_seconds)}s ahead of ingestion_time (possible clock skew)."
            )
        elif skew_seconds < -300:
            notes.append(
                f"Late-arriving event: arrived {int(abs(skew_seconds))}s after event_time."
            )
    else:
        notes.append("Original event_time is missing; ingestion_time is not substituted as event_time.")

    return event_time, source, "; ".join(dict.fromkeys(notes)) or None


def _extract_evidence_refs(
    result: InvestigationResultSchema,
    *,
    outcome: AgentExecutionRecord | None = None,
    orchestrator_round: int | None = None,
) -> list[EvidenceReference]:
    refs: list[EvidenceReference] = []
    seen_ids: set[str] = set()
    details = result.details if isinstance(result.details, dict) else {}
    source_result_id = None
    if outcome is not None and outcome.source_result_id:
        source_result_id = outcome.source_result_id
    if not source_result_id:
        raw_source = details.get("source_result_id") or details.get(
            "followup_from_result_id"
        )
        if isinstance(raw_source, str) and raw_source.strip():
            source_result_id = raw_source.strip()
    round_number = orchestrator_round
    if round_number is None and outcome is not None:
        round_number = outcome.round_number
    for idx, item in enumerate(result.evidence):
        if isinstance(item, dict):
            raw_id = (
                _clean_str(item.get("event_id"))
                or _clean_str(item.get("event_reference"))
                or f"{result.result_id}-ev-{idx}"
            )
            ev_ts, _ = _parse_timestamp(item.get("timestamp"))
            summary = _summarize_evidence_item(item)
            raw_ref = item
        else:
            raw_id = str(item).strip() if str(item).strip() else f"{result.result_id}-ev-{idx}"
            ev_ts = None
            summary = str(item)[:240]
            raw_ref = {"value": item}

        if raw_id in seen_ids:
            continue
        seen_ids.add(raw_id)
        refs.append(
            EvidenceReference(
                evidence_id=raw_id,
                agent_id=result.agent_id,
                result_id=result.result_id,
                alert_id=result.alert_id,
                timestamp=ev_ts,
                summary=summary,
                raw_ref=raw_ref,
                source_result_id=source_result_id,
                orchestrator_round=round_number,
            )
        )
    return refs


def _extract_missing_and_limitations(
    result: InvestigationResultSchema,
    outcomes: list[AgentExecutionRecord],
) -> tuple[list[str], list[str]]:
    missing: list[str] = []
    limitations: list[str] = []

    if isinstance(result.details, dict):
        raw_missing = result.details.get("missing_evidence")
        if isinstance(raw_missing, list):
            missing.extend(str(m).strip() for m in raw_missing if str(m).strip())
        ai_info = result.details.get("ai_investigation")
        if isinstance(ai_info, dict) and isinstance(ai_info.get("limitations"), list):
            limitations.extend(
                str(x).strip() for x in ai_info["limitations"] if str(x).strip()
            )

    for outcome in outcomes:
        if outcome.execution_status in {"FAILED", "TIMED_OUT", "SKIPPED"}:
            msg = outcome.error_message or outcome.execution_status
            limitations.append(
                f"Agent {outcome.agent_key} ({outcome.agent_id}) {outcome.execution_status}: {msg}"
            )

    return list(dict.fromkeys(missing)), list(dict.fromkeys(limitations))


def compute_orchestrator_idempotency_key(
    orch_result: OrchestratorResult,
    investigation_id: str | None = None,
) -> str:
    """Compute a stable fingerprint for an OrchestratorResult to guarantee idempotency.

    Volatile per-execution identifiers are deliberately excluded — agent
    ``result_id`` values (regenerated whenever the Orchestrator re-runs an
    investigation) and outcome ``source_result_id`` links — so that a retry
    of the *same* finalized investigation maps to the same key even when
    result IDs were regenerated. Content identity is preserved: findings,
    evidence, details, recommended actions, execution task keys (which encode
    agent/alert-type/entities/timestamp, not result IDs for adapter-produced
    outcomes), rounds and statuses all still discriminate different inputs.

    When a durable investigation identity is supplied, it is part of the
    fingerprint. The repository keys correlation runs solely by this key, so
    identical content correlated under a *different* investigation must be
    stored as a distinct run rather than overwriting the first investigation's
    association. Calls without an investigation ID keep the historical
    content-only key unchanged.
    """
    volatile_detail_keys = {"result_id", "source_result_id", "followup_from_result_id"}
    unordered_detail_keys = {
        "limitations",
        "missing_evidence",
        "unassessed_event_references",
        "recommended_actions",
        "findings",
        "evidence",
        "assessments",
    }

    def _canonical_value(value: Any, *, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {
                k: _canonical_value(v, key=k)
                for k, v in sorted(value.items(), key=lambda item: str(item[0]))
                if k not in volatile_detail_keys
            }
        if isinstance(value, list):
            items = [_canonical_value(item, key=key) for item in value]
            if key in unordered_detail_keys:
                items.sort(
                    key=lambda item: json.dumps(
                        item, sort_keys=True, default=str
                    )
                )
            return items
        return value

    def _canonical_details(details: Any) -> Any:
        # Follow-up lineage/result IDs are volatile per-execution identifiers:
        # they stay in persisted provenance but must not change the fingerprint.
        cleaned = _canonical_value(details if isinstance(details, dict) else {})
        if not isinstance(cleaned, dict):
            return cleaned
        # Superseded snapshots ride inside winner details for evidence
        # retention; their embedded result_ids are volatile execution IDs,
        # so hash snapshot *content* without identifiers and in a stable order.
        snaps = cleaned.get("superseded_result_snapshots")
        if isinstance(snaps, list):
            cleaned_snaps = [
                {
                    k: v
                    for k, v in snap.items()
                    if k not in {"result_id", "agent_key", "round_number"}
                }
                if isinstance(snap, dict)
                else snap
                for snap in snaps
            ]
            cleaned_snaps.sort(
                key=lambda item: json.dumps(item, sort_keys=True, default=str)
            )
            cleaned["superseded_result_snapshots"] = cleaned_snaps
        return cleaned

    def _canonical_json_list(items: Any) -> list[Any]:
        return sorted(
            list(items or []),
            key=lambda item: json.dumps(item, sort_keys=True, default=str),
        )

    canonical_results = [
        {
            "alert_id": r.alert_id,
            "agent_id": r.agent_id,
            "status": r.status,
            # Findings/recommendations/evidence are semantically unordered
            # collections; retries returning the same content in another
            # order must map to the same idempotency key.
            "findings": _canonical_json_list(r.findings),
            "evidence": _canonical_json_list(r.evidence),
            "confidence": r.confidence,
            "recommended_actions": _canonical_json_list(r.recommended_actions),
            "details": _canonical_details(r.details),
        }
        for r in orch_result.results
    ]
    canonical_results.sort(
        key=lambda item: json.dumps(item, sort_keys=True, default=str)
    )
    canonical: dict[str, Any] = {
        "alert_id": orch_result.alert_id,
        "status": orch_result.status,
        "rounds_executed": orch_result.rounds_executed,
        "followup_rounds_executed": orch_result.followup_rounds_executed,
        "retry_required": orch_result.retry_required,
        "stop_reason": orch_result.stop_reason,
        "stopped_at_stage": orch_result.stopped_at_stage,
        "results": canonical_results,
        "outcomes": [
            {
                "task_key": o.task_key,
                "agent_id": o.agent_id,
                "agent_key": o.agent_key,
                "round_number": o.round_number,
                "execution_status": o.execution_status,
                "error_category": o.error_category,
                "error_message": o.error_message,
            }
            for o in sorted(
                orch_result.outcomes,
                key=lambda x: (
                    x.round_number,
                    x.task_key,
                    x.agent_key,
                    x.execution_status,
                ),
            )
        ],
    }
    if investigation_id:
        canonical["investigation_id"] = investigation_id
    digest = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    return f"CORR-{orch_result.alert_id}-{digest}"


def _entity_signature(entities: EntitySummary) -> str:
    parts = {
        "source_ips": sorted(entities.source_ips),
        "destination_ips": sorted(entities.destination_ips),
        "hosts": sorted(entities.hosts),
        "usernames": sorted(entities.usernames),
        "ports": sorted(entities.ports),
        "urls": sorted(entities.urls),
        "alert_types": sorted(entities.alert_types),
    }
    return json.dumps(parts, sort_keys=True, default=str)


def _make_finding_id(
    alert_id: str,
    agent_id: str,
    findings: list[str],
    entities: EntitySummary,
    *,
    event_time: datetime | None = None,
    alert_type: str | None = None,
    rule_id: str | None = None,
) -> str:
    """Stable content identity for a normalized finding.

    Deliberately excludes volatile execution identifiers (``result_id``) and
    correlation-assignment state, so re-processing the same investigation —
    including a retry where result IDs were regenerated, or where additional
    evidence for the same finding subject arrived — yields the same
    ``finding_id`` and upserts instead of duplicating. The signature still
    discriminates genuinely different findings: agent, finding texts,
    extracted entities (IPs/hosts/usernames/ports/URLs), event time and
    alert/rule identity are all part of the seed.
    """
    seed = "\x1f".join(
        [
            alert_id or "",
            agent_id or "",
            json.dumps(sorted(findings), ensure_ascii=False),
            _entity_signature(entities),
            event_time.isoformat() if event_time else "",
            alert_type or "",
            rule_id or "",
        ]
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()
    return f"FND-{digest}"


def _union_list(first: list[Any], second: list[Any]) -> list[Any]:
    return list(dict.fromkeys([*first, *second]))


def _merge_entities(existing: EntitySummary, incoming: EntitySummary) -> EntitySummary:
    return EntitySummary(
        source_ips=_union_list(existing.source_ips, incoming.source_ips),
        destination_ips=_union_list(
            existing.destination_ips, incoming.destination_ips
        ),
        hosts=_union_list(existing.hosts, incoming.hosts),
        usernames=_union_list(existing.usernames, incoming.usernames),
        processes=_union_list(existing.processes, incoming.processes),
        ports=_union_list(existing.ports, incoming.ports),
        urls=_union_list(existing.urls, incoming.urls),
        alert_types=_union_list(existing.alert_types, incoming.alert_types),
    )


def _provenance_entry(finding: NormalizedFinding) -> dict[str, Any]:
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


def _evidence_provenance_entry(ref: EvidenceReference) -> dict[str, Any]:
    return {
        "result_id": ref.result_id,
        "agent_id": ref.agent_id,
        "alert_id": ref.alert_id,
        "source_result_id": ref.source_result_id,
        "orchestrator_round": ref.orchestrator_round,
    }


def _merge_duplicate_findings(
    findings_list: list[NormalizedFinding],
) -> list[NormalizedFinding]:
    """Collapse findings sharing a stable identity within one extraction.

    Every field is merged explicitly and deterministically rather than
    silently keeping only the first occurrence:

    - evidence refs are unioned by evidence ID (the earliest/original ref's
      attribution is retained) while ``details["evidence_provenance"]``
      records every originating result and provenance origin;
    - findings, limitations, missing evidence, recommended actions and entity
      lists are unioned in first-seen order;
    - result IDs and per-result provenance (status/confidence/round/follow-up
      lineage) are preserved in ``details``;
    - confidence keeps the strongest value and all original values are
      recorded (no blind averaging);
    - conflicting details values are kept in
      ``details["merged_detail_conflicts"]`` instead of being discarded.
    """
    by_id: dict[str, NormalizedFinding] = {}
    ordered: list[NormalizedFinding] = []
    index_by_id: dict[str, int] = {}
    for finding in findings_list:
        existing = by_id.get(finding.finding_id)
        if existing is None:
            by_id[finding.finding_id] = finding
            index_by_id[finding.finding_id] = len(ordered)
            ordered.append(finding)
            continue
        # Repeated evidence keeps its earliest/original reference attribution
        # (result_id, source_result_id, orchestrator_round, agent_id); every
        # additional occurrence is preserved in ``evidence_provenance`` below.
        merged_refs: dict[str, EvidenceReference] = {
            ref.evidence_id: ref for ref in existing.evidence_refs
        }
        for ref in finding.evidence_refs:
            merged_refs.setdefault(ref.evidence_id, ref)

        merged_details = dict(existing.details)

        # Per-field details merge with explicit conflict preservation.
        conflicts = list(merged_details.get("merged_detail_conflicts") or [])
        for key, incoming_value in finding.details.items():
            if key in {
                "merged_result_ids",
                "merged_result_provenance",
                "merged_confidence_values",
                "merged_detail_conflicts",
                "evidence_provenance",
            }:
                continue
            if key not in merged_details:
                merged_details[key] = incoming_value
            elif merged_details[key] != incoming_value:
                conflict = {
                    "field": key,
                    "existing_result_id": existing.result_id,
                    "existing_value": merged_details[key],
                    "incoming_result_id": finding.result_id,
                    "incoming_value": incoming_value,
                }
                if conflict not in conflicts:
                    conflicts.append(conflict)
        if conflicts:
            merged_details["merged_detail_conflicts"] = conflicts

        # Result ID provenance across all merged occurrences.
        merged_ids = list(merged_details.get("merged_result_ids") or [])
        if existing.result_id and existing.result_id not in merged_ids:
            merged_ids.append(existing.result_id)
        incoming_merged_ids = (
            list(finding.details.get("merged_result_ids") or [])
            if isinstance(finding.details, dict)
            else []
        )
        for rid in (*incoming_merged_ids, finding.result_id):
            if rid and rid not in merged_ids:
                merged_ids.append(rid)
        if merged_ids:
            merged_details["merged_result_ids"] = merged_ids

        provenance = list(merged_details.get("merged_result_provenance") or [])
        if not provenance:
            provenance.append(_provenance_entry(existing))
        incoming_provenance = _provenance_entry(finding)
        if incoming_provenance not in provenance:
            provenance.append(incoming_provenance)
        merged_details["merged_result_provenance"] = provenance

        confidence_values = list(
            merged_details.get("merged_confidence_values") or []
        )
        for rid, conf in (
            (existing.result_id, existing.confidence),
            (finding.result_id, finding.confidence),
        ):
            item = {"result_id": rid, "confidence": float(conf)}
            if item not in confidence_values:
                confidence_values.append(item)
        merged_details["merged_confidence_values"] = confidence_values
        distinct_confidences = {item["confidence"] for item in confidence_values}
        if len(distinct_confidences) > 1:
            merged_details["confidence_conflict"] = True

        evidence_provenance = dict(
            merged_details.get("evidence_provenance") or {}
        )
        for ref in (*existing.evidence_refs, *finding.evidence_refs):
            origins = list(evidence_provenance.get(ref.evidence_id) or [])
            origin = _evidence_provenance_entry(ref)
            if origin not in origins:
                origins.append(origin)
            evidence_provenance[ref.evidence_id] = origins
        if evidence_provenance:
            merged_details["evidence_provenance"] = evidence_provenance

        merged_status = existing.result_status
        if (not merged_status or merged_status == "UNKNOWN") and finding.result_status:
            merged_status = finding.result_status

        merged = existing.model_copy(
            update={
                "evidence_refs": list(merged_refs.values()),
                "findings": _union_list(existing.findings, finding.findings),
                "limitations": _union_list(
                    existing.limitations, finding.limitations
                ),
                "missing_evidence": _union_list(
                    existing.missing_evidence, finding.missing_evidence
                ),
                "agent_recommended_actions": _union_list(
                    existing.agent_recommended_actions,
                    finding.agent_recommended_actions,
                ),
                "entities": _merge_entities(existing.entities, finding.entities),
                "confidence": max(existing.confidence, finding.confidence),
                "result_status": merged_status,
                "idempotency_key": existing.idempotency_key
                or finding.idempotency_key,
                "details": merged_details,
            }
        )
        by_id[finding.finding_id] = merged
        ordered[index_by_id[finding.finding_id]] = merged
    return ordered


def _outcome_execution_rank(status: str) -> int:
    return 2 if status == "COMPLETED" else 1


def _result_lineage_sources(result: InvestigationResultSchema) -> set[str]:
    details = result.details if isinstance(result.details, dict) else {}
    sources: set[str] = set()
    for key in ("source_result_id", "followup_from_result_id"):
        value = details.get(key)
        if isinstance(value, str) and value.strip():
            sources.add(value.strip())
    return sources


def _result_declared_round(result: InvestigationResultSchema) -> int | None:
    """Return an explicit, reliable round declared by the result payload."""
    details = result.details if isinstance(result.details, dict) else {}
    for key in ("orchestrator_round", "round_number"):
        value = details.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return None


def _result_payload_signature(result: InvestigationResultSchema) -> str:
    """Canonical content signature used to detect distinct same-ID payloads."""
    return json.dumps(result.model_dump(mode="json"), sort_keys=True, default=str)


class _OutcomeMatcher:
    """Unambiguous result -> outcome resolution with quarantine fallback.

    A naive ``{result_id: outcome}`` mapping silently keeps the last outcome
    when a result ID collides across executions, allowing a forged/different
    payload to be validated against the wrong agent/round. This matcher
    resolves candidates explicitly and returns a diagnostic instead of
    guessing when the provenance is genuinely ambiguous.

    Legacy envelopes may omit ``outcomes`` entirely; results then have no
    matching outcome and are handled through the documented legacy path
    (identity/alert checks still apply, but task-level provenance is absent).
    """

    def __init__(
        self,
        outcomes: list[AgentExecutionRecord],
        results: list[InvestigationResultSchema] | None = None,
    ) -> None:
        self._by_result_id: dict[str, list[tuple[int, AgentExecutionRecord]]] = {}
        for index, outcome in enumerate(outcomes or []):
            if outcome.result_id:
                self._by_result_id.setdefault(outcome.result_id, []).append(
                    (index, outcome)
                )
        # A result ID is only "distinct-payload ambiguous" when more than one
        # genuinely different payload is present in the envelope. Byte-identical
        # duplicates (or a single payload replayed across retry outcomes) keep
        # the historical deterministic latest-round attribution.
        signatures: dict[str, set[str]] = {}
        for result in results or []:
            if result.result_id:
                signatures.setdefault(result.result_id, set()).add(
                    _result_payload_signature(result)
                )
        self._distinct_payload_ids: set[str] = {
            result_id
            for result_id, payloads in signatures.items()
            if len(payloads) > 1
        }

    @staticmethod
    def _rank(pair: tuple[int, AgentExecutionRecord]) -> tuple[int, int, int]:
        index, outcome = pair
        return (
            _outcome_execution_rank(outcome.execution_status),
            outcome.round_number,
            index,
        )

    def match(
        self, result: InvestigationResultSchema
    ) -> tuple[AgentExecutionRecord | None, str | None, bool]:
        """Resolve one result to an outcome.

        Returns ``(outcome, diagnostic, preserve_result_on_ambiguity)``.
        ``preserve_result_on_ambiguity`` is true only when the payload identity
        is internally consistent (same result ID, agent, task slot and lineage)
        but multiple completed rounds remain possible. In that case the result
        must be preserved with no round attribution rather than dropped or
        silently assigned to the latest round.
        """
        candidates = (
            self._by_result_id.get(result.result_id)
            if result.result_id
            else None
        )
        if not candidates:
            return None, None, False
        if len(candidates) == 1:
            return candidates[0][1], None, False

        # Prefer outcomes whose expected agent matches the payload identity.
        agent_matches = [
            pair
            for pair in candidates
            if (
                expected_agent_id_for_outcome(pair[1]) or pair[1].agent_id
            )
            == result.agent_id
        ]
        if not agent_matches:
            # Every candidate contradicts the payload's agent identity; return
            # a deterministic candidate so identity validation rejects it with
            # the exact expected agent instead of hiding the mismatch.
            return max(candidates, key=self._rank)[1], None, False
        pool = agent_matches
        if len(pool) == 1:
            return pool[0][1], None, False

        # Follow-up lineage carried on the payload can disambiguate executions
        # of the same agent/result ID.
        result_sources = _result_lineage_sources(result)
        if result_sources:
            lineage_matches = [
                pair
                for pair in pool
                if pair[1].source_result_id in result_sources
            ]
            if lineage_matches:
                pool = lineage_matches
        if len(pool) == 1:
            return pool[0][1], None, False

        # An explicit round on the payload is reliable additional evidence.
        declared_round = _result_declared_round(result)
        if declared_round is not None:
            round_matches = [
                pair for pair in pool if pair[1].round_number == declared_round
            ]
            if round_matches:
                pool = round_matches
        if len(pool) == 1:
            return pool[0][1], None, False

        agent_keys = {pair[1].agent_key for pair in pool}
        sources = {pair[1].source_result_id for pair in pool}
        task_keys = {pair[1].task_key for pair in pool}
        if len(agent_keys) > 1 or len(sources) > 1 or len(task_keys) > 1:
            return None, (
                "ambiguous outcome mapping: "
                f"{len(pool)} competing outcomes for result_id "
                f"{result.result_id!r} "
                f"(agent_keys={sorted(str(k) for k in agent_keys)}, "
                f"task_keys={sorted(str(k) for k in task_keys)}, "
                f"source_result_ids={sorted(str(s) for s in sources)})."
            ), False

        rounds = {pair[1].round_number for pair in pool}
        if (
            len(rounds) > 1
            and result.result_id in self._distinct_payload_ids
        ):
            # Several *different* payloads claim the same composite identity
            # and plausible round executions. Without a declared round there is
            # no reliable way to map each payload to its execution, so both the
            # results and their evidence must be preserved with the ambiguous
            # association quarantined rather than ranked to the latest round.
            return None, (
                "ambiguous outcome mapping: "
                f"{len(pool)} competing outcomes for result_id "
                f"{result.result_id!r} share the same agent/task/lineage but "
                f"different rounds {sorted(rounds)}; distinct result payloads "
                "share this identity, so round attribution cannot be inferred "
                "from latest-round ranking alone."
            ), True

        # Multiple records for the same task slot/lineage/round, or a single
        # (byte-identical) payload replayed across retry outcomes, are resolved
        # deterministically with the ranking used for authoritative selection.
        return max(pool, key=self._rank)[1], None, False

    def best_round_by_id(self) -> dict[str, int]:
        """Deterministic round provenance per result ID (fallback only).

        Distinct same-ID payloads deliberately have no fallback: attributing
        them to a ranked round would reintroduce the latest-round
        misattribution the ambiguity quarantine exists to prevent.
        """
        rounds: dict[str, int] = {}
        for result_id, candidates in self._by_result_id.items():
            if result_id in self._distinct_payload_ids:
                continue
            best = max(candidates, key=self._rank)[1]
            rounds[result_id] = best.round_number
        return rounds


def extract_normalized_findings(
    correlator_input: CorrelatorInput,
) -> tuple[list[NormalizedFinding], OrchestratorContextSummary, str]:
    """Deterministically normalize Orchestrator output into persisted-ready findings."""
    orch = correlator_input.orchestrator_result
    alert = correlator_input.alert
    ingestion_time = correlator_input.ingestion_time
    idempotency_key = compute_orchestrator_idempotency_key(
        orch, correlator_input.investigation_id
    )

    matcher = _OutcomeMatcher(
        list(orch.outcomes), list(orch.results)
    )
    result_round_by_id = matcher.best_round_by_id()
    # Defense in depth: identity-mismatched payloads (wrong agent or alert
    # identity), non-usable statuses (FAILED/unknown), and ambiguous outcome
    # mappings must never be normalized into authoritative findings, supersede
    # valid results, or be reintroduced through snapshot/legacy paths.
    # Diagnostics are retained on context_summary.validation_warnings and
    # surfaced as correlation warnings instead of silently disappearing.
    _USABLE_STATUSES = {"COMPLETED", "PARTIAL", "INCONCLUSIVE"}
    expected_alert_id = orch.alert_id or (alert.alert_id if alert is not None else None)
    validation_warnings: list[str] = []
    valid_results: list[InvestigationResultSchema] = []
    for candidate in list(orch.results):
        candidate_outcome, outcome_ambiguity, preserve_ambiguous = matcher.match(
            candidate
        )
        if outcome_ambiguity is not None:
            label = (
                "Ambiguous agent result"
                if preserve_ambiguous
                else "Rejected agent result"
            )
            validation_warnings.append(
                f"{label} {candidate.result_id!r} "
                f"(agent_id={candidate.agent_id!r}, "
                f"alert_id={candidate.alert_id!r}): {outcome_ambiguity}"
            )
            if not preserve_ambiguous:
                continue
            # Identity is internally consistent (same agent/task/lineage) but
            # the round is ambiguous. Preserve the finding/evidence without
            # guessing an outcome/round association.
            candidate_outcome = None
        reason = result_identity_mismatch(
            candidate,
            expected_agent_id=(
                expected_agent_id_for_outcome(candidate_outcome)
                if candidate_outcome is not None
                else None
            ),
            expected_alert_id=expected_alert_id,
        )
        if reason is not None:
            validation_warnings.append(
                f"Rejected agent result {candidate.result_id!r} "
                f"(agent_id={candidate.agent_id!r}, "
                f"alert_id={candidate.alert_id!r}): {reason}"
            )
            continue
        candidate_status = (candidate.status or "").strip().upper()
        if candidate_status not in _USABLE_STATUSES:
            validation_warnings.append(
                f"Rejected agent result {candidate.result_id!r} "
                f"(agent_id={candidate.agent_id!r}, "
                f"alert_id={candidate.alert_id!r}): non-usable result status "
                f"{candidate.status!r} is not treated as an authoritative finding."
            )
            continue
        if (
            candidate_outcome is not None
            and candidate_outcome.execution_status != "COMPLETED"
        ):
            validation_warnings.append(
                f"Rejected agent result {candidate.result_id!r} "
                f"(agent_id={candidate.agent_id!r}, "
                f"alert_id={candidate.alert_id!r}): execution_status "
                f"{candidate_outcome.execution_status!r} is not treated as an "
                "authoritative finding."
            )
            continue
        valid_results.append(candidate)
    # Defense in depth: superseded intermediate-round results are never
    # normalized *as authoritative results*, even for envelopes built by an
    # older Orchestrator. Their valid findings/evidence are retained below
    # as clearly-marked carried-forward findings (or merged evidence), never
    # silently dropped and never presented as the final result. Full history
    # remains in context outcomes below.
    authoritative_selection = select_authoritative_results_detailed(
        valid_results, list(orch.outcomes)
    )
    authoritative_results = authoritative_selection.authoritative
    authoritative_source_indices = authoritative_selection.authoritative_indices
    context_summary = OrchestratorContextSummary(
        investigation_id=correlator_input.investigation_id,
        alert_id=orch.alert_id,
        status=orch.status,
        rounds_executed=orch.rounds_executed,
        followup_rounds_executed=orch.followup_rounds_executed,
        retry_required=orch.retry_required,
        stop_reason=orch.stop_reason,
        stopped_at_stage=orch.stopped_at_stage,
        outcomes=list(orch.outcomes),
        followup_decisions=list(orch.followup_decisions),
        validation_warnings=validation_warnings,
    )

    def _finding_for_result(
        result: InvestigationResultSchema,
        *,
        findings_override: list[str] | None = None,
        extra_details: dict[str, Any] | None = None,
    ) -> NormalizedFinding:
        """Build the normalized finding for one agent result (any round)."""
        outcome, outcome_ambiguity, _preserve_ambiguous = matcher.match(result)
        if outcome_ambiguity is not None:
            validation_warnings.append(
                f"Ambiguous agent result {result.result_id!r} "
                f"(agent_id={result.agent_id!r}, "
                f"alert_id={result.alert_id!r}): {outcome_ambiguity}"
            )
            outcome = None
        if outcome is not None:
            effective_round = outcome.round_number
        else:
            effective_round = _result_declared_round(result)
            if effective_round is None and outcome_ambiguity is None:
                effective_round = result_round_by_id.get(result.result_id)
        entities = _extract_entities(alert=alert, result=result)
        event_time, time_source, skew_note = _extract_event_time(
            alert=alert,
            result=result,
            ingestion_time=ingestion_time,
        )
        evidence_refs = _extract_evidence_refs(
            result,
            outcome=outcome,
            orchestrator_round=effective_round,
        )
        missing, limitations = _extract_missing_and_limitations(result, orch.outcomes)

        alert_type = (
            alert.alert_type
            if alert is not None
            else (
                _clean_str(result.details.get("alert_type"))
                or _clean_str(result.details.get("investigation_type"))
            )
        )
        severity = alert.severity.upper() if alert and alert.severity else None
        rule_id = alert.rule_id if alert else None
        rule_type = alert.rule_type if alert else _clean_str(result.details.get("rule_type"))

        finding_texts = (
            list(findings_override)
            if findings_override is not None
            else list(result.findings)
        )
        finding_id = _make_finding_id(
            result.alert_id or orch.alert_id,
            result.agent_id,
            finding_texts,
            entities,
            event_time=event_time,
            alert_type=alert_type,
            rule_id=rule_id,
        )
        # Snapshot payloads are consumed into retained findings below; never
        # persist them verbatim inside a finding's details.
        finding_details = {
            k: v
            for k, v in dict(result.details).items()
            if k != "superseded_result_snapshots"
        }
        if effective_round is not None:
            finding_details["orchestrator_round"] = effective_round
        if outcome is not None:
            if outcome.source_result_id:
                finding_details.setdefault(
                    "source_result_id", outcome.source_result_id
                )
                finding_details.setdefault(
                    "followup_from_result_id", outcome.source_result_id
                )
            if outcome.round_number > 0:
                finding_details.setdefault(
                    "followup_round", outcome.round_number
                )
                finding_details.setdefault(
                    "parent_alert_id", orch.alert_id
                )
        if extra_details:
            finding_details.update(extra_details)
        if correlator_input.investigation_id:
            finding_details["investigation_id"] = (
                correlator_input.investigation_id
            )
        return NormalizedFinding(
            finding_id=finding_id,
            alert_id=result.alert_id or orch.alert_id,
            result_id=result.result_id,
            agent_id=result.agent_id,
            agent_key=outcome.agent_key if outcome else None,
            orchestrator_status=orch.status,
            result_status=result.status,
            alert_type=alert_type,
            rule_id=rule_id,
            rule_type=rule_type,
            severity=severity,
            event_time=event_time,
            event_time_source=time_source,  # type: ignore[arg-type]
            ingestion_time=ingestion_time,
            clock_skew_note=skew_note,
            findings=finding_texts,
            evidence_refs=evidence_refs,
            entities=entities,
            confidence=float(result.confidence),
            agent_recommended_actions=list(result.recommended_actions),
            missing_evidence=missing,
            limitations=limitations,
            details=finding_details,
            idempotency_key=idempotency_key,
        )

    def _entry_identity(result: InvestigationResultSchema) -> tuple[str | None, str]:
        return (
            result.result_id,
            json.dumps(
                {
                    "agent_id": result.agent_id,
                    "status": result.status,
                    "findings": result.findings,
                    "evidence": result.evidence,
                },
                sort_keys=True,
                default=str,
            ),
        )

    def _superseded_entries_for(
        winner: InvestigationResultSchema,
        winner_source_index: int | None = None,
    ) -> list[InvestigationResultSchema]:
        """Superseded results for a winner, from snapshots and/or legacy rows.

        New Orchestrator envelopes carry snapshots inside the winner's
        details (loser result objects are not in ``results``); legacy
        envelopes still contain the loser result objects themselves. Both
        sources are unified here, deduplicated by result *identity + content*
        (never bare result ID, so distinct same-ID payloads survive), and
        validated so an identity-mismatched snapshot cannot be reintroduced.
        """
        entries: list[InvestigationResultSchema] = []
        seen_keys: set[tuple[str | None, str]] = set()
        winner_outcome, _winner_ambiguity, _winner_preserve = matcher.match(winner)
        winner_expected_agent = (
            expected_agent_id_for_outcome(winner_outcome)
            if winner_outcome is not None
            else (winner.agent_id or None)
        )
        raw_snaps = (
            winner.details.get("superseded_result_snapshots")
            if isinstance(winner.details, dict)
            else None
        )
        if isinstance(raw_snaps, list):
            for snap in raw_snaps:
                if not isinstance(snap, dict):
                    continue
                snap_agent_key = snap.get("agent_key")
                # The winner's execution slot defines the expected agent;
                # only fall back to the snapshot's self-declared agent_key
                # when the slot has no outcome record (legacy envelopes).
                expected_agent = winner_expected_agent
                if not expected_agent and isinstance(snap_agent_key, str):
                    expected_agent = DEFAULT_AGENT_IDS.get(snap_agent_key)  # type: ignore[arg-type]
                if not expected_agent and isinstance(snap.get("agent_id"), str):
                    expected_agent = snap["agent_id"]
                payload = {
                    k: v
                    for k, v in snap.items()
                    if k not in {"round_number", "agent_key", "source_result_id"}
                }
                payload.setdefault("alert_id", winner.alert_id or orch.alert_id)
                try:
                    snap_result = InvestigationResultSchema.model_validate(payload)
                except Exception:  # noqa: BLE001 - malformed snapshot: skip, never fabricate
                    continue
                reason = result_identity_mismatch(
                    snap_result,
                    expected_agent_id=expected_agent,
                    expected_alert_id=expected_alert_id,
                )
                if reason is not None:
                    validation_warnings.append(
                        f"Rejected superseded snapshot "
                        f"{snap_result.result_id!r} "
                        f"(agent_id={snap_result.agent_id!r}, "
                        f"alert_id={snap_result.alert_id!r}): {reason}"
                    )
                    continue
                if snap_result.result_id:
                    if isinstance(snap.get("source_result_id"), str):
                        snap_details = dict(snap_result.details)
                        snap_details.setdefault(
                            "source_result_id", snap["source_result_id"]
                        )
                        snap_result = snap_result.model_copy(
                            update={"details": snap_details}
                        )
                    entry_key = _entry_identity(snap_result)
                    if entry_key in seen_keys:
                        continue
                    seen_keys.add(entry_key)
                    entries.append(snap_result)
        loser_indices = (
            authoritative_selection.superseded_by_winner_index.get(
                winner_source_index, []
            )
            if winner_source_index is not None
            else []
        )
        for loser_index in loser_indices:
            if not (0 <= loser_index < len(valid_results)):
                continue
            loser = valid_results[loser_index]
            entry_key = _entry_identity(loser)
            if entry_key in seen_keys:
                continue
            seen_keys.add(entry_key)
            entries.append(loser)
        return entries

    normalized: list[NormalizedFinding] = []
    if authoritative_results:
        for source_winner_index, result in zip(
            authoritative_source_indices, authoritative_results
        ):
            entries = _superseded_entries_for(result, source_winner_index)
            extra: dict[str, Any] = {}
            direct_loser_ids = [
                valid_results[loser_index].result_id
                for loser_index in authoritative_selection.superseded_by_winner_index.get(
                    source_winner_index, []
                )
                if 0 <= loser_index < len(valid_results)
                and valid_results[loser_index].result_id
            ]
            superseded_ids = list(
                dict.fromkeys(
                    [
                        *direct_loser_ids,
                        *[e.result_id for e in entries if e.result_id],
                    ]
                )
            )
            if superseded_ids:
                extra["superseded_result_ids"] = superseded_ids
            winner_finding = _finding_for_result(result, extra_details=extra)
            normalized.append(winner_finding)
            winner_index = len(normalized) - 1

            # Evidence retention for superseded rounds of this slot. The
            # authoritative result stays the only *result* treated as final;
            # earlier findings are handled by finding identity/content (never
            # by evidence overlap alone):
            #  - text already carried by the winner (same finding content):
            #    its evidence is merged / deduplicated by evidence ID while
            #    all provenance origins are retained;
            #  - evidence-only superseded result: its evidence refs are
            #    preserved on the winner finding with provenance;
            #  - distinct finding text is always retained as a separate
            #    finding traced to its original result/round, even when it
            #    shares evidence IDs with the winner or another finding;
            #  - mixed matching/distinct text is uncertain: the distinct
            #    finding is retained and its evidence is NOT attributed to
            #    the winner.
            winner_texts = set(result.findings)
            # Finding text -> the retained finding carrying that same content.
            # Repeated superseded occurrences of an identical finding text are
            # merged into that retained finding (never into the semantically
            # distinct winner) so every evidence ID/provenance survives.
            retained_text_to_index: dict[str, int] = {}
            for entry in entries:
                entry_outcome, entry_ambiguity, preserve_entry = matcher.match(
                    entry
                )
                if entry_ambiguity is not None:
                    label = (
                        "Ambiguous superseded result"
                        if preserve_entry
                        else "Rejected superseded result"
                    )
                    validation_warnings.append(
                        f"{label} {entry.result_id!r} "
                        f"(agent_id={entry.agent_id!r}, "
                        f"alert_id={entry.alert_id!r}): {entry_ambiguity}"
                    )
                    if not preserve_entry:
                        continue
                    entry_outcome = None
                if (
                    entry_outcome is not None
                    and entry_outcome.execution_status != "COMPLETED"
                ):
                    continue
                if (entry.status or "").strip().upper() not in _USABLE_STATUSES:
                    continue
                if entry_outcome is not None:
                    entry_round = entry_outcome.round_number
                else:
                    entry_round = _result_declared_round(entry)
                    if entry_round is None and entry_ambiguity is None:
                        entry_round = result_round_by_id.get(entry.result_id)
                entry_refs = _extract_evidence_refs(
                    entry,
                    outcome=entry_outcome,
                    orchestrator_round=entry_round,
                )
                def _merge_refs_into_finding(
                    target_index: int,
                    refs_to_merge: list,
                    *,
                    detail_key: str,
                ) -> None:
                    current = normalized[target_index]
                    existing_by_id = {
                        ref.evidence_id: ref
                        for ref in current.evidence_refs
                        if ref.evidence_id
                    }
                    # Deduplicate by evidence ID. Genuinely new evidence IDs
                    # append with their own attribution. When the same
                    # evidence appears in an earlier superseded round, that
                    # earlier ref keeps its original result/round/source
                    # attribution (the winner's origin is still recorded in
                    # evidence_provenance below — never lost).
                    new_refs = []
                    refs_list = list(current.evidence_refs)
                    refs_changed = False
                    for ref in refs_to_merge:
                        if not ref.evidence_id:
                            continue
                        existing_ref = existing_by_id.get(ref.evidence_id)
                        if existing_ref is None:
                            existing_by_id[ref.evidence_id] = ref
                            new_refs.append(ref)
                            refs_list.append(ref)
                            refs_changed = True
                            continue
                        existing_round = existing_ref.orchestrator_round
                        candidate_round = ref.orchestrator_round
                        if (
                            candidate_round is not None
                            and existing_round is not None
                            and candidate_round < existing_round
                        ):
                            existing_by_id[ref.evidence_id] = ref
                            refs_list = [
                                ref if item.evidence_id == ref.evidence_id else item
                                for item in refs_list
                            ]
                            refs_changed = True

                    merged_details = dict(current.details)
                    provenance_ids = list(merged_details.get(detail_key) or [])
                    if entry.result_id and entry.result_id not in provenance_ids:
                        provenance_ids.append(entry.result_id)
                    if provenance_ids:
                        merged_details[detail_key] = provenance_ids

                    # Provenance is merged BEFORE any early return so a
                    # repeated finding/evidence still records every origin.
                    evidence_provenance = dict(
                        merged_details.get("evidence_provenance") or {}
                    )
                    for ref in (*current.evidence_refs, *refs_to_merge):
                        if not ref.evidence_id:
                            continue
                        origins = list(
                            evidence_provenance.get(ref.evidence_id) or []
                        )
                        origin = _evidence_provenance_entry(ref)
                        if origin not in origins:
                            origins.append(origin)
                        evidence_provenance[ref.evidence_id] = origins
                    if evidence_provenance:
                        merged_details["evidence_provenance"] = evidence_provenance

                    result_provenance = list(
                        merged_details.get("merged_result_provenance") or []
                    )
                    current_provenance = _provenance_entry(current)
                    if current_provenance not in result_provenance:
                        result_provenance.append(current_provenance)
                    entry_provenance: dict[str, Any] = {
                        "result_id": entry.result_id,
                        "alert_id": entry.alert_id,
                        "agent_id": entry.agent_id,
                        "result_status": entry.status,
                        "confidence": float(entry.confidence),
                    }
                    if entry_round is not None:
                        entry_provenance["orchestrator_round"] = entry_round
                    if entry_outcome is not None and entry_outcome.source_result_id:
                        entry_provenance["source_result_id"] = (
                            entry_outcome.source_result_id
                        )
                        entry_provenance["followup_from_result_id"] = (
                            entry_outcome.source_result_id
                        )
                    entry_details = (
                        entry.details if isinstance(entry.details, dict) else {}
                    )
                    for key in (
                        "orchestrator_round",
                        "source_result_id",
                        "followup_from_result_id",
                        "parent_alert_id",
                        "followup_round",
                        "investigation_id",
                    ):
                        if (
                            key not in entry_provenance
                            and entry_details.get(key) is not None
                        ):
                            entry_provenance[key] = entry_details[key]
                    if entry_provenance not in result_provenance:
                        result_provenance.append(entry_provenance)
                    if result_provenance:
                        merged_details["merged_result_provenance"] = (
                            result_provenance
                        )

                    updates: dict[str, Any] = {"details": merged_details}
                    if refs_changed:
                        updates["evidence_refs"] = refs_list
                    normalized[target_index] = current.model_copy(update=updates)

                if not entry.findings:
                    _merge_refs_into_finding(
                        winner_index,
                        entry_refs,
                        detail_key="preserved_evidence_from_result_ids",
                    )
                    continue

                distinct_texts = [
                    text
                    for text in entry.findings
                    if text not in winner_texts
                    and text not in retained_text_to_index
                ]
                if distinct_texts:
                    # Mixed or distinct content is uncertain for winner
                    # merging: retain the distinct finding as-is (with its own
                    # evidence and provenance) and never attribute its evidence
                    # to the winner merely because evidence IDs overlap.
                    retained_details: dict[str, Any] = {
                        "retained_from_superseded_result": True,
                        "authoritative_result_id": result.result_id,
                        "superseded_by_result_id": result.result_id,
                        "original_result_id": entry.result_id,
                    }
                    if entry_round is not None:
                        retained_details["orchestrator_round"] = entry_round
                    normalized.append(
                        _finding_for_result(
                            entry,
                            findings_override=distinct_texts,
                            extra_details=retained_details,
                        )
                    )
                    retained_index = len(normalized) - 1
                    for text in distinct_texts:
                        retained_text_to_index[text] = retained_index
                    continue

                # Every text is already carried: by the winner (same finding
                # content) or by an earlier retained finding of this slot.
                # Merge this occurrence's evidence/provenance into each target
                # finding that carries the matching content. Repeated identical
                # evidence IDs are deduplicated inside the helper; distinct
                # IDs (e.g. EV-OLD-0 vs EV-OLD-1 across rounds) are retained.
                target_indices: list[int] = []
                # Attribute evidence to the authoritative winner only when the
                # *whole* superseded finding is the same content. Mixed content
                # (part winner text, part distinct/retained text) is uncertain:
                # never leak its evidence onto the latest authoritative result.
                if all(text in winner_texts for text in entry.findings):
                    target_indices.append(winner_index)
                for text in entry.findings:
                    retained_index = retained_text_to_index.get(text)
                    if retained_index is not None and retained_index not in target_indices:
                        target_indices.append(retained_index)
                for target_index in target_indices:
                    _merge_refs_into_finding(
                        target_index,
                        entry_refs,
                        detail_key="merged_result_ids",
                    )

        normalized = _merge_duplicate_findings(normalized)
    else:
        # Preserve Orchestrator investigations that produced no agent results (e.g. FAILED/PENDING_RETRY/empty).
        entities = _extract_entities(alert=alert, result=None)
        event_time, time_source, skew_note = _extract_event_time(
            alert=alert,
            result=None,
            ingestion_time=ingestion_time,
        )
        limitations = [
            *validation_warnings,
            f"Orchestrator completed with status={orch.status} and zero agent investigation results.",
        ]
        if orch.stop_reason:
            limitations.append(f"Orchestrator stop reason: {orch.stop_reason}")
        for outcome in orch.outcomes:
            limitations.append(
                f"Agent {outcome.agent_key} ({outcome.agent_id}): {outcome.execution_status}"
                + (f" - {outcome.error_message}" if outcome.error_message else "")
            )
        synthetic_details: dict[str, Any] = {
            "orchestrator_outcomes": [
                o.model_dump(mode="json") for o in orch.outcomes
            ]
        }
        if correlator_input.investigation_id:
            synthetic_details["investigation_id"] = correlator_input.investigation_id
        normalized.append(
            NormalizedFinding(
                finding_id=_make_finding_id(
                    orch.alert_id,
                    "orchestrator",
                    [],
                    entities,
                    event_time=event_time,
                    alert_type=alert.alert_type if alert else None,
                    rule_id=alert.rule_id if alert else None,
                ),
                alert_id=orch.alert_id,
                result_id=None,
                agent_id="orchestrator",
                agent_key=None,
                orchestrator_status=orch.status,
                result_status=orch.status,
                alert_type=alert.alert_type if alert else None,
                rule_id=alert.rule_id if alert else None,
                rule_type=alert.rule_type if alert else None,
                severity=alert.severity.upper() if alert and alert.severity else None,
                event_time=event_time,
                event_time_source=time_source,  # type: ignore[arg-type]
                ingestion_time=ingestion_time,
                clock_skew_note=skew_note,
                findings=[],
                evidence_refs=[],
                entities=entities,
                confidence=0.0,
                agent_recommended_actions=[],
                missing_evidence=[
                    "No specialized agent findings were returned by the Orchestrator."
                ],
                limitations=limitations,
                details=synthetic_details,
                idempotency_key=idempotency_key,
            )
        )

    # Snapshot validation above may append additional diagnostics; attach
    # the complete list to the returned context summary (never dropped).
    context_summary.validation_warnings = list(validation_warnings)
    return normalized, context_summary, idempotency_key
