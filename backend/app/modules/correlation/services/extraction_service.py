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
from app.modules.orchestration.models import AgentExecutionRecord, OrchestratorResult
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
) -> list[EvidenceReference]:
    refs: list[EvidenceReference] = []
    seen_ids: set[str] = set()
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
) -> str:
    """Compute a stable fingerprint for an OrchestratorResult to guarantee idempotency."""
    canonical = {
        "alert_id": orch_result.alert_id,
        "status": orch_result.status,
        "rounds_executed": orch_result.rounds_executed,
        "followup_rounds_executed": orch_result.followup_rounds_executed,
        "retry_required": orch_result.retry_required,
        "stop_reason": orch_result.stop_reason,
        "stopped_at_stage": orch_result.stopped_at_stage,
        "results": [
            {
                "result_id": r.result_id,
                "alert_id": r.alert_id,
                "agent_id": r.agent_id,
                "status": r.status,
                "findings": r.findings,
                "evidence": r.evidence,
                "confidence": r.confidence,
                "recommended_actions": r.recommended_actions,
                "details": r.details,
            }
            for r in sorted(orch_result.results, key=lambda x: (x.agent_id, x.result_id))
        ],
        "outcomes": [
            {
                "task_key": o.task_key,
                "agent_id": o.agent_id,
                "agent_key": o.agent_key,
                "round_number": o.round_number,
                "execution_status": o.execution_status,
                "error_category": o.error_category,
                "error_message": o.error_message,
                "result_id": o.result_id,
            }
            for o in sorted(orch_result.outcomes, key=lambda x: (x.round_number, x.task_key))
        ],
    }
    digest = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    return f"CORR-{orch_result.alert_id}-{digest}"


def _make_finding_id(alert_id: str, result_id: str | None, agent_id: str) -> str:
    seed = f"{alert_id}|{result_id or 'no-result'}|{agent_id}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()
    return f"FND-{digest}"


def extract_normalized_findings(
    correlator_input: CorrelatorInput,
) -> tuple[list[NormalizedFinding], OrchestratorContextSummary, str]:
    """Deterministically normalize Orchestrator output into persisted-ready findings."""
    orch = correlator_input.orchestrator_result
    alert = correlator_input.alert
    ingestion_time = correlator_input.ingestion_time
    idempotency_key = compute_orchestrator_idempotency_key(orch)

    outcome_by_result_id = {
        o.result_id: o for o in orch.outcomes if o.result_id is not None
    }
    context_summary = OrchestratorContextSummary(
        alert_id=orch.alert_id,
        status=orch.status,
        rounds_executed=orch.rounds_executed,
        followup_rounds_executed=orch.followup_rounds_executed,
        retry_required=orch.retry_required,
        stop_reason=orch.stop_reason,
        stopped_at_stage=orch.stopped_at_stage,
        outcomes=list(orch.outcomes),
        followup_decisions=list(orch.followup_decisions),
    )

    normalized: list[NormalizedFinding] = []
    if orch.results:
        for result in orch.results:
            outcome = outcome_by_result_id.get(result.result_id)
            entities = _extract_entities(alert=alert, result=result)
            event_time, time_source, skew_note = _extract_event_time(
                alert=alert,
                result=result,
                ingestion_time=ingestion_time,
            )
            evidence_refs = _extract_evidence_refs(result)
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

            finding_id = _make_finding_id(orch.alert_id, result.result_id, result.agent_id)
            normalized.append(
                NormalizedFinding(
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
                    findings=list(result.findings),
                    evidence_refs=evidence_refs,
                    entities=entities,
                    confidence=float(result.confidence),
                    agent_recommended_actions=list(result.recommended_actions),
                    missing_evidence=missing,
                    limitations=limitations,
                    details=dict(result.details),
                    idempotency_key=idempotency_key,
                )
            )
    else:
        # Preserve Orchestrator investigations that produced no agent results (e.g. FAILED/PENDING_RETRY/empty).
        entities = _extract_entities(alert=alert, result=None)
        event_time, time_source, skew_note = _extract_event_time(
            alert=alert,
            result=None,
            ingestion_time=ingestion_time,
        )
        limitations = [
            f"Orchestrator completed with status={orch.status} and zero agent investigation results."
        ]
        if orch.stop_reason:
            limitations.append(f"Orchestrator stop reason: {orch.stop_reason}")
        for outcome in orch.outcomes:
            limitations.append(
                f"Agent {outcome.agent_key} ({outcome.agent_id}): {outcome.execution_status}"
                + (f" - {outcome.error_message}" if outcome.error_message else "")
            )
        normalized.append(
            NormalizedFinding(
                finding_id=_make_finding_id(orch.alert_id, None, "orchestrator"),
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
                details={
                    "orchestrator_outcomes": [
                        o.model_dump(mode="json") for o in orch.outcomes
                    ]
                },
                idempotency_key=idempotency_key,
            )
        )

    return normalized, context_summary, idempotency_key
