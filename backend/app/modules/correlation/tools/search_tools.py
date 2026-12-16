"""Read-only historical search and evidence retrieval tools for the Correlator LLM."""
from __future__ import annotations

from datetime import datetime
import json
from typing import Any

from langchain_core.tools import BaseTool, tool

from app.modules.correlation.repositories.base import FindingsRepository
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord
from app.modules.correlation.services.search_service import HistoricalSearchService

_MAX_TOOL_OUTPUT_CHARS = 12000
_MAX_EVIDENCE_ITEMS = 25
_MAX_RAW_REF_CHARS = 600


def _truncate_str(value: Any, max_len: int) -> str:
    text = str(value)
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _bound_json(payload: dict[str, Any], max_chars: int = _MAX_TOOL_OUTPUT_CHARS) -> str:
    encoded = json.dumps(payload, default=str)
    if len(encoded) <= max_chars:
        return encoded
    trimmed = dict(payload)
    trimmed["truncated"] = True
    for list_key in (
        "candidate_findings",
        "candidate_incidents",
        "evidence",
        "evidence_refs",
        "findings",
        "timeline",
        "attack_chain",
        "relationship_assessments",
        "recommended_actions",
    ):
        val = trimmed.get(list_key)
        if isinstance(val, list) and len(val) > 5:
            trimmed[list_key] = val[:5]
    encoded = json.dumps(trimmed, default=str)
    if len(encoded) <= max_chars:
        return encoded
    return json.dumps(
        {
            "truncated": True,
            "summary": _truncate_str(encoded, max_chars - 100),
        },
        default=str,
    )


def _compact_finding_summary(f: NormalizedFinding) -> dict[str, Any]:
    return {
        "finding_id": f.finding_id,
        "alert_id": f.alert_id,
        "agent_id": f.agent_id,
        "event_time": f.event_time.isoformat() if f.event_time else None,
        "incident_id": f.incident_id,
        "entities": f.entities.model_dump(),
        "findings": f.findings[:5],
    }


def _compact_incident_summary(i: IncidentRecord) -> dict[str, Any]:
    return {
        "incident_id": i.incident_id,
        "severity": i.severity,
        "title": i.title,
        "first_observed_time": i.first_observed_time.isoformat() if i.first_observed_time else None,
        "last_observed_time": i.last_observed_time.isoformat() if i.last_observed_time else None,
        "finding_ids": i.finding_ids[:30],
    }


def _compact_finding_detail(f: NormalizedFinding) -> dict[str, Any]:
    details_preview: dict[str, Any] = {}
    for key, val in list(f.details.items())[:20]:
        encoded = json.dumps(val, default=str)
        if len(encoded) > 400:
            details_preview[key] = _truncate_str(encoded, 400)
        else:
            details_preview[key] = val
    return {
        "finding_id": f.finding_id,
        "alert_id": f.alert_id,
        "result_id": f.result_id,
        "agent_id": f.agent_id,
        "agent_key": f.agent_key,
        "orchestrator_status": f.orchestrator_status,
        "result_status": f.result_status,
        "alert_type": f.alert_type,
        "severity": f.severity,
        "event_time": f.event_time.isoformat() if f.event_time else None,
        "event_time_source": f.event_time_source,
        "ingestion_time": f.ingestion_time.isoformat(),
        "clock_skew_note": f.clock_skew_note,
        "confidence": f.confidence,
        "incident_id": f.incident_id,
        "correlation_status": f.correlation_status,
        "entities": f.entities.model_dump(),
        "findings": f.findings[:20],
        "evidence_refs": [
            {
                "evidence_id": ref.evidence_id,
                "agent_id": ref.agent_id,
                "timestamp": ref.timestamp.isoformat() if ref.timestamp else None,
                "summary": _truncate_str(ref.summary, 300),
            }
            for ref in f.evidence_refs[:25]
        ],
        "missing_evidence": f.missing_evidence[:15],
        "limitations": f.limitations[:15],
        "details": details_preview,
    }


def _compact_incident_detail(inc: IncidentRecord) -> dict[str, Any]:
    return {
        "incident_id": inc.incident_id,
        "title": inc.title,
        "severity": inc.severity,
        "confidence": inc.confidence,
        "confidence_rationale": _truncate_str(inc.confidence_rationale, 400),
        "alert_ids": inc.alert_ids[:50],
        "finding_ids": inc.finding_ids[:50],
        "agent_sources": inc.agent_sources,
        "first_observed_time": inc.first_observed_time.isoformat() if inc.first_observed_time else None,
        "last_observed_time": inc.last_observed_time.isoformat() if inc.last_observed_time else None,
        "summary": _truncate_str(inc.summary, 1000),
        "confirmed_facts": inc.confirmed_facts[:20],
        "hypotheses": inc.hypotheses[:15],
        "cross_agent_analysis": _truncate_str(inc.cross_agent_analysis, 800),
        "impact_assessment": _truncate_str(inc.impact_assessment, 500),
        "missing_information": inc.missing_information[:15],
        "rejected_candidates": inc.rejected_candidates[:15],
        "timeline": [
            {
                "entry_id": t.entry_id,
                "event_time": t.event_time.isoformat() if t.event_time else None,
                "finding_id": t.finding_id,
                "agent_id": t.agent_id,
                "description": _truncate_str(t.description, 240),
            }
            for t in inc.timeline[:25]
        ],
        "attack_chain": [
            {
                "step_id": s.step_id,
                "order": s.order,
                "timestamp": s.timestamp.isoformat() if s.timestamp else None,
                "finding_ids": s.finding_ids,
                "agent_source": s.agent_source,
                "description": _truncate_str(s.description, 240),
                "confidence": s.confidence,
                "is_inferred": s.is_inferred,
            }
            for s in inc.attack_chain[:25]
        ],
        "relationship_assessments": [
            {
                "relationship_id": r.relationship_id,
                "source_finding_id": r.source_finding_id,
                "target_finding_id": r.target_finding_id,
                "target_incident_id": r.target_incident_id,
                "status": r.status,
                "relationship_type": r.relationship_type,
                "confidence": r.confidence,
            }
            for r in inc.relationship_assessments[:25]
        ],
        "recommended_actions": [
            {
                "action_id": a.action_id,
                "action_type": a.action_type,
                "name": a.name,
                "target": a.target,
                "approval_status": a.approval_status,
            }
            for a in inc.recommended_actions[:25]
        ],
    }


def _compact_evidence_item(item: dict[str, Any]) -> dict[str, Any]:
    raw_ref = item.get("raw_ref")
    if raw_ref is not None:
        encoded = json.dumps(raw_ref, default=str)
        if len(encoded) > _MAX_RAW_REF_CHARS:
            raw_ref = {"truncated_preview": _truncate_str(encoded, _MAX_RAW_REF_CHARS)}
    return {
        "finding_id": item.get("finding_id"),
        "alert_id": item.get("alert_id"),
        "agent_id": item.get("agent_id"),
        "evidence_id": item.get("evidence_id"),
        "timestamp": item.get("timestamp"),
        "summary": _truncate_str(item.get("summary", ""), 300),
        "raw_ref": raw_ref,
    }


class CorrelationSearchToolContext:
    """Tracks retrieved records and enforces search bounds and access policy across tool calls."""

    def __init__(
        self,
        *,
        repository: FindingsRepository,
        search_service: HistoricalSearchService,
        anchor_time: datetime,
        new_finding_ids: set[str] | None = None,
        new_findings: list[NormalizedFinding] | None = None,
        max_tool_calls: int = 20,
    ) -> None:
        self.repository = repository
        self.search_service = search_service
        self.anchor_time = anchor_time
        self.new_findings_by_id: dict[str, NormalizedFinding] = {
            f.finding_id: f for f in (new_findings or [])
        }
        self.new_finding_ids = set(new_finding_ids or set()) | set(
            self.new_findings_by_id.keys()
        )
        self.retrieved_findings: dict[str, NormalizedFinding] = {}
        self.retrieved_incidents: dict[str, IncidentRecord] = {}
        self.tool_call_counts: dict[str, int] = {}
        self.max_tool_calls = max(1, max_tool_calls)

    @property
    def search_rounds_used(self) -> int:
        return len(self.search_service.search_history)

    def allowed_finding_ids(self) -> set[str]:
        incident_finding_ids = {
            fid
            for inc in self.retrieved_incidents.values()
            for fid in inc.finding_ids
        }
        return (
            set(self.retrieved_findings.keys())
            | self.new_finding_ids
            | incident_finding_ids
        )

    def allowed_incident_ids(self) -> set[str]:
        return set(self.retrieved_incidents.keys())

    def _record_tool_call(self, tool_name: str) -> str | None:
        total = sum(self.tool_call_counts.values())
        if total >= self.max_tool_calls:
            return json.dumps(
                {
                    "error": f"Tool call limit reached ({self.max_tool_calls}). Proceed to correlation reasoning with collected evidence."
                }
            )
        self.tool_call_counts[tool_name] = self.tool_call_counts.get(tool_name, 0) + 1
        return None

    def register_candidates(
        self,
        findings: list[NormalizedFinding],
        incidents: list[IncidentRecord],
    ) -> None:
        for f in findings:
            if f.finding_id not in self.new_finding_ids:
                self.retrieved_findings[f.finding_id] = f
        for inc in incidents:
            if inc.merged_into_incident_id is None:
                self.retrieved_incidents[inc.incident_id] = inc

    def build_tools(self) -> list[BaseTool]:
        ctx = self

        @tool
        async def search_previous_findings(
            entities: list[str] | None = None,
            limit: int = 20,
        ) -> str:
            """Search previous findings and incidents in the default lookback window. Returns candidate records only."""
            if err := ctx._record_tool_call("search_previous_findings"):
                return err
            if ctx.search_rounds_used >= ctx.search_service.config.max_search_rounds:
                return json.dumps(
                    {
                        "error": "Maximum historical search rounds reached. Return an explicit uncertain assessment if evidence remains insufficient."
                    }
                )
            bounded_limit = min(max(1, limit), ctx.search_service.config.search_limit)
            findings, incidents, record = await ctx.search_service.execute_previous_search(
                anchor_time=ctx.anchor_time,
                justification="Tool default-window candidate search",
                entities=entities,
                exclude_finding_ids=ctx.new_finding_ids,
                limit=bounded_limit,
            )
            if record is None:
                return json.dumps(
                    {
                        "note": "Duplicate or bounded search skipped; no new candidates returned.",
                        "candidate_findings": [],
                        "candidate_incidents": [],
                    }
                )
            ctx.register_candidates(findings, incidents)
            return _bound_json(
                {
                    "search_record": record.model_dump(mode="json"),
                    "window_start": record.window_start.isoformat(),
                    "window_end": record.window_end.isoformat(),
                    "candidate_findings": [
                        _compact_finding_summary(f) for f in findings
                    ],
                    "candidate_incidents": [
                        _compact_incident_summary(i) for i in incidents
                    ],
                }
            )

        @tool
        async def search_historical_findings(
            lookback_hours: float,
            justification: str,
            entities: list[str] | None = None,
        ) -> str:
            """Expand historical search up to the configured max lookback. Requires an evidence-based justification."""
            if err := ctx._record_tool_call("search_historical_findings"):
                return err
            if not justification or not justification.strip():
                return json.dumps(
                    {
                        "error": "A non-empty evidence-based justification is required to expand historical search."
                    }
                )
            if ctx.search_rounds_used >= ctx.search_service.config.max_search_rounds:
                return json.dumps(
                    {
                        "error": "Maximum historical search rounds reached. Return an explicit uncertain assessment if evidence remains insufficient."
                    }
                )
            requested_seconds = max(1, int(lookback_hours * 3600))
            findings, incidents, record = await ctx.search_service.execute_search(
                round_number=ctx.search_rounds_used,
                anchor_time=ctx.anchor_time,
                justification=justification.strip(),
                requested_lookback_seconds=requested_seconds,
                entities=entities,
                exclude_finding_ids=ctx.new_finding_ids,
            )
            if record is None:
                return json.dumps(
                    {
                        "note": "Duplicate or bounded search skipped; no new candidates returned.",
                        "candidate_findings": [],
                        "candidate_incidents": [],
                    }
                )
            ctx.register_candidates(findings, incidents)
            return _bound_json(
                {
                    "search_record": record.model_dump(mode="json"),
                    "candidate_findings": [
                        _compact_finding_summary(f) for f in findings
                    ],
                    "candidate_incidents": [
                        _compact_incident_summary(i) for i in incidents
                    ],
                }
            )

        @tool
        async def get_finding_details(finding_id: str) -> str:
            """Retrieve bounded details for an authorized candidate or current finding ID."""
            if err := ctx._record_tool_call("get_finding_details"):
                return err
            if finding_id not in ctx.allowed_finding_ids():
                return json.dumps(
                    {
                        "error": f"Finding {finding_id!r} is not in authorized candidate or current findings."
                    }
                )
            finding = ctx.new_findings_by_id.get(finding_id)
            if finding is None:
                finding = await ctx.repository.get_finding(finding_id)
            if finding is None:
                finding = ctx.retrieved_findings.get(finding_id)
            if finding is None:
                return json.dumps({"error": f"Finding {finding_id!r} not found."})
            if finding.finding_id not in ctx.new_finding_ids:
                ctx.retrieved_findings[finding.finding_id] = finding
            return _bound_json(_compact_finding_detail(finding))

        @tool
        async def get_evidence_details(
            finding_id: str | None = None,
            evidence_id: str | None = None,
        ) -> str:
            """Retrieve bounded evidence records associated with an authorized finding_id or evidence_id."""
            if err := ctx._record_tool_call("get_evidence_details"):
                return err
            if not finding_id and not evidence_id:
                return json.dumps(
                    {"error": "Specify at least one of finding_id or evidence_id."}
                )

            allowed_fids = ctx.allowed_finding_ids()
            if finding_id is not None and finding_id not in allowed_fids:
                return json.dumps(
                    {
                        "error": f"Finding {finding_id!r} is not in authorized candidate or current findings."
                    }
                )

            items = await ctx.repository.get_evidence_details(
                finding_id=finding_id, evidence_id=evidence_id
            )
            filtered: list[dict[str, Any]] = []
            seen_pairs: set[tuple[str | None, str | None]] = set()
            for item in items:
                item_fid = item.get("finding_id")
                item_eid = item.get("evidence_id")
                if item_fid not in allowed_fids:
                    continue
                if finding_id is not None and item_fid != finding_id:
                    continue
                if evidence_id is not None and item_eid != evidence_id:
                    continue
                pair = (item_fid, item_eid)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    filtered.append(_compact_evidence_item(item))

            # Include unpersisted new_findings evidence if applicable
            candidate_new = (
                [ctx.new_findings_by_id[finding_id]]
                if finding_id is not None and finding_id in ctx.new_findings_by_id
                else (
                    list(ctx.new_findings_by_id.values())
                    if finding_id is None
                    else []
                )
            )
            for nf in candidate_new:
                for ref in nf.evidence_refs:
                    if evidence_id is not None and ref.evidence_id != evidence_id:
                        continue
                    pair = (nf.finding_id, ref.evidence_id)
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        filtered.append(
                            _compact_evidence_item(
                                {
                                    "finding_id": nf.finding_id,
                                    "alert_id": nf.alert_id,
                                    "agent_id": ref.agent_id,
                                    "evidence_id": ref.evidence_id,
                                    "timestamp": ref.timestamp.isoformat()
                                    if ref.timestamp
                                    else None,
                                    "summary": ref.summary,
                                    "raw_ref": ref.raw_ref,
                                }
                            )
                        )

            if not filtered:
                return json.dumps(
                    {
                        "error": "No matching evidence found within authorized findings.",
                        "evidence": [],
                    }
                )
            return _bound_json({"evidence": filtered[:_MAX_EVIDENCE_ITEMS]})

        @tool
        async def get_incident_details(incident_id: str) -> str:
            """Retrieve bounded details for an authorized candidate incident."""
            if err := ctx._record_tool_call("get_incident_details"):
                return err
            if incident_id not in ctx.allowed_incident_ids():
                return json.dumps(
                    {
                        "error": f"Incident {incident_id!r} is not in authorized candidate incidents."
                    }
                )
            incident = await ctx.repository.get_incident(incident_id)
            if incident is None:
                return json.dumps({"error": f"Incident {incident_id!r} not found."})
            if incident.merged_into_incident_id is not None:
                return json.dumps(
                    {
                        "error": f"Incident {incident_id!r} has status MERGED and cannot be used as an active candidate."
                    }
                )
            ctx.retrieved_incidents[incident.incident_id] = incident
            return _bound_json(_compact_incident_detail(incident))

        return [
            search_previous_findings,
            search_historical_findings,
            get_finding_details,
            get_evidence_details,
            get_incident_details,
        ]
