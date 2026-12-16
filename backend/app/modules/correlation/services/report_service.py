"""Complete 11-section Markdown incident report generation and atomic file writer."""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from uuid import uuid4

from app.modules.correlation.repositories.base import FindingsRepository
from app.modules.correlation.schemas.findings import NormalizedFinding
from app.modules.correlation.schemas.incidents import IncidentRecord, ReportMetadata

BACKEND_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_REPORTS_DIR = BACKEND_ROOT / "reports" / "incidents"


def resolve_reports_dir(reports_dir: str | Path | None = None) -> Path:
    configured = reports_dir or os.getenv("CORRELATION_REPORTS_DIR")
    return Path(configured) if configured else DEFAULT_REPORTS_DIR


def _fmt_dt(dt: datetime | None) -> str:
    if dt is None:
        return "Unknown / Missing"
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_incident_markdown(
    incident: IncidentRecord,
    findings: list[NormalizedFinding],
    *,
    generated_at: datetime | None = None,
) -> str:
    """Render a complete, SOC-readable 11-section Markdown report for an incident."""
    gen_ts = generated_at or datetime.now(timezone.utc)
    lines: list[str] = [
        f"# Incident Report — {incident.incident_id}",
        "",
        f"**Title:** {incident.title}",
        "",
        "## 1. Executive Summary",
        f"- **What Happened:** {incident.summary}",
        f"- **Severity:** `{incident.severity}` | **Confidence:** `{incident.confidence:.2f}`",
    ]
    if incident.confidence_rationale:
        lines.append(f"- **Assessment Rationale:** {incident.confidence_rationale}")
    if incident.confirmed_facts:
        lines.append("- **Confirmed Facts:**")
        for fact in incident.confirmed_facts:
            lines.append(f"  - {fact}")
    if incident.hypotheses:
        lines.append("- **Unconfirmed Hypotheses:**")
        for hyp in incident.hypotheses:
            lines.append(f"  - {hyp}")

    lines.extend(
        [
            "",
            "## 2. Incident Metadata",
            f"- **Incident ID:** `{incident.incident_id}`",
            f"- **Related Alert IDs:** {', '.join(f'`{a}`' for a in incident.alert_ids) or 'None'}",
            f"- **Related Finding IDs:** {', '.join(f'`{f}`' for f in incident.finding_ids) or 'None'}",
            f"- **First Observed Time:** `{_fmt_dt(incident.first_observed_time)}`",
            f"- **Last Observed Time:** `{_fmt_dt(incident.last_observed_time)}`",
            f"- **Report Generated / Updated:** `{_fmt_dt(gen_ts)}`",
            f"- **Severity:** `{incident.severity}`",
            f"- **Confidence:** `{incident.confidence:.2f}`",
        ]
    )
    if getattr(incident, "merged_into_incident_id", None):
        lines.append(
            f"- **Merged Into Canonical Incident:** `{incident.merged_into_incident_id}`"
        )
    if getattr(incident, "merged_source_incident_ids", None):
        lines.append(
            f"- **Merged Source Incidents:** {', '.join(f'`{sid}`' for sid in incident.merged_source_incident_ids)}"
        )

    lines.extend(["", "## 3. Detection and Investigation Overview"])
    if findings:
        agents_list = ", ".join(sorted({f.agent_id for f in findings}))
        lines.append(f"- **Investigating Agents:** {agents_list}")
        for f in findings:
            lines.append(
                f"- **Finding `{f.finding_id}`** (Alert `{f.alert_id}`, Agent `{f.agent_id}`, "
                f"Status `{f.result_status}`, Orchestrator `{f.orchestrator_status}`, Confidence `{f.confidence:.2f}`):"
            )
            if f.findings:
                for item in f.findings:
                    lines.append(f"  - {item}")
            else:
                lines.append("  - No positive findings reported by this agent.")
            if f.limitations:
                for lim in f.limitations:
                    lines.append(f"  - *Limitation:* {lim}")
    else:
        lines.append("- No detailed finding records available.")

    lines.extend(["", "## 4. Attack Timeline"])
    if incident.timeline:
        for entry in incident.timeline:
            uncertain_tag = " *(ordering uncertain)*" if entry.ordering_uncertain else ""
            ev_refs = ", ".join(f"`{e}`" for e in entry.evidence_refs) or "None"
            lines.append(
                f"- **Event Time:** `{_fmt_dt(entry.event_time)}` | "
                f"**Ingestion Time:** `{_fmt_dt(entry.ingestion_time)}`{uncertain_tag} — "
                f"[{entry.agent_id} / `{entry.finding_id}` / `{entry.alert_id}`] "
                f"{entry.description} *(Evidence: {ev_refs})*"
            )
    else:
        lines.append("- Timeline unavailable due to missing telemetry.")

    lines.extend(["", "## 5. Attack Chain"])
    if incident.attack_chain:
        for step in sorted(incident.attack_chain, key=lambda s: s.order):
            kind = "Inferred" if step.is_inferred else "Observed"
            ts_str = _fmt_dt(step.timestamp)
            if step.timestamp_uncertain:
                ts_str += " (uncertain)"
            ev_refs = ", ".join(f"`{e}`" for e in step.evidence_refs) or "None"
            lines.append(
                f"{step.order}. **[{kind}] `{step.step_id}`** (`{ts_str}`, Agent: `{step.agent_source}`, Confidence: `{step.confidence:.2f}`): "
                f"{step.description} *(Findings: {', '.join(step.finding_ids) or 'None'}; Evidence: {ev_refs})*"
            )
            if step.uncertainty_note:
                lines.append(f"   - *Uncertainty:* {step.uncertainty_note}")
            if step.next_step_relationship:
                lines.append(f"   - *Link to next step:* {step.next_step_relationship}")
    else:
        lines.append("- No multi-step attack chain established from current evidence.")

    lines.extend(["", "## 6. Evidence and Findings"])
    if incident.cross_agent_analysis:
        lines.append(f"- **Cross-Agent Synthesis:** {incident.cross_agent_analysis}")
    for f in findings:
        ev_ids = ", ".join(f"`{ref.evidence_id}`" for ref in f.evidence_refs) or "None"
        lines.append(
            f"- **Finding `{f.finding_id}` (`{f.agent_id}`):** Evidence Refs: {ev_ids}"
        )
        for ref in f.evidence_refs[:15]:
            lines.append(f"  - `{ref.evidence_id}` ({_fmt_dt(ref.timestamp)}): {ref.summary}")
        if f.missing_evidence:
            lines.append(f"  - *Missing Evidence:* {'; '.join(f.missing_evidence)}")
        if f.clock_skew_note:
            lines.append(f"  - *Timing Note:* {f.clock_skew_note}")

    lines.extend(["", "## 7. Correlation Analysis"])
    if incident.historical_context_used:
        lines.append(f"- **Historical Context Used:** {incident.historical_context_used}")
    if incident.relationship_assessments:
        for rel in incident.relationship_assessments:
            sup = ", ".join(f"`{e}`" for e in rel.supporting_evidence) or "None"
            con = ", ".join(f"`{e}`" for e in rel.contradicting_evidence) or "None"
            lines.append(
                f"- **Relationship `{rel.relationship_id}`:** `{rel.source_finding_id}` → "
                f"`{rel.target_finding_id or rel.target_incident_id or 'standalone'}` "
                f"[`{rel.status}` / `{rel.relationship_type}`, confidence `{rel.confidence:.2f}`]: "
                f"{rel.reasoning} (Supporting: {sup}; Contradicting: {con})"
            )
    else:
        lines.append("- Standalone incident; no prior correlated findings merged.")
    if incident.rejected_candidates:
        lines.append("- **Rejected Candidate Groupings:**")
        for rej in incident.rejected_candidates:
            lines.append(f"  - {rej}")
    if incident.uncertain_relationships:
        lines.append("- **Uncertain Candidate Relationships (Not Merged):**")
        for unc in incident.uncertain_relationships:
            lines.append(
                f"  - `{unc.finding_id}` ↔ `{unc.candidate_incident_id or unc.candidate_finding_id}`: "
                f"{unc.reason_for_uncertainty} (Needed: {'; '.join(unc.needed_evidence) or 'additional telemetry'})"
            )

    lines.extend(["", "## 8. Impact Assessment"])
    lines.append(
        f"- **Observed / Potential Impact:** {incident.impact_assessment or 'No confirmed impact established from available evidence.'}"
    )
    if incident.unconfirmed_impact:
        lines.append("- **Unconfirmed Outcomes (Not Proven):**")
        for item in incident.unconfirmed_impact:
            lines.append(f"  - {item}")

    lines.extend(["", "## 9. Recommended Actions"])
    if incident.recommended_actions:
        lines.append(
            "> **SOC Approval Notice:** Recommended actions are proposals only and await explicit SOC Analyst approval before any Action Agent execution."
        )
        lines.append("")
        for act in incident.recommended_actions:
            sup = ", ".join(f"`{e}`" for e in act.supporting_evidence) or "None"
            lines.append(
                f"- **`{act.action_id}` — {act.name} (`{act.action_type}`)**"
            )
            lines.append(f"  - **Approval Status:** `{act.approval_status}`")
            lines.append(f"  - **Target:** `{act.target}` | **Confidence:** `{act.confidence:.2f}`")
            lines.append(f"  - **Description:** {act.description}")
            lines.append(f"  - **Rationale:** {act.reason} (Evidence: {sup})")
            if act.expected_benefit:
                lines.append(f"  - **Expected Benefit:** {act.expected_benefit}")
            if act.risks:
                lines.append(f"  - **Risks / Side Effects:** {'; '.join(act.risks)}")
            if act.prerequisites:
                lines.append(f"  - **Prerequisites:** {'; '.join(act.prerequisites)}")
    else:
        lines.append("- No actions recommended; continue standard monitoring.")

    lines.extend(["", "## 10. Missing Information and Next Steps"])
    if incident.missing_information:
        for item in incident.missing_information:
            lines.append(f"- {item}")
    else:
        lines.append("- No critical telemetry gaps flagged at this time.")

    lines.extend(
        [
            "",
            "## 11. Conclusion",
            f"{incident.summary} Confirmed findings are separated from unverified hypotheses above; "
            "all response actions remain pending explicit SOC Analyst authorization.",
            "",
        ]
    )
    return "\n".join(lines)


class IncidentReportService:
    """Generates and persists Markdown incident reports without losing incident state on I/O error."""

    def __init__(
        self,
        repository: FindingsRepository,
        reports_dir: str | Path | None = None,
    ) -> None:
        self.repository = repository
        self.reports_dir = resolve_reports_dir(reports_dir)

    async def generate_and_save_report(
        self,
        incident: IncidentRecord,
        findings: list[NormalizedFinding] | None = None,
    ) -> tuple[IncidentRecord, list[str]]:
        warnings: list[str] = []
        by_id: dict[str, NormalizedFinding] = {
            f.finding_id: f for f in (findings or [])
        }
        resolved_findings: list[NormalizedFinding] = []
        seen_fids: set[str] = set()
        for fid in incident.finding_ids:
            if fid in seen_fids:
                continue
            seen_fids.add(fid)
            found = await self.repository.get_finding(fid) or by_id.get(fid)
            if found is not None:
                resolved_findings.append(found)
        for fid, extra in by_id.items():
            if fid not in seen_fids:
                seen_fids.add(fid)
                resolved_findings.append(extra)

        now = datetime.now(timezone.utc)
        target_path = self.reports_dir / f"{incident.incident_id}.md"
        markdown = render_incident_markdown(
            incident, resolved_findings, generated_at=now
        )

        tmp_path = target_path.with_suffix(f".md.{uuid4().hex[:8]}.tmp")
        try:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
            tmp_path.write_text(markdown, encoding="utf-8")
            os.replace(tmp_path, target_path)
            metadata = ReportMetadata(
                format="markdown",
                path=str(target_path),
                status="GENERATED",
                generated_at=now,
                error_message=None,
                content=markdown,
            )
        except OSError as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            msg = f"Failed to write Markdown report {target_path}: {exc}"
            warnings.append(msg)
            metadata = ReportMetadata(
                format="markdown",
                path=str(target_path),
                status="FAILED",
                generated_at=now,
                error_message=msg,
            )

        try:
            updated_inc = await self.repository.update_incident_report_metadata(
                incident.incident_id, metadata
            )
            return updated_inc, warnings
        except Exception as exc:  # noqa: BLE001
            # The Markdown file (and its content) remain intact, but durable
            # report metadata was NOT persisted: never claim GENERATED.
            # Marking FAILED lets the graph report PARTIAL accurately.
            msg = (
                f"Report metadata persistence failed for {incident.incident_id}: "
                f"{type(exc).__name__}: {exc}"
            )
            warnings.append(msg)
            failed_metadata = metadata.model_copy(
                update={"status": "FAILED", "error_message": msg}
            )
            inc_data = incident.model_dump()
            inc_data["report"] = failed_metadata.model_dump()
            return IncidentRecord.model_validate(inc_data), warnings
