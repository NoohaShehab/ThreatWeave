import type { IncidentDetail } from "../../types/api";
import { formatAgentLabel } from "../../utils/socLabels";

interface IncidentAssessmentGridProps {
  detail: IncidentDetail;
}

export function IncidentAssessmentGrid({ detail }: IncidentAssessmentGridProps) {
  const formattedAgents =
    detail.agent_sources.length > 0
      ? detail.agent_sources.map((a) => formatAgentLabel(a)).join(", ")
      : "—";

  return (
    <section className="soc-card space-y-4 p-5" aria-label="Incident overview and assessment">
      <div>
        <h2 className="text-sm font-semibold text-white">
          Executive Summary &amp; Assessment
        </h2>
        <p className="mt-2 whitespace-pre-wrap text-sm leading-relaxed text-ink">
          {detail.summary || "No summary recorded."}
        </p>
      </div>

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
          <dt className="text-[11px] font-medium text-ink-muted">
            Correlated Alerts
          </dt>
          <dd className="mt-1 text-lg font-semibold tabular-nums text-white">
            {detail.linked_alerts_count}
          </dd>
        </div>
        <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
          <dt className="text-[11px] font-medium text-ink-muted">
            Linked Investigations
          </dt>
          <dd className="mt-1 text-lg font-semibold tabular-nums text-white">
            {detail.linked_investigations_count}
          </dd>
        </div>
        <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
          <dt className="text-[11px] font-medium text-ink-muted">
            Contributing Agents
          </dt>
          <dd className="mt-1 text-xs font-medium leading-relaxed text-ink">
            {formattedAgents}
          </dd>
        </div>
        <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
          <dt className="text-[11px] font-medium text-ink-muted">
            Confidence Rationale
          </dt>
          <dd className="mt-1 text-xs leading-relaxed text-ink">
            {detail.confidence_rationale || "—"}
          </dd>
        </div>
      </dl>

      {(detail.impact_assessment || detail.cross_agent_analysis) && (
        <div className="grid gap-3 md:grid-cols-2">
          {detail.impact_assessment && (
            <div className="rounded-xl border border-line bg-surface px-4 py-3">
              <p className="text-[11px] font-semibold uppercase tracking-wide text-ink-muted">
                Impact Assessment
              </p>
              <p className="mt-1.5 text-sm leading-relaxed text-ink">
                {detail.impact_assessment}
              </p>
            </div>
          )}
          {detail.cross_agent_analysis && (
            <div className="rounded-xl border border-line bg-surface px-4 py-3">
              <p className="text-[11px] font-semibold uppercase tracking-wide text-ink-muted">
                Cross-Agent Correlation
              </p>
              <p className="mt-1.5 text-sm leading-relaxed text-ink">
                {detail.cross_agent_analysis}
              </p>
            </div>
          )}
        </div>
      )}

      {(detail.confirmed_facts.length > 0 ||
        detail.missing_information.length > 0 ||
        detail.hypotheses.length > 0 ||
        detail.unconfirmed_impact.length > 0) && (
        <div className="grid gap-3 md:grid-cols-2">
          {detail.confirmed_facts.length > 0 && (
            <div className="rounded-xl border border-sev-low/25 bg-sev-low/5 px-4 py-3">
              <p className="text-xs font-semibold text-sev-low">
                Confirmed Facts ({detail.confirmed_facts.length})
              </p>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs leading-relaxed text-ink">
                {detail.confirmed_facts.map((fact, idx) => (
                  <li key={idx}>{fact}</li>
                ))}
              </ul>
            </div>
          )}

          {(detail.missing_information.length > 0 || detail.unconfirmed_impact.length > 0) && (
            <div className="rounded-xl border border-sev-medium/25 bg-sev-medium/5 px-4 py-3">
              <p className="text-xs font-semibold text-sev-medium">
                Telemetry Gaps &amp; Unconfirmed Impact
              </p>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs leading-relaxed text-ink-muted">
                {detail.missing_information.map((item, idx) => (
                  <li key={`m-${idx}`}>{item}</li>
                ))}
                {detail.unconfirmed_impact.map((item, idx) => (
                  <li key={`u-${idx}`}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {detail.hypotheses.length > 0 && (
            <div className="rounded-xl border border-line bg-surface px-4 py-3 md:col-span-2">
              <p className="text-xs font-semibold text-white">
                Analyst Hypotheses ({detail.hypotheses.length})
              </p>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs leading-relaxed text-ink-muted">
                {detail.hypotheses.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
