import {
  TechnicalDetailsDrawer,
  type ExpandControlProps,
} from "../../components/TechnicalDetailsDrawer";
import {
  formatAgentLabel,
  formatShortTimestamp,
  pickText,
} from "../../utils/socLabels";

interface IncidentTimelineChainProps extends ExpandControlProps {
  attackChain: Array<Record<string, unknown>>;
  timeline: Array<Record<string, unknown>>;
}

export function IncidentTimelineChain({
  attackChain,
  timeline,
  expandEpoch,
  expandAllTarget,
}: IncidentTimelineChainProps) {
  if (attackChain.length === 0 && timeline.length === 0) {
    return null;
  }

  return (
    <section className="grid grid-cols-1 gap-4 lg:grid-cols-2" aria-label="Attack chain and timeline">
      {/* Attack Chain */}
      <div className="soc-card p-5">
        <h2 className="mb-3.5 text-sm font-semibold text-white">
          Attack Chain ({attackChain.length})
        </h2>
        {attackChain.length === 0 ? (
          <p className="text-sm text-ink-muted">No attack chain steps recorded.</p>
        ) : (
          <ol className="space-y-3">
            {attackChain.map((step, idx) => {
              const agentRaw = pickText(step.agent_source) ?? pickText(step.agent_id);
              const desc =
                pickText(step.description) ??
                pickText(step.summary) ??
                "Correlated attack step recorded.";
              const order = step.order ?? idx + 1;

              return (
                <li
                  key={idx}
                  className="rounded-xl border border-line bg-surface px-4 py-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">
                      Step {String(order)}
                      {agentRaw ? ` · ${formatAgentLabel(agentRaw)}` : ""}
                    </span>
                    {pickText(step.tactic) && (
                      <span className="rounded-md border border-sev-high/35 bg-sev-high/10 px-2 py-0.5 text-[10px] font-medium text-sev-high">
                        {pickText(step.tactic)}
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 leading-relaxed text-ink-muted">{desc}</p>
                  <TechnicalDetailsDrawer
                    className="mt-2.5"
                    title="View Technical Details"
                    expandEpoch={expandEpoch}
                    expandAllTarget={expandAllTarget}
                  >
                    <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
                      {JSON.stringify(step, null, 2)}
                    </pre>
                  </TechnicalDetailsDrawer>
                </li>
              );
            })}
          </ol>
        )}
      </div>

      {/* Incident Timeline */}
      <div className="soc-card p-5">
        <h2 className="mb-3.5 text-sm font-semibold text-white">
          Incident Timeline ({timeline.length})
        </h2>
        {timeline.length === 0 ? (
          <p className="text-sm text-ink-muted">No timeline entries recorded.</p>
        ) : (
          <ol className="relative space-y-3 border-l border-line pl-4">
            {timeline.map((entry, idx) => {
              const ts = pickText(entry.event_time) ?? pickText(entry.ingestion_time);
              const agentRaw = pickText(entry.agent_id);
              const desc =
                pickText(entry.description) ??
                "Timeline event recorded.";

              return (
                <li key={idx} className="relative">
                  <span
                    className="absolute -left-[21px] top-2 h-2.5 w-2.5 rounded-full border border-accent bg-surface"
                    aria-hidden="true"
                  />
                  <div className="rounded-xl border border-line bg-surface px-3.5 py-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-white">
                        {agentRaw ? formatAgentLabel(agentRaw) : "Correlation Event"}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-accent">
                        {ts ? formatShortTimestamp(ts) : "—"}
                      </span>
                    </div>
                    <p className="mt-1 leading-relaxed text-ink">{desc}</p>
                    <TechnicalDetailsDrawer
                      className="mt-2.5"
                      title="View Technical Details"
                      expandEpoch={expandEpoch}
                      expandAllTarget={expandAllTarget}
                    >
                      <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
                        {JSON.stringify(entry, null, 2)}
                      </pre>
                    </TechnicalDetailsDrawer>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </section>
  );
}
