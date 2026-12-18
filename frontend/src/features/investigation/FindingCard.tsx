import {
  TechnicalDetailsDrawer,
  type ExpandControlProps,
} from "../../components/TechnicalDetailsDrawer";
import {
  formatAgentLabel,
  formatConfidence,
  isRecord,
  pickText,
} from "../../utils/socLabels";

interface FindingCardProps extends ExpandControlProps {
  finding: unknown;
  index: number;
}

export function FindingCard({
  finding,
  index,
  expandEpoch,
  expandAllTarget,
}: FindingCardProps) {
  if (typeof finding === "string") {
    return (
      <article className="rounded-xl border border-line bg-surface px-4 py-3">
        <div className="flex items-start gap-2.5">
          <span className="mt-0.5 rounded-full border border-accent/35 bg-accent/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-accent">
            #{index + 1}
          </span>
          <p className="text-sm leading-relaxed text-ink">{finding}</p>
        </div>
      </article>
    );
  }

  if (!isRecord(finding)) {
    return (
      <article className="rounded-xl border border-line bg-surface px-4 py-3">
        <p className="text-sm text-ink">{String(finding)}</p>
      </article>
    );
  }

  const agentRaw = pickText(finding.agent_id) ?? pickText(finding.agent_source);
  const title =
    pickText(finding.title) ??
    pickText(finding.summary) ??
    pickText(finding.description) ??
    pickText(finding.finding) ??
    pickText(finding.message) ??
    `Recorded finding #${index + 1}`;
  const detailText =
    pickText(finding.details) ??
    pickText(finding.rationale) ??
    pickText(finding.reasoning) ??
    (title !== pickText(finding.description) ? pickText(finding.description) : null);
  const confidence = typeof finding.confidence === "number" ? finding.confidence : null;
  const severity = pickText(finding.severity);
  const status = pickText(finding.status);

  return (
    <article className="rounded-xl border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-full border border-accent/35 bg-accent/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-accent">
            #{index + 1}
          </span>
          {agentRaw && (
            <span className="text-xs font-semibold text-white">
              {formatAgentLabel(agentRaw)}
            </span>
          )}
          {severity && (
            <span className="rounded-md border border-line-strong bg-surface-raised px-2 py-0.5 text-[10px] font-medium uppercase text-ink-muted">
              {severity}
            </span>
          )}
          {status && (
            <span className="text-[11px] capitalize text-ink-muted">
              · {status.toLowerCase()}
            </span>
          )}
        </div>
        {confidence !== null && (
          <span className="text-[11px] font-medium tabular-nums text-accent">
            Confidence {formatConfidence(confidence)}
          </span>
        )}
      </div>

      <p className="mt-2 text-sm leading-relaxed text-ink">{title}</p>
      {detailText && (
        <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
          {detailText}
        </p>
      )}

      <TechnicalDetailsDrawer
        className="mt-3"
        title="View Technical Details"
        expandEpoch={expandEpoch}
        expandAllTarget={expandAllTarget}
      >
        <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
          {JSON.stringify(finding, null, 2)}
        </pre>
      </TechnicalDetailsDrawer>
    </article>
  );
}
