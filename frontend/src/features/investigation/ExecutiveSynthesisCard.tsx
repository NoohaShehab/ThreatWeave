import {
  formatAgentLabel,
  formatConfidence,
  isRecord,
  pickText,
} from "../../utils/socLabels";

interface ExecutiveSynthesisCardProps {
  investigationId: string;
  alertId: string;
  status: string;
  confidence: number | null;
  results: Record<string, unknown>[];
  findingsCount: number;
  evidenceCount: number;
}

interface AgentNarrative {
  agentLabel: string;
  statusLabel: string;
  confidence: number | null;
  narrative: string;
}

const TRIVIAL_SUMMARIES = new Set([
  "inconclusive",
  "completed",
  "failed",
  "skipped",
  "partial",
  "unknown",
  "none",
]);

function extractFallbackFinding(res: Record<string, unknown>): string | null {
  if (!Array.isArray(res.findings) || res.findings.length === 0) return null;
  const first = res.findings[0];
  if (typeof first === "string" && first.trim()) return first.trim();
  if (isRecord(first)) {
    return (
      pickText(first.summary) ??
      pickText(first.description) ??
      pickText(first.title) ??
      null
    );
  }
  return null;
}

function extractAgentNarratives(results: Record<string, unknown>[]): AgentNarrative[] {
  const items: AgentNarrative[] = [];
  for (const res of results) {
    const details = isRecord(res.details) ? res.details : {};
    const aiInv = isRecord(details.ai_investigation) ? details.ai_investigation : {};
    const correction = isRecord(details.assessment_correction)
      ? details.assessment_correction
      : {};

    const rawNarrative =
      pickText(aiInv.summary) ??
      pickText(correction.verified_assessment) ??
      pickText(details.assessment) ??
      pickText(details.llm_assessment) ??
      pickText(res.summary);

    const narrative =
      rawNarrative && !TRIVIAL_SUMMARIES.has(rawNarrative.toLowerCase())
        ? rawNarrative
        : extractFallbackFinding(res);

    if (!narrative) continue;

    const agentId = pickText(res.agent_id) ?? "Agent";
    const statusRaw = pickText(res.status) ?? "recorded";
    const conf = typeof res.confidence === "number" ? res.confidence : null;
    items.push({
      agentLabel: formatAgentLabel(agentId),
      statusLabel: statusRaw.toLowerCase(),
      confidence: conf,
      narrative,
    });
  }
  return items;
}

export function ExecutiveSynthesisCard({
  investigationId,
  alertId,
  status,
  confidence,
  results,
  findingsCount,
  evidenceCount,
}: ExecutiveSynthesisCardProps) {
  const narratives = extractAgentNarratives(results);

  return (
    <section className="soc-card border-accent/35 bg-surface-raised/30 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-white">Executive Synthesis</h2>
          <p className="mt-0.5 text-xs text-ink-muted">
            Direct aggregation of recorded specialist agent summaries.
          </p>
        </div>
        <span className="rounded-full border border-line-strong bg-surface px-2.5 py-0.5 text-[11px] tabular-nums text-ink-muted">
          {findingsCount} finding{findingsCount === 1 ? "" : "s"} · {evidenceCount} evidence item
          {evidenceCount === 1 ? "" : "s"}
        </span>
      </div>

      {narratives.length === 0 ? (
        <p className="mt-3 text-sm leading-relaxed text-ink">
          Investigation <span className="font-mono text-accent">{investigationId}</span> for alert{" "}
          <span className="font-mono text-ink">{alertId}</span> finished with status{" "}
          <span className="font-medium text-white">{status}</span> (confidence:{" "}
          {formatConfidence(confidence)}), recording {findingsCount} finding(s) and{" "}
          {evidenceCount} evidence item(s). No narrative summary was emitted by the agents.
        </p>
      ) : (
        <div className="mt-3 space-y-2.5">
          {narratives.map((item, idx) => (
            <div
              key={idx}
              className="rounded-xl border border-line/80 bg-surface/80 px-4 py-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-accent">
                  {item.agentLabel}
                </span>
                <div className="flex items-center gap-2 text-[11px] text-ink-muted">
                  <span className="capitalize">{item.statusLabel}</span>
                  {item.confidence !== null && (
                    <span className="tabular-nums text-ink">
                      · Confidence {formatConfidence(item.confidence)}
                    </span>
                  )}
                </div>
              </div>
              <p className="mt-1.5 text-sm leading-relaxed text-ink">
                {item.narrative}
              </p>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
