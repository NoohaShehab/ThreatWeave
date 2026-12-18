import {
  formatAgentLabel,
  formatConfidence,
  isRecord,
  pickText,
} from "../../utils/socLabels";

interface AgentCoverageStripProps {
  results: Record<string, unknown>[];
  outcomes: unknown[];
}

interface AgentActivityItem {
  key: string;
  agentLabel: string;
  status: string;
  confidence: number | null;
  durationMs: number | null;
  note: string | null;
}

const statusBadgeStyle: Record<string, string> = {
  completed: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  failed: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  timed_out: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  skipped: "border-line-strong bg-surface-raised text-ink-muted",
  inconclusive: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
};

export function AgentCoverageStrip({
  results,
  outcomes,
}: AgentCoverageStripProps) {
  const byAgent = new Map<string, AgentActivityItem>();

  for (const raw of outcomes) {
    if (!isRecord(raw)) continue;
    const rawId = pickText(raw.agent_id) ?? pickText(raw.agent_key) ?? "agent";
    const key = rawId.toLowerCase();
    const status = (pickText(raw.execution_status) ?? "recorded").toLowerCase();
    const durationMs = typeof raw.duration_ms === "number" ? raw.duration_ms : null;
    const note = pickText(raw.error_message) ?? pickText(raw.reason);
    byAgent.set(key, {
      key,
      agentLabel: formatAgentLabel(rawId),
      status,
      confidence: null,
      durationMs,
      note,
    });
  }

  for (const res of results) {
    const rawId = pickText(res.agent_id) ?? "agent";
    const key = rawId.toLowerCase();
    const existing = byAgent.get(key);
    const status = (pickText(res.status) ?? existing?.status ?? "recorded").toLowerCase();
    const confidence = typeof res.confidence === "number" ? res.confidence : null;
    const details = isRecord(res.details) ? res.details : {};
    const aiInv = isRecord(details.ai_investigation) ? details.ai_investigation : {};
    const limitations = Array.isArray(aiInv.limitations)
      ? aiInv.limitations.filter((l): l is string => typeof l === "string" && l.trim().length > 0)
      : [];
    const note = limitations[0] ?? existing?.note ?? null;

    byAgent.set(key, {
      key,
      agentLabel: formatAgentLabel(rawId),
      status,
      confidence,
      durationMs: existing?.durationMs ?? null,
      note,
    });
  }

  const items = Array.from(byAgent.values());
  if (items.length === 0) return null;

  return (
    <section className="soc-card p-5" aria-label="Agent coverage and activity">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-white">
            Agent Coverage &amp; Activity ({items.length})
          </h2>
          <p className="mt-0.5 text-xs text-ink-muted">
            Execution status and recorded limitations per specialist agent.
          </p>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-3">
        {items.map((item) => (
          <div
            key={item.key}
            className="rounded-xl border border-line bg-surface p-3.5 text-xs"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-white">{item.agentLabel}</span>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-medium capitalize ${
                  statusBadgeStyle[item.status] ??
                  "border-line-strong bg-surface-raised text-ink-muted"
                }`}
              >
                {item.status.replace(/_/g, " ")}
              </span>
            </div>

            <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] tabular-nums text-ink-muted">
              <span>Confidence: {formatConfidence(item.confidence)}</span>
              {item.durationMs !== null && (
                <span>Duration: {(item.durationMs / 1000).toFixed(1)}s</span>
              )}
            </div>

            {item.note && (
              <p className="mt-2 line-clamp-3 text-[11px] leading-relaxed text-ink-muted">
                {item.note}
              </p>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
