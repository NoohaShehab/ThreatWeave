import { useAlertsStore, type ActivityItem } from "../stores/alerts";

const toneStyles: Record<ActivityItem["tone"], { text: string; dot: string }> = {
  info: { text: "text-accent", dot: "bg-accent" },
  success: { text: "text-sev-low", dot: "bg-sev-low" },
  warning: { text: "text-sev-medium", dot: "bg-sev-medium" },
  danger: { text: "text-sev-critical", dot: "bg-sev-critical" },
  muted: { text: "text-ink-muted", dot: "bg-ink-muted" },
};

function formatTime(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return "";
  }
  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(parsed);
}

export function ActivityFeed() {
  const activity = useAlertsStore((state) => state.activity);
  const rawActivity = useAlertsStore((state) => state.rawActivity);
  const toggleRawActivity = useAlertsStore((state) => state.toggleRawActivity);
  const clearActivity = useAlertsStore((state) => state.clearActivity);

  return (
    <section className="soc-card p-4 md:p-5">
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span
            className={`h-2 w-2 rounded-full bg-secondary text-secondary ${
              activity.length > 0 ? "soc-status-node" : ""
            }`}
            aria-hidden="true"
          />
          <h2 className="text-sm font-semibold text-white">Live activity</h2>
        </div>

        <div className="flex items-center gap-3">
          <label className="flex cursor-pointer select-none items-center gap-1.5 text-xs text-ink-muted hover:text-ink">
            <input
              type="checkbox"
              checked={rawActivity}
              onChange={toggleRawActivity}
              className="rounded border-line-strong bg-surface accent-accent"
            />
            Show raw JSON
          </label>
          <button
            type="button"
            onClick={clearActivity}
            className="rounded-md px-2 py-0.5 text-xs font-medium text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            Clear
          </button>
        </div>
      </div>

      <div
        className="max-h-48 space-y-1.5 overflow-y-auto pr-1 text-xs"
        aria-live="polite"
      >
        {activity.length === 0 ? (
          <div className="rounded-xl border border-dashed border-line bg-surface/60 px-3 py-6 text-center text-ink-muted">
            Waiting for live SSE events…
          </div>
        ) : (
          activity.map((item) => {
            const tone = toneStyles[item.tone];
            return (
              <div
                key={item.id}
                className="soc-panel-enter rounded-lg border border-line/80 bg-surface px-3 py-2 transition-[border-color,background-color] duration-150 hover:border-line-strong hover:bg-surface-elevated/90"
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2">
                    <span
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${tone.dot}`}
                      aria-hidden="true"
                    />
                    <span className={`truncate ${tone.text}`}>{item.message}</span>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] tabular-nums text-ink-muted">
                    {formatTime(item.time)}
                  </span>
                </div>
                {rawActivity && (
                  <pre className="mt-1.5 whitespace-pre-wrap break-all border-t border-line/70 pt-1.5 font-mono text-[10px] text-ink-muted">
                    {JSON.stringify(item.payload)}
                  </pre>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
