import { useAlertsStore, type ActivityItem } from "../stores/alerts";

const toneClass: Record<ActivityItem["tone"], string> = {
  info: "text-accent",
  success: "text-sev-low",
  warning: "text-sev-medium",
  danger: "text-sev-critical",
  muted: "text-ink-muted",
};

function formatTime(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return "";
  }
  return parsed.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function ActivityFeed() {
  const activity = useAlertsStore((state) => state.activity);
  const rawActivity = useAlertsStore((state) => state.rawActivity);
  const toggleRawActivity = useAlertsStore((state) => state.toggleRawActivity);
  const clearActivity = useAlertsStore((state) => state.clearActivity);

  return (
    <section className="soc-card p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
          Live activity
        </h2>
        <div className="flex items-center gap-3">
          <label className="flex cursor-pointer select-none items-center gap-1.5 text-xs text-ink-muted">
            <input
              type="checkbox"
              checked={rawActivity}
              onChange={toggleRawActivity}
              className="rounded border-line bg-surface"
            />
            Show raw JSON
          </label>
          <button
            type="button"
            onClick={clearActivity}
            className="text-xs text-ink-muted hover:text-ink"
          >
            Clear
          </button>
        </div>
      </div>
      <div className="max-h-48 space-y-1.5 overflow-y-auto text-xs">
        {activity.length === 0 ? (
          <p className="text-ink-muted">Waiting for events…</p>
        ) : (
          activity.map((item) => (
            <div
              key={item.id}
              className="rounded-lg border border-line/80 bg-surface px-2.5 py-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className={toneClass[item.tone]}>{item.message}</span>
                <span className="shrink-0 font-mono text-[11px] text-ink-muted">
                  {formatTime(item.time)}
                </span>
              </div>
              {rawActivity && (
                <pre className="mt-1 whitespace-pre-wrap break-all font-mono text-[10px] text-ink-muted">
                  {JSON.stringify(item.payload)}
                </pre>
              )}
            </div>
          ))
        )}
      </div>
    </section>
  );
}
