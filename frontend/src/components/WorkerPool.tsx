import { useAlertsStore } from "../stores/alerts";

export function WorkerPool() {
  const stats = useAlertsStore((state) => state.stats);
  const active = stats?.active_workers ?? 0;
  const maxWorkers = Math.max(1, stats?.max_workers ?? 2);
  const queued = stats?.queued_jobs ?? 0;
  const activeIds = stats?.active_investigation_ids ?? [];

  return (
    <section className="soc-card p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-ink">Investigation workers</h2>
        <span className="text-xs text-ink-muted">
          {active} of {maxWorkers} busy · {queued} waiting
        </span>
      </div>
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        {Array.from({ length: maxWorkers }).map((_, index) => {
          const investigationId = activeIds[index] ?? null;
          const busy = Boolean(investigationId);
          return (
            <div
              key={index}
              className={`rounded-lg border p-3 ${
                busy
                  ? "border-accent/40 bg-accent/10"
                  : "border-line bg-surface"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-ink">
                  Worker {index + 1}
                </span>
                <span
                  className={`h-2 w-2 rounded-full ${
                    busy ? "animate-pulse bg-accent" : "bg-ink-muted/40"
                  }`}
                />
              </div>
              <p
                className={`mt-1 truncate text-xs ${
                  busy ? "font-mono text-accent" : "text-ink-muted"
                }`}
              >
                {busy ? `Working on ${investigationId}` : "Ready & waiting"}
              </p>
            </div>
          );
        })}
      </div>
    </section>
  );
}
