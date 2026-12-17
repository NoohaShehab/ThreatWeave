import { useAlertsStore } from "../stores/alerts";

export function WorkerPool() {
  const stats = useAlertsStore((state) => state.stats);
  const active = stats?.active_workers ?? 0;
  const maxWorkers = Math.max(1, stats?.max_workers ?? 2);
  const queued = stats?.queued_jobs ?? 0;
  const activeIds = stats?.active_investigation_ids ?? [];

  return (
    <section className="soc-card p-4 md:p-5">
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-accent" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-white">Investigation workers</h2>
        </div>
        <span className="rounded-full border border-line bg-surface px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-ink-muted">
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
              className={`rounded-xl border p-3 transition-[border-color,background-color,box-shadow] duration-200 ${
                busy
                  ? "border-accent/45 bg-accent/10 shadow-[0_0_20px_-10px_rgba(32,201,232,0.4)]"
                  : "border-line bg-surface hover:border-line-strong"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ink">
                  Worker {index + 1}
                </span>
                <span
                  className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${
                    busy ? "text-accent" : "text-ink-muted"
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      busy
                        ? "soc-status-node bg-accent text-accent"
                        : "bg-ink-muted/40"
                    }`}
                    aria-hidden="true"
                  />
                  {busy ? "Active" : "Idle"}
                </span>
              </div>
              <p
                className={`mt-1.5 truncate text-xs ${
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
