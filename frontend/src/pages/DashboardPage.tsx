import { useEffect } from "react";
import { Link } from "react-router-dom";

import { ActivityFeed } from "../components/ActivityFeed";
import { KpiCard } from "../components/KpiCard";
import { SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge } from "../components/StatusBadge";
import { WorkerPool } from "../components/WorkerPool";
import { useAlertsStore } from "../stores/alerts";

const terminal = new Set(["completed", "partial", "failed"]);

function formatTimestamp(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function DashboardPage() {
  const rows = useAlertsStore((state) => state.rows);
  const totals = useAlertsStore((state) => state.totals);
  const page = useAlertsStore((state) => state.page);
  const totalPages = useAlertsStore((state) => state.totalPages);
  const totalItems = useAlertsStore((state) => state.totalItems);
  const loading = useAlertsStore((state) => state.loading);
  const error = useAlertsStore((state) => state.error);
  const fetchPage = useAlertsStore((state) => state.fetchPage);
  const fetchStats = useAlertsStore((state) => state.fetchStats);

  useEffect(() => {
    void fetchPage(1);
  }, [fetchPage]);

  useEffect(() => {
    void fetchStats();
  }, [fetchStats]);

  const isEmpty = rows.length === 0 && !loading && !error;

  return (
    <div className="mx-auto w-full max-w-6xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-ink">Alert queue</h1>
          <p className="mt-1 text-sm text-ink-muted">
            Live detection stream with deduplicated alerts and investigation
            status.
          </p>
        </div>
        <button
          type="button"
          className="soc-button soc-button-ghost"
          onClick={() => void fetchPage(page)}
          disabled={loading}
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      <section className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <KpiCard
          label="Total alerts"
          value={totals?.alerts ?? 0}
          hint="All history"
        />
        <KpiCard
          label="Duplicates collapsed"
          value={totals?.duplicates_collapsed ?? 0}
          hint="All history"
          accent="warning"
        />
        <KpiCard
          label="In progress"
          value={totals?.in_progress ?? 0}
          hint="All history"
        />
        <KpiCard
          label="Completed"
          value={totals?.completed ?? 0}
          hint="All history"
          accent="success"
        />
        <KpiCard
          label="Failed"
          value={totals?.failed ?? 0}
          hint="All history"
          accent="critical"
        />
      </section>

      <section className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <WorkerPool />
        <ActivityFeed />
      </section>

      {error && (
        <div
          role="alert"
          className="soc-card border-sev-critical/40 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
        >
          {error}
        </div>
      )}

      <section className="soc-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold text-ink">Alerts</h2>
          <p className="text-xs text-ink-muted">
            {totalItems > 0
              ? `Page ${page} of ${Math.max(totalPages, 1)} · ${totalItems} total`
              : "No alerts yet"}
          </p>
        </div>

        {loading && rows.length === 0 ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 6 }).map((_, index) => (
              <div
                key={index}
                className="h-11 animate-pulse rounded-lg bg-surface-raised/70"
              />
            ))}
          </div>
        ) : isEmpty ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-ink">No alerts yet</p>
            <p className="mt-1 text-sm text-ink-muted">
              New detections appear here automatically as soon as they are
              forwarded to the API.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[46rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line text-[11px] uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-2.5 font-medium">Severity</th>
                  <th className="px-4 py-2.5 font-medium">Type</th>
                  <th className="px-4 py-2.5 font-medium">Source → Target</th>
                  <th className="px-4 py-2.5 font-medium">Seen</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Report</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr
                    key={row.alert_id}
                    className="border-b border-line/60 last:border-0 hover:bg-surface-raised/40"
                  >
                    <td className="px-4 py-2.5">
                      <SeverityBadge severity={row.severity} />
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm text-ink">
                          {row.alert_type}
                        </span>
                        {row.duplicate_count > 1 && (
                          <span
                            className="rounded-full border border-line-strong bg-surface-raised px-2 py-0.5 text-[11px] font-semibold text-ink-muted"
                            title={`${row.duplicate_count} alerts collapsed into one investigation`}
                          >
                            ×{row.duplicate_count}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-ink-muted">
                        {row.alert_id}
                      </p>
                    </td>
                    <td className="px-4 py-2.5">
                      <span className="font-mono text-xs text-ink">
                        {row.source_ip}
                      </span>
                      <span className="mx-1.5 text-ink-muted">→</span>
                      <span className="font-mono text-xs text-ink">
                        {row.target ?? "unknown"}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-xs text-ink-muted">
                      {formatTimestamp(row.event_timestamp)}
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge status={row.status} />
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {row.investigation_id ? (
                        <Link
                          to={`/investigations/${row.investigation_id}`}
                          className="soc-button soc-button-ghost px-3 py-1 text-xs"
                          title={
                            terminal.has(row.status ?? "")
                              ? "Open the finished investigation report"
                              : "The report is still pending; open for live status"
                          }
                        >
                          Open report
                        </Link>
                      ) : (
                        <span className="text-xs text-ink-muted">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-line px-4 py-3">
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={() => void fetchPage(page - 1)}
            disabled={page <= 1 || loading}
          >
            Previous
          </button>
          <span className="text-xs text-ink-muted">
            Showing {rows.length} of {totalItems}
          </span>
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={() => void fetchPage(page + 1)}
            disabled={page >= Math.max(totalPages, 1) || loading}
          >
            Next
          </button>
        </div>
      </section>
    </div>
  );
}
