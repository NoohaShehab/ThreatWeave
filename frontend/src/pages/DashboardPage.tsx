import { Fragment, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { ActivityFeed } from "../components/ActivityFeed";
import { KpiCard } from "../components/KpiCard";
import { SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge } from "../components/StatusBadge";
import { WorkerPool } from "../components/WorkerPool";
import {
  AlertsFilterBar,
  hasActiveAlertFilters,
} from "../features/alerts/AlertsFilterBar";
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
  const filters = useAlertsStore((state) => state.filters);
  const loading = useAlertsStore((state) => state.loading);
  const error = useAlertsStore((state) => state.error);
  const fetchPage = useAlertsStore((state) => state.fetchPage);
  const setFilters = useAlertsStore((state) => state.setFilters);
  const resetFilters = useAlertsStore((state) => state.resetFilters);
  const fetchStats = useAlertsStore((state) => state.fetchStats);
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);

  useEffect(() => {
    void fetchPage(1);
  }, [fetchPage]);

  useEffect(() => {
    void fetchStats();
  }, [fetchStats]);

  const alertTypeSuggestions = useMemo(() => {
    const types = new Set<string>([
      "ssh_bruteforce",
      "web_sqli",
      "port_scan",
      "privilege_escalation",
      "ssrf",
    ]);
    for (const row of rows) {
      if (row.alert_type) {
        types.add(row.alert_type);
      }
    }
    return Array.from(types).sort();
  }, [rows]);

  const isFiltered = hasActiveAlertFilters(filters);
  const isEmpty = rows.length === 0 && !loading && !error;

  return (
    <div className="mx-auto w-full max-w-6xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-ink">Alerts</h1>
          <p className="mt-1 text-sm text-ink-muted">
            Live detection stream with search, filtering, deduplication, and
            investigation status.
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

      <AlertsFilterBar
        filters={filters}
        alertTypeSuggestions={alertTypeSuggestions}
        loading={loading}
        onApply={setFilters}
        onReset={resetFilters}
      />

      {error && (
        <div
          role="alert"
          className="soc-card flex flex-wrap items-center justify-between gap-3 border-sev-critical/40 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
        >
          <span>{error}</span>
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1 text-xs"
            onClick={() => void fetchPage(page)}
          >
            Retry
          </button>
        </div>
      )}

      <section className="soc-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold text-ink">
            {isFiltered ? "Filtered alerts" : "Alerts"}
          </h2>
          <p className="text-xs text-ink-muted">
            {totalItems > 0
              ? `Page ${page} of ${Math.max(totalPages, 1)} · ${totalItems} total`
              : isFiltered
                ? "0 matching alerts"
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
            <p className="text-sm font-medium text-ink">
              {isFiltered ? "No alerts match your filters" : "No alerts yet"}
            </p>
            <p className="mt-1 text-sm text-ink-muted">
              {isFiltered
                ? "Try broadening your severity, alert type, timestamp range, or search keyword."
                : "New detections appear here automatically as soon as they are available."}
            </p>
            {isFiltered && (
              <button
                type="button"
                className="soc-button soc-button-ghost mt-4 px-3 py-1.5 text-xs"
                onClick={() => void resetFilters()}
              >
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[54rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line text-[11px] uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-2.5 font-medium">Alert ID</th>
                  <th className="px-4 py-2.5 font-medium">Timestamp</th>
                  <th className="px-4 py-2.5 font-medium">Severity</th>
                  <th className="px-4 py-2.5 font-medium">Alert Type</th>
                  <th className="px-4 py-2.5 font-medium">Source IP</th>
                  <th className="px-4 py-2.5 font-medium">Target Asset / IP</th>
                  <th className="px-4 py-2.5 font-medium">Investigation</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const isExpanded = expandedAlertId === row.alert_id;
                  return (
                    <Fragment key={row.alert_id}>
                      <tr className="border-b border-line/60 last:border-0 hover:bg-surface-raised/40">
                        <td className="px-4 py-2.5 font-mono text-xs text-ink">
                          {row.alert_id}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-xs text-ink-muted">
                          {formatTimestamp(row.event_timestamp)}
                        </td>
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
                          {row.rule_title && (
                            <p className="mt-0.5 text-[11px] text-ink-muted">
                              {row.rule_title}
                            </p>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-ink">
                          {row.source_ip}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-ink">
                          {row.target ?? "unknown"}
                        </td>
                        <td className="px-4 py-2.5">
                          {row.status ? (
                            <StatusBadge status={row.status} />
                          ) : (
                            <span className="text-xs text-ink-muted">
                              Not queued
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right">
                          <div className="flex shrink-0 justify-end gap-2">
                            <button
                              type="button"
                              className="soc-button soc-button-ghost whitespace-nowrap px-2.5 py-1 text-xs"
                              onClick={() =>
                                setExpandedAlertId(
                                  isExpanded ? null : row.alert_id,
                                )
                              }
                            >
                              {isExpanded ? "Hide" : "Inspect"}
                            </button>
                            {row.investigation_id ? (
                              <Link
                                to={`/investigations/${row.investigation_id}`}
                                className="soc-button soc-button-ghost whitespace-nowrap px-3 py-1 text-xs"
                                title={
                                  terminal.has(row.status ?? "")
                                    ? "Open the finished investigation report"
                                    : "The report is still pending; open for live status"
                                }
                              >
                                Open report
                              </Link>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="border-b border-line/60 bg-surface/60">
                          <td colSpan={8} className="px-4 py-3 text-xs">
                            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                              <div>
                                <p className="text-[11px] uppercase tracking-wide text-ink-muted">
                                  Rule ID
                                </p>
                                <p className="mt-0.5 font-mono text-ink">
                                  {row.rule_id ?? "—"}
                                </p>
                              </div>
                              <div>
                                <p className="text-[11px] uppercase tracking-wide text-ink-muted">
                                  Target Asset
                                </p>
                                <p className="mt-0.5 font-mono text-ink">
                                  {row.target_asset ?? "—"}
                                </p>
                              </div>
                              <div>
                                <p className="text-[11px] uppercase tracking-wide text-ink-muted">
                                  Target IP
                                </p>
                                <p className="mt-0.5 font-mono text-ink">
                                  {row.target_ip ?? "—"}
                                </p>
                              </div>
                              <div>
                                <p className="text-[11px] uppercase tracking-wide text-ink-muted">
                                  Confidence
                                </p>
                                <p className="mt-0.5 font-mono text-ink">
                                  {row.confidence !== null &&
                                  row.confidence !== undefined
                                    ? `${Math.round(row.confidence * 100)}%`
                                    : "—"}
                                </p>
                              </div>
                            </div>
                            {row.description && (
                              <p className="mt-2 text-ink-muted">
                                {row.description}
                              </p>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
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
