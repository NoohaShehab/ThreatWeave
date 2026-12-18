import { Fragment, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { ActivityFeed } from "../components/ActivityFeed";
import { KpiCard } from "../components/KpiCard";
import { SeverityBadge } from "../components/SeverityBadge";
import { RefreshIcon } from "../components/SocIcons";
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
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(parsed);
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

  const partialCount = useMemo(
    () => rows.filter((row) => row.status === "partial").length,
    [rows],
  );

  const isFiltered = hasActiveAlertFilters(filters);
  const isEmpty = rows.length === 0 && !loading && !error;

  return (
    <div className="mx-auto w-full max-w-7xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Alerts
          </h1>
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
          <RefreshIcon
            className={`h-4 w-4 ${loading ? "motion-safe:animate-spin" : ""}`}
          />
          <span>{loading ? "Refreshing…" : "Refresh"}</span>
        </button>
      </div>

      {/* 6 KPI Cards */}
      <section
        className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6"
        aria-label="Alert totals"
      >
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
          label="Partial (page)"
          value={partialCount}
          hint={`Of ${rows.length} loaded`}
          accent="warning"
        />
        <KpiCard
          label="Failed"
          value={totals?.failed ?? 0}
          hint="All history"
          accent="critical"
        />
      </section>

      {/* Worker Pool & Live Activity */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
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
          className="soc-card flex flex-wrap items-center justify-between gap-3 border-sev-critical/45 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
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

      {/* Alerts Table */}
      <section className="soc-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-sidebar/50 px-4 py-3.5 md:px-5">
          <h2 className="text-sm font-semibold text-white">
            {isFiltered ? "Filtered alerts" : "Alert queue"}
          </h2>
          <p className="text-xs tabular-nums text-ink-muted">
            {totalItems > 0
              ? `Page ${page} of ${Math.max(totalPages, 1)} · ${totalItems} total`
              : isFiltered
                ? "0 matching alerts"
                : "No alerts yet"}
          </p>
        </div>

        {loading && rows.length === 0 ? (
          <div className="space-y-2.5 p-4 md:p-5">
            {Array.from({ length: 6 }).map((_, index) => (
              <div
                key={index}
                className="h-12 rounded-lg bg-surface-raised/60 motion-safe:animate-pulse"
              />
            ))}
          </div>
        ) : isEmpty ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-white">
              {isFiltered ? "No alerts match your filters" : "No alerts yet"}
            </p>
            <p className="mx-auto mt-1 max-w-md text-sm text-ink-muted">
              {isFiltered
                ? "Try broadening your severity, alert type, timestamp range, or search keyword."
                : "New detections appear here automatically as soon as they are available."}
            </p>
            {isFiltered && (
              <button
                type="button"
                className="soc-button soc-button-ghost mt-4 px-3.5 py-1.5 text-xs"
                onClick={() => void resetFilters()}
              >
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[56rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line bg-surface/60 text-[11px] font-medium uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-3">Alert ID</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Alert Type</th>
                  <th className="px-4 py-3">Source IP</th>
                  <th className="px-4 py-3">Target Asset / IP</th>
                  <th className="px-4 py-3">Investigation</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const isExpanded = expandedAlertId === row.alert_id;
                  const isCriticalRow =
                    row.severity.toLowerCase() === "critical" ||
                    row.status === "failed";
                  return (
                    <Fragment key={row.alert_id}>
                      <tr
                        className={`soc-table-row border-b border-line/60 last:border-0 ${
                          isCriticalRow ? "border-l-2 border-l-sev-critical/75" : ""
                        } ${
                          isExpanded
                            ? "bg-surface-raised/65"
                            : ""
                        }`}
                      >
                        <td className="px-4 py-3 font-mono text-xs font-medium text-accent">
                          {row.alert_id}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 text-xs tabular-nums text-ink-muted">
                          {formatTimestamp(row.event_timestamp)}
                        </td>
                        <td className="px-4 py-3">
                          <SeverityBadge severity={row.severity} />
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-ink">
                              {row.alert_type}
                            </span>
                            {row.duplicate_count > 1 && (
                              <span
                                className="rounded-full border border-line-strong bg-surface-raised px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-ink-muted"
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
                        <td className="px-4 py-3 font-mono text-xs text-ink">
                          {row.source_ip}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-ink">
                          {row.target ?? "unknown"}
                        </td>
                        <td className="px-4 py-3">
                          {row.status ? (
                            <StatusBadge status={row.status} />
                          ) : (
                            <span className="text-xs text-ink-muted">
                              Not queued
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-3 text-right">
                          <div className="flex shrink-0 justify-end gap-2">
                            <button
                              type="button"
                              aria-expanded={isExpanded}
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
                                className="soc-button soc-button-primary whitespace-nowrap px-3 py-1 text-xs"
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
                        <tr className="soc-panel-enter border-b border-line/70 bg-surface/80">
                          <td colSpan={8} className="px-4 py-4 text-xs">
                            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                              <div className="rounded-lg border border-line bg-surface-elevated px-3 py-2.5">
                                <p className="text-[11px] font-medium text-ink-muted">
                                  Rule ID
                                </p>
                                <p className="mt-1 font-mono text-ink">
                                  {row.rule_id ?? "—"}
                                </p>
                              </div>
                              <div className="rounded-lg border border-line bg-surface-elevated px-3 py-2.5">
                                <p className="text-[11px] font-medium text-ink-muted">
                                  Target Asset
                                </p>
                                <p className="mt-1 font-mono text-ink">
                                  {row.target_asset ?? "—"}
                                </p>
                              </div>
                              <div className="rounded-lg border border-line bg-surface-elevated px-3 py-2.5">
                                <p className="text-[11px] font-medium text-ink-muted">
                                  Target IP
                                </p>
                                <p className="mt-1 font-mono text-ink">
                                  {row.target_ip ?? "—"}
                                </p>
                              </div>
                              <div className="rounded-lg border border-line bg-surface-elevated px-3 py-2.5">
                                <p className="text-[11px] font-medium text-ink-muted">
                                  Confidence
                                </p>
                                <p className="mt-1 font-mono tabular-nums text-accent">
                                  {row.confidence !== null &&
                                  row.confidence !== undefined
                                    ? `${Math.round(row.confidence * 100)}%`
                                    : "—"}
                                </p>
                              </div>
                            </div>
                            {row.description && (
                              <p className="mt-3 rounded-lg border border-line/80 bg-surface-elevated/60 px-3 py-2 text-ink-muted">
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

        <div className="flex items-center justify-between border-t border-line bg-surface-sidebar/40 px-4 py-3 md:px-5">
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={() => void fetchPage(page - 1)}
            disabled={page <= 1 || loading}
          >
            Previous
          </button>
          <span className="text-xs tabular-nums text-ink-muted">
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
