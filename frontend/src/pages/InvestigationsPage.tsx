import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { KpiCard } from "../components/KpiCard";
import { SeverityBadge } from "../components/SeverityBadge";
import { RefreshIcon } from "../components/SocIcons";
import { StatusBadge } from "../components/StatusBadge";
import { ApiError, request } from "../services/api";
import type {
  InvestigationRecord,
  InvestigationsPage as InvestigationsPagePayload,
  InvestigationStatus,
  QueueStats,
} from "../types/api";
import {
  extractPrimaryAlertMeta,
  formatAlertType,
  formatTimestamp,
} from "../utils/socLabels";

const terminal = new Set(["completed", "partial", "failed"]);

const STATUS_FILTERS: Array<{ value: "all" | InvestigationStatus; label: string }> = [
  { value: "all", label: "All statuses" },
  { value: "queued", label: "Queued" },
  { value: "running", label: "Running" },
  { value: "completed", label: "Completed" },
  { value: "partial", label: "Partial" },
  { value: "failed", label: "Failed" },
];

export function InvestigationsPage() {
  const [records, setRecords] = useState<InvestigationRecord[]>([]);
  const [stats, setStats] = useState<QueueStats | null>(null);
  const [totalItems, setTotalItems] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | InvestigationStatus>("all");

  const loadInvestigations = useCallback(() => {
    setLoading(true);
    setError(null);
    request<InvestigationsPagePayload>("/investigations?page=1&page_size=50")
      .then((data) => {
        setRecords(data.investigations);
        setStats(data.stats);
        setTotalItems(data.total_items);
      })
      .catch((caught: unknown) =>
        setError(
          caught instanceof ApiError
            ? caught.message
            : "Unable to load investigations",
        ),
      )
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);

  const counts = useMemo(() => {
    let completed = 0;
    let partial = 0;
    let failed = 0;
    for (const r of records) {
      if (r.status === "completed") completed += 1;
      if (r.status === "partial") partial += 1;
      if (r.status === "failed") failed += 1;
    }
    return { completed, partial, failed };
  }, [records]);

  const filteredRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    return records.filter((record) => {
      if (statusFilter !== "all" && record.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      const pa = extractPrimaryAlertMeta(record.primary_alert);
      return (
        record.investigation_id.toLowerCase().includes(q) ||
        record.dedup_key.toLowerCase().includes(q) ||
        record.alert_ids.some((id) => id.toLowerCase().includes(q)) ||
        (pa?.ruleId?.toLowerCase().includes(q) ?? false) ||
        (pa?.alertType?.toLowerCase().includes(q) ?? false) ||
        (pa?.sourceIp?.toLowerCase().includes(q) ?? false) ||
        (pa?.targetAsset?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [records, search, statusFilter]);

  const hasFilters = search.trim() !== "" || statusFilter !== "all";

  return (
    <div className="mx-auto w-full max-w-7xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Investigations
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            Multi-agent alert investigations, evidence collection, and analysis reports.
          </p>
        </div>
        <button
          type="button"
          className="soc-button soc-button-ghost"
          onClick={loadInvestigations}
          disabled={loading}
        >
          <RefreshIcon
            className={`h-4 w-4 ${loading ? "motion-safe:animate-spin" : ""}`}
          />
          <span>{loading ? "Refreshing…" : "Refresh"}</span>
        </button>
      </div>

      {/* Summary KPIs */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Investigation overview">
        <KpiCard
          label="Total recorded"
          value={totalItems}
          hint="All history"
        />
        <KpiCard
          label="Active workers"
          value={stats ? `${stats.active_workers} / ${stats.max_workers}` : "—"}
          hint={stats ? `${stats.queued_jobs} queued` : "Queue status"}
        />
        <KpiCard
          label="Completed / Partial"
          value={`${counts.completed} / ${counts.partial}`}
          hint={`Of ${records.length} loaded`}
          accent="success"
        />
        <KpiCard
          label="Failed (page)"
          value={counts.failed}
          hint={`Of ${records.length} loaded`}
          accent="critical"
        />
      </section>

      {/* Filter */}
      <section className="soc-card p-4 md:p-5" aria-label="Filter investigations">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="md:col-span-8">
            <label
              htmlFor="investigations-search"
              className="mb-1.5 block text-xs font-medium text-ink-muted"
            >
              Search loaded investigations
            </label>
            <input
              id="investigations-search"
              name="search"
              type="search"
              autoComplete="off"
              spellCheck={false}
              className="soc-input"
              placeholder="Search investigation ID, rule, source IP, target host, or alert ID…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>

          <div className="md:col-span-4">
            <label
              htmlFor="investigations-status"
              className="mb-1.5 block text-xs font-medium text-ink-muted"
            >
              Status
            </label>
            <select
              id="investigations-status"
              name="status"
              className="soc-input"
              value={statusFilter}
              onChange={(event) =>
                setStatusFilter(event.target.value as "all" | InvestigationStatus)
              }
            >
              {STATUS_FILTERS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        </div>
      </section>

      {error && (
        <div
          role="alert"
          className="soc-card flex flex-wrap items-center justify-between gap-3 border-sev-critical/45 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
        >
          <span>{error}</span>
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1 text-xs"
            onClick={loadInvestigations}
          >
            Retry
          </button>
        </div>
      )}

      <section className="soc-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-sidebar/50 px-4 py-3.5 md:px-5">
          <h2 className="text-sm font-semibold text-white">
            {hasFilters ? "Filtered investigations" : "Investigation history"}
          </h2>
          <p className="text-xs tabular-nums text-ink-muted">
            Showing {filteredRecords.length} of {records.length} loaded
          </p>
        </div>

        {loading ? (
          <div className="space-y-2.5 p-4 md:p-5">
            {Array.from({ length: 5 }).map((_, index) => (
              <div
                key={index}
                className="h-12 rounded-lg bg-surface-raised/60 motion-safe:animate-pulse"
              />
            ))}
          </div>
        ) : filteredRecords.length === 0 && !error ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-white">
              {hasFilters ? "No matching investigations" : "No investigations yet"}
            </p>
            <p className="mt-1 text-sm text-ink-muted">
              {hasFilters
                ? "Try clearing your search or status filter."
                : "Investigations are created automatically when an alert arrives."}
            </p>
            {hasFilters && (
              <button
                type="button"
                className="soc-button soc-button-ghost mt-4 px-3.5 py-1.5 text-xs"
                onClick={() => {
                  setSearch("");
                  setStatusFilter("all");
                }}
              >
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[54rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line bg-surface/60 text-[11px] font-medium uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-3">Investigation</th>
                  <th className="px-4 py-3">Alert &amp; Rule</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Source → Target</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Alerts</th>
                  <th className="px-4 py-3">Updated</th>
                  <th className="px-4 py-3 text-right">Report</th>
                </tr>
              </thead>
              <tbody>
                {filteredRecords.map((record) => {
                  const pa = extractPrimaryAlertMeta(record.primary_alert);
                  const ruleTitle =
                    pa?.ruleTitle ??
                    (pa?.alertType ? formatAlertType(pa.alertType) : "Alert investigation");
                  const targetLabel =
                    pa?.targetAsset ?? pa?.targetIp ?? "—";

                  return (
                    <tr
                      key={record.investigation_id}
                      className="soc-table-row border-b border-line/60 last:border-0"
                    >
                      <td className="whitespace-nowrap px-4 py-3">
                        <p className="font-mono text-xs font-semibold text-accent">
                          {record.investigation_id}
                        </p>
                      </td>
                      <td className="max-w-xs px-4 py-3">
                        <p className="truncate text-xs font-medium text-white">
                          {ruleTitle}
                        </p>
                        {pa?.ruleId && (
                          <p className="mt-0.5 font-mono text-[11px] text-ink-muted">
                            {pa.ruleId}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {pa?.severity ? (
                          <SeverityBadge severity={pa.severity} />
                        ) : (
                          <span className="text-xs text-ink-muted">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-ink">
                        {pa?.sourceIp
                          ? `${pa.sourceIp} → ${targetLabel}`
                          : "—"}
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={record.status} />
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs tabular-nums text-ink">
                        {record.alert_ids.length} alert
                        {record.alert_ids.length === 1 ? "" : "s"}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs tabular-nums text-ink-muted">
                        {formatTimestamp(record.updated_at)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        <Link
                          to={`/investigations/${record.investigation_id}`}
                          className="soc-button soc-button-ghost whitespace-nowrap px-3 py-1 text-xs"
                          title={
                            terminal.has(record.status)
                              ? "Open the finished investigation report"
                              : "The report is still pending; open for live status"
                          }
                        >
                          Open report
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
