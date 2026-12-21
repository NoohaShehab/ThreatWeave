import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { KpiCard } from "../components/KpiCard";
import { PaginationBar } from "../components/PaginationBar";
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

const DEFAULT_PAGE_SIZE = 20;

export function InvestigationsPage() {
  const [records, setRecords] = useState<InvestigationRecord[]>([]);
  const [stats, setStats] = useState<QueueStats | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [totalPages, setTotalPages] = useState(0);
  const [totalItems, setTotalItems] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [searchDraft, setSearchDraft] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | InvestigationStatus>("all");
  const requestSeqRef = useRef(0);
  const debounceRef = useRef<number | null>(null);

  const loadInvestigations = useCallback(
    (
      targetPage: number,
      targetSize: number,
      targetStatus: "all" | InvestigationStatus,
      targetSearch: string,
    ) => {
      const seq = requestSeqRef.current + 1;
      requestSeqRef.current = seq;
      const params = new URLSearchParams({
        page: String(targetPage),
        page_size: String(targetSize),
      });
      if (targetStatus !== "all") {
        params.set("status", targetStatus);
      }
      if (targetSearch.trim()) {
        params.set("search", targetSearch.trim());
      }

      setLoading(true);
      setError(null);
      request<InvestigationsPagePayload>(`/investigations?${params.toString()}`)
        .then((data) => {
          if (requestSeqRef.current !== seq) return;
          setRecords(data.investigations);
          setStats(data.stats);
          setPage(data.page);
          setPageSize(data.page_size);
          setTotalPages(data.total_pages);
          setTotalItems(data.total_items);
        })
        .catch((caught: unknown) => {
          if (requestSeqRef.current !== seq) return;
          setError(
            caught instanceof ApiError
              ? caught.message
              : "Unable to load investigations",
          );
        })
        .finally(() => {
          if (requestSeqRef.current === seq) {
            setLoading(false);
          }
        });
    },
    [],
  );

  useEffect(() => {
    loadInvestigations(page, pageSize, statusFilter, search);
  }, [loadInvestigations, page, pageSize, statusFilter, search]);

  useEffect(() => {
    return () => {
      if (debounceRef.current !== null) {
        window.clearTimeout(debounceRef.current);
      }
    };
  }, []);

  const handleSearchChange = (value: string) => {
    setSearchDraft(value);
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
    }
    debounceRef.current = window.setTimeout(() => {
      setPage(1);
      setSearch(value);
    }, 300);
  };

  const handleStatusChange = (value: "all" | InvestigationStatus) => {
    setPage(1);
    setStatusFilter(value);
  };

  const handlePageSizeChange = (nextSize: number) => {
    setPage(1);
    setPageSize(nextSize);
  };

  const handleClearFilters = () => {
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
    setSearchDraft("");
    setSearch("");
    setStatusFilter("all");
    setPage(1);
  };

  const refreshCurrentPage = () => {
    loadInvestigations(page, pageSize, statusFilter, search);
  };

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
          onClick={refreshCurrentPage}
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
          label="Total matching"
          value={totalItems}
          hint={hasFilters ? "Filtered history" : "All history"}
        />
        <KpiCard
          label="Active workers"
          value={stats ? `${stats.active_workers} / ${stats.max_workers}` : "—"}
          hint={stats ? `${stats.queued_jobs} queued` : "Queue status"}
        />
        <KpiCard
          label="Completed / Partial"
          value={`${counts.completed} / ${counts.partial}`}
          hint={`On page ${page}`}
          accent="success"
        />
        <KpiCard
          label="Failed (page)"
          value={counts.failed}
          hint={`On page ${page}`}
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
              Search investigations
            </label>
            <input
              id="investigations-search"
              name="search"
              type="search"
              autoComplete="off"
              spellCheck={false}
              className="soc-input"
              placeholder="Search investigation ID, rule, source IP, target host, or alert ID…"
              value={searchDraft}
              onChange={(event) => handleSearchChange(event.target.value)}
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
                handleStatusChange(event.target.value as "all" | InvestigationStatus)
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
            onClick={refreshCurrentPage}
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
            {totalItems > 0
              ? `Page ${page} of ${Math.max(totalPages, 1)} · ${totalItems} total`
              : hasFilters
                ? "0 matching investigations"
                : "No investigations yet"}
          </p>
        </div>

        {loading && records.length === 0 ? (
          <div className="space-y-2.5 p-4 md:p-5">
            {Array.from({ length: 5 }).map((_, index) => (
              <div
                key={index}
                className="h-12 rounded-lg bg-surface-raised/60 motion-safe:animate-pulse"
              />
            ))}
          </div>
        ) : records.length === 0 && !error ? (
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
                onClick={handleClearFilters}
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
                {records.map((record) => {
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

        <PaginationBar
          ariaLabel="Investigations pagination"
          page={page}
          pageSize={pageSize}
          totalPages={totalPages}
          totalItems={totalItems}
          itemCount={records.length}
          loading={loading}
          onPageChange={(nextPage) => setPage(nextPage)}
          onPageSizeChange={handlePageSizeChange}
        />
      </section>
    </div>
  );
}
