import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { IncidentStatusBadge } from "../components/IncidentStatusBadge";
import { SeverityBadge } from "../components/SeverityBadge";
import { RefreshIcon } from "../components/SocIcons";
import {
  EMPTY_INCIDENT_FILTERS,
  useIncidentsStore,
} from "../stores/incidents";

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

export function IncidentsPage() {
  const navigate = useNavigate();
  const items = useIncidentsStore((state) => state.items);
  const page = useIncidentsStore((state) => state.page);
  const totalPages = useIncidentsStore((state) => state.totalPages);
  const totalItems = useIncidentsStore((state) => state.totalItems);
  const filters = useIncidentsStore((state) => state.filters);
  const loading = useIncidentsStore((state) => state.loading);
  const error = useIncidentsStore((state) => state.error);
  const fetchIncidents = useIncidentsStore((state) => state.fetchIncidents);
  const setFilters = useIncidentsStore((state) => state.setFilters);
  const resetFilters = useIncidentsStore((state) => state.resetFilters);

  const [searchDraft, setSearchDraft] = useState(filters.search);
  const debounceRef = useRef<number | null>(null);

  useEffect(() => {
    void fetchIncidents(1);
  }, [fetchIncidents]);

  useEffect(() => {
    setSearchDraft(filters.search);
  }, [filters.search]);

  useEffect(() => {
    return () => {
      if (debounceRef.current !== null) {
        window.clearTimeout(debounceRef.current);
      }
    };
  }, []);

  const hasFilters =
    filters.status !== "all" ||
    filters.severity !== "all" ||
    filters.search.trim() !== "";
  const isEmpty = items.length === 0 && !loading && !error;

  return (
    <div className="mx-auto w-full max-w-7xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Incidents
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            Correlated security incidents synthesized automatically after alert
            investigations.
          </p>
        </div>
        <button
          type="button"
          className="soc-button soc-button-ghost"
          onClick={() => void fetchIncidents(page)}
          disabled={loading}
        >
          <RefreshIcon
            className={`h-4 w-4 ${loading ? "motion-safe:animate-spin" : ""}`}
          />
          <span>{loading ? "Refreshing…" : "Refresh"}</span>
        </button>
      </div>

      {/* Filter Incidents */}
      <section className="soc-card p-4 md:p-5" aria-label="Filter incidents">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs font-semibold text-white">Filter &amp; Search</p>
          {hasFilters && (
            <span className="rounded-full border border-accent/35 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium text-accent">
              Filters active
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="md:col-span-6">
            <label
              htmlFor="incidents-search"
              className="mb-1.5 block text-xs font-medium text-ink-muted"
            >
              Search incidents
            </label>
            <input
              id="incidents-search"
              name="search"
              type="search"
              autoComplete="off"
              spellCheck={false}
              className="soc-input"
              placeholder="Search incident ID, title, summary, or alert ID…"
              value={searchDraft}
              onChange={(event) => {
                const value = event.target.value;
                setSearchDraft(value);
                if (debounceRef.current !== null) {
                  window.clearTimeout(debounceRef.current);
                }
                debounceRef.current = window.setTimeout(() => {
                  void setFilters({ search: value });
                }, 350);
              }}
            />
          </div>

          <div className="md:col-span-3">
            <label
              htmlFor="incidents-status"
              className="mb-1.5 block text-xs font-medium text-ink-muted"
            >
              Status
            </label>
            <select
              id="incidents-status"
              name="status"
              className="soc-input"
              value={filters.status}
              onChange={(event) =>
                void setFilters({ status: event.target.value })
              }
            >
              <option value="all">All statuses</option>
              <option value="OPEN">Open</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="UNCERTAIN">Uncertain</option>
              <option value="CLOSED">Closed</option>
              <option value="MERGED">Merged</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <label
              htmlFor="incidents-severity"
              className="mb-1.5 block text-xs font-medium text-ink-muted"
            >
              Severity
            </label>
            <select
              id="incidents-severity"
              name="severity"
              className="soc-input"
              value={filters.severity}
              onChange={(event) =>
                void setFilters({ severity: event.target.value })
              }
            >
              <option value="all">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFO">Info</option>
            </select>
          </div>
        </div>

        {hasFilters && (
          <div className="mt-3.5 flex justify-end">
            <button
              type="button"
              className="soc-button soc-button-ghost px-3.5 py-1.5 text-xs"
              onClick={() => {
                setSearchDraft(EMPTY_INCIDENT_FILTERS.search);
                void resetFilters();
              }}
              disabled={loading}
            >
              Clear filters
            </button>
          </div>
        )}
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
            onClick={() => void fetchIncidents(page)}
          >
            Retry
          </button>
        </div>
      )}

      {/* Incidents Table */}
      <section className="soc-card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-sidebar/50 px-4 py-3.5 md:px-5">
          <h2 className="text-sm font-semibold text-white">
            {hasFilters ? "Filtered incidents" : "Correlated incidents"}
          </h2>
          <p className="text-xs tabular-nums text-ink-muted">
            {totalItems > 0
              ? `Page ${page} of ${Math.max(totalPages, 1)} · ${totalItems} total`
              : hasFilters
                ? "0 matching incidents"
                : "No incidents yet"}
          </p>
        </div>

        {loading && items.length === 0 ? (
          <div className="space-y-2.5 p-4 md:p-5">
            {Array.from({ length: 5 }).map((_, index) => (
              <div
                key={index}
                className="h-14 rounded-lg bg-surface-raised/60 motion-safe:animate-pulse"
              />
            ))}
          </div>
        ) : isEmpty ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-white">
              {hasFilters ? "No incidents match your filters" : "No incidents yet"}
            </p>
            <p className="mx-auto mt-1 max-w-md text-sm text-ink-muted">
              {hasFilters
                ? "Adjust the status, severity, or search filters to view other incidents."
                : "Incidents are generated automatically by the Correlation Agent after alert investigations."}
            </p>
            {hasFilters && (
              <button
                type="button"
                className="soc-button soc-button-ghost mt-4 px-3.5 py-1.5 text-xs"
                onClick={() => {
                  setSearchDraft(EMPTY_INCIDENT_FILTERS.search);
                  void resetFilters();
                }}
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
                  <th className="px-4 py-3">Incident ID</th>
                  <th className="px-4 py-3">Title &amp; Summary</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Correlated</th>
                  <th className="px-4 py-3">Created / Updated</th>
                  <th className="px-4 py-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody>
                {items.map((incident) => (
                  <tr
                    key={incident.incident_id}
                    onClick={() =>
                      navigate(`/incidents/${encodeURIComponent(incident.incident_id)}`)
                    }
                    className={`cursor-pointer border-b border-line/60 transition-colors last:border-0 hover:bg-surface-raised/45 ${
                      incident.severity.toUpperCase() === "CRITICAL"
                        ? "border-l-2 border-l-sev-critical/75"
                        : ""
                    }`}
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-semibold text-accent">
                      {incident.incident_id}
                    </td>
                    <td className="max-w-md px-4 py-3">
                      <p className="truncate text-sm font-medium text-white">
                        {incident.title}
                      </p>
                      {incident.summary && (
                        <p className="mt-0.5 line-clamp-2 text-xs text-ink-muted">
                          {incident.summary}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={incident.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <IncidentStatusBadge status={incident.status} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs tabular-nums text-ink-muted">
                      <p className="font-medium text-ink">
                        {incident.linked_alerts_count} alert
                        {incident.linked_alerts_count === 1 ? "" : "s"}
                      </p>
                      <p className="mt-0.5">
                        {incident.linked_investigations_count} investigation
                        {incident.linked_investigations_count === 1 ? "" : "s"}
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs tabular-nums text-ink-muted">
                      <p>Created {formatTimestamp(incident.created_at)}</p>
                      <p className="mt-0.5">
                        Updated {formatTimestamp(incident.updated_at)}
                      </p>
                    </td>
                    <td
                      className="whitespace-nowrap px-4 py-3 text-right"
                      onClick={(event) => event.stopPropagation()}
                    >
                      <Link
                        to={`/incidents/${encodeURIComponent(incident.incident_id)}`}
                        className="soc-button soc-button-primary whitespace-nowrap px-3 py-1 text-xs"
                      >
                        Open Details
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-line bg-surface-sidebar/40 px-4 py-3 md:px-5">
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={() => void fetchIncidents(page - 1)}
            disabled={page <= 1 || loading}
          >
            Previous
          </button>
          <span className="text-xs tabular-nums text-ink-muted">
            Showing {items.length} of {totalItems}
          </span>
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={() => void fetchIncidents(page + 1)}
            disabled={page >= Math.max(totalPages, 1) || loading}
          >
            Next
          </button>
        </div>
      </section>
    </div>
  );
}
