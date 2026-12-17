import { useEffect, useRef, useState } from "react";

import { EMPTY_ALERT_FILTERS } from "../../stores/alerts";
import type { AlertFilters } from "../../types/api";

interface AlertsFilterBarProps {
  filters: AlertFilters;
  alertTypeSuggestions: string[];
  loading: boolean;
  onApply: (next: Partial<AlertFilters>) => Promise<void>;
  onReset: () => Promise<void>;
}

const SEVERITY_OPTIONS = [
  { value: "all", label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "info", label: "Info" },
];

export function hasActiveAlertFilters(filters: AlertFilters): boolean {
  return (
    (filters.severity !== "" && filters.severity !== "all") ||
    filters.alert_type.trim() !== "" ||
    filters.start_time.trim() !== "" ||
    filters.end_time.trim() !== "" ||
    filters.search.trim() !== ""
  );
}

export function AlertsFilterBar({
  filters,
  alertTypeSuggestions,
  loading,
  onApply,
  onReset,
}: AlertsFilterBarProps) {
  const [draft, setDraft] = useState<AlertFilters>(filters);
  const debounceRef = useRef<number | null>(null);

  useEffect(() => {
    setDraft(filters);
  }, [filters]);

  useEffect(() => {
    return () => {
      if (debounceRef.current !== null) {
        window.clearTimeout(debounceRef.current);
      }
    };
  }, []);

  const scheduleTextApply = (updated: AlertFilters) => {
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
    }
    debounceRef.current = window.setTimeout(() => {
      void onApply(updated);
    }, 350);
  };

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
    }
    void onApply(draft);
  };

  const handleReset = () => {
    if (debounceRef.current !== null) {
      window.clearTimeout(debounceRef.current);
    }
    setDraft(EMPTY_ALERT_FILTERS);
    void onReset();
  };

  const active = hasActiveAlertFilters(draft) || hasActiveAlertFilters(filters);

  return (
    <form
      onSubmit={handleSubmit}
      className="soc-card p-4 md:p-5"
      aria-label="Search and filter alerts"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs font-semibold text-white">Filter &amp; Search</p>
        {active && (
          <span className="rounded-full border border-accent/35 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium text-accent">
            Filters active
          </span>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-12">
        <div className="lg:col-span-4">
          <label
            htmlFor="alerts-search"
            className="mb-1.5 block text-xs font-medium text-ink-muted"
          >
            Keyword / IP search
          </label>
          <input
            id="alerts-search"
            name="search"
            type="search"
            autoComplete="off"
            spellCheck={false}
            className="soc-input"
            placeholder="Search alert ID, IP, host, rule…"
            value={draft.search}
            onChange={(event) => {
              const next = { ...draft, search: event.target.value };
              setDraft(next);
              scheduleTextApply(next);
            }}
          />
        </div>

        <div className="lg:col-span-2">
          <label
            htmlFor="alerts-severity"
            className="mb-1.5 block text-xs font-medium text-ink-muted"
          >
            Severity
          </label>
          <select
            id="alerts-severity"
            name="severity"
            className="soc-input"
            value={draft.severity}
            onChange={(event) => {
              const next = { ...draft, severity: event.target.value };
              setDraft(next);
              void onApply({ severity: event.target.value });
            }}
          >
            {SEVERITY_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>

        <div className="lg:col-span-2">
          <label
            htmlFor="alerts-type"
            className="mb-1.5 block text-xs font-medium text-ink-muted"
          >
            Alert type
          </label>
          <input
            id="alerts-type"
            name="alert_type"
            type="text"
            autoComplete="off"
            spellCheck={false}
            list="alerts-type-options"
            className="soc-input"
            placeholder="e.g. ssh_bruteforce…"
            value={draft.alert_type}
            onChange={(event) => {
              const next = { ...draft, alert_type: event.target.value };
              setDraft(next);
              scheduleTextApply(next);
            }}
          />
          <datalist id="alerts-type-options">
            {alertTypeSuggestions.map((typeOption) => (
              <option key={typeOption} value={typeOption} />
            ))}
          </datalist>
        </div>

        <div className="lg:col-span-2">
          <label
            htmlFor="alerts-start-time"
            className="mb-1.5 block text-xs font-medium text-ink-muted"
          >
            Start time
          </label>
          <input
            id="alerts-start-time"
            name="start_time"
            type="datetime-local"
            className="soc-input"
            value={draft.start_time}
            onChange={(event) => {
              const next = { ...draft, start_time: event.target.value };
              setDraft(next);
              void onApply({ start_time: event.target.value });
            }}
          />
        </div>

        <div className="lg:col-span-2">
          <label
            htmlFor="alerts-end-time"
            className="mb-1.5 block text-xs font-medium text-ink-muted"
          >
            End time
          </label>
          <input
            id="alerts-end-time"
            name="end_time"
            type="datetime-local"
            className="soc-input"
            value={draft.end_time}
            onChange={(event) => {
              const next = { ...draft, end_time: event.target.value };
              setDraft(next);
              void onApply({ end_time: event.target.value });
            }}
          />
        </div>
      </div>

      <div className="mt-3.5 flex flex-wrap items-center justify-end gap-2">
        {active && (
          <button
            type="button"
            className="soc-button soc-button-ghost px-3.5 py-1.5 text-xs"
            onClick={handleReset}
            disabled={loading}
          >
            Clear filters
          </button>
        )}
        <button
          type="submit"
          className="soc-button soc-button-primary px-3.5 py-1.5 text-xs"
          disabled={loading}
        >
          Apply filters
        </button>
      </div>
    </form>
  );
}
