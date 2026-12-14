import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { ApiError, request } from "../services/api";
import { StatusBadge } from "../components/StatusBadge";
import type { InvestigationRecord, InvestigationsPage } from "../types/api";

const terminal = new Set(["completed", "partial", "failed"]);

function formatTimestamp(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function InvestigationsPage() {
  const [records, setRecords] = useState<InvestigationRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    request<InvestigationsPage>("/investigations?page=1&page_size=50")
      .then((data) => setRecords(data.investigations))
      .catch((caught: unknown) =>
        setError(
          caught instanceof ApiError ? caught.message : "Unable to load investigations",
        ),
      )
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="mx-auto w-full max-w-5xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-ink">Investigations</h1>
        <p className="mt-1 text-sm text-ink-muted">
          Durable investigation history, newest first.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="soc-card border-sev-critical/40 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
        >
          {error}
        </div>
      )}

      <section className="soc-card overflow-hidden">
        {loading ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 5 }).map((_, index) => (
              <div
                key={index}
                className="h-11 animate-pulse rounded-lg bg-surface-raised/70"
              />
            ))}
          </div>
        ) : records.length === 0 && !error ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-ink">No investigations yet</p>
            <p className="mt-1 text-sm text-ink-muted">
              Investigations are created automatically when an alert arrives.
            </p>
          </div>
        ) : (
          <ul className="divide-y divide-line/60">
            {records.map((record) => (
              <li
                key={record.investigation_id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 hover:bg-surface-raised/40"
              >
                <div className="min-w-0">
                  <p className="font-mono text-xs text-ink">
                    {record.investigation_id}
                  </p>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    {record.alert_ids.length} alert
                    {record.alert_ids.length === 1 ? "" : "s"} linked ·{" "}
                    {formatTimestamp(record.created_at)}
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <StatusBadge status={record.status} />
                  <Link
                    to={`/investigations/${record.investigation_id}`}
                    className="soc-button soc-button-ghost px-3 py-1 text-xs"
                    title={
                      terminal.has(record.status)
                        ? "Open the finished investigation report"
                        : "The report is still pending; open for live status"
                    }
                  >
                    Open report
                  </Link>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
