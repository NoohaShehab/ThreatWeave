import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ApiError, request } from "../services/api";
import { useActionsStore } from "../stores/actions";
import type { RecommendedAction, ReportPayload } from "../types/api";

function formatLabel(value: string): string {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

function renderValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return JSON.stringify(value, null, 2);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function DetailList({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data);
  if (entries.length === 0) {
    return <p className="text-sm text-ink-muted">No details recorded.</p>;
  }
  return (
    <dl className="space-y-2">
      {entries.map(([key, value]) => (
        <div key={key} className="grid gap-1 sm:grid-cols-[10rem_1fr]">
          <dt className="text-xs font-medium uppercase tracking-wide text-ink-muted">
            {formatLabel(key)}
          </dt>
          <dd className="whitespace-pre-wrap break-words font-mono text-xs text-ink">
            {renderValue(value)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function CollapsibleSection({
  title,
  count,
  children,
  defaultOpen = false,
}: {
  title: string;
  count: number;
  children: React.ReactNode;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <section className="soc-card overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex w-full items-center justify-between px-4 py-3 text-left"
      >
        <span className="text-sm font-semibold text-ink">
          {title}
          <span className="ml-2 rounded-full bg-surface-raised px-2 py-0.5 text-[11px] font-medium text-ink-muted">
            {count}
          </span>
        </span>
        <span className="text-xs text-ink-muted">{open ? "Collapse" : "Expand"}</span>
      </button>
      {open && <div className="space-y-3 border-t border-line px-4 py-3">{children}</div>}
    </section>
  );
}

function ActionCard({
  investigationId,
  action,
  index,
}: {
  investigationId: string;
  action: RecommendedAction;
  index: number;
}) {
  const decide = useActionsStore((state) => state.decide);
  const clear = useActionsStore((state) => state.clear);
  const decision = useActionsStore(
    (state) => state.decisions[`${investigationId}:${index}`],
  );

  const title =
    (typeof action.action === "string" && action.action) ||
    (typeof action.description === "string" && action.description) ||
    `Recommended action ${index + 1}`;

  return (
    <div className="rounded-lg border border-line bg-surface px-3 py-3">
      <p className="text-sm font-medium text-ink">{title}</p>
      {typeof action.rationale === "string" && action.rationale && (
        <p className="mt-1 text-xs text-ink-muted">{action.rationale}</p>
      )}
      {decision && (
        <p
          className={`mt-2 inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
            decision === "approved"
              ? "border-sev-low/30 bg-sev-low/10 text-sev-low"
              : "border-line-strong bg-surface-raised text-ink-muted"
          }`}
        >
          {decision === "approved" ? "Approved (this session)" : "Dismissed (this session)"}
        </p>
      )}
      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          className="soc-button soc-button-primary px-3 py-1 text-xs"
          onClick={() => decide(investigationId, index, "approved")}
        >
          Approve
        </button>
        <button
          type="button"
          className="soc-button soc-button-ghost px-3 py-1 text-xs"
          onClick={() => decide(investigationId, index, "dismissed")}
        >
          Dismiss
        </button>
        {decision && (
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1 text-xs"
            onClick={() => clear(investigationId, index)}
          >
            Undo
          </button>
        )}
      </div>
    </div>
  );
}

export function ReportPage() {
  const { id = "" } = useParams();
  const [report, setReport] = useState<ReportPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    request<ReportPayload>(`/investigations/${id}/report`)
      .then((data) => {
        if (!cancelled) setReport(data);
      })
      .catch((caught: unknown) => {
        if (cancelled) return;
        setError(
          caught instanceof ApiError
            ? caught.status === 409
              ? "This investigation is still running. The report appears when it finishes."
              : caught.message
            : "Unable to load the report",
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  if (loading) {
    return (
      <div className="mx-auto w-full max-w-4xl space-y-3">
        <div className="h-8 w-56 animate-pulse rounded bg-surface-raised" />
        <div className="h-40 animate-pulse rounded-xl bg-surface-raised" />
        <div className="h-40 animate-pulse rounded-xl bg-surface-raised" />
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="mx-auto w-full max-w-2xl">
        <div className="soc-card border-sev-critical/40 bg-sev-critical/10 p-6 text-center">
          <p className="text-sm font-medium text-sev-critical">
            {error ?? "Report unavailable"}
          </p>
          <Link to="/alerts" className="soc-button soc-button-ghost mt-4">
            Back to alerts
          </Link>
        </div>
      </div>
    );
  }

  const confidence =
    report.confidence === null ? "—" : `${Math.round(report.confidence * 100)}%`;

  return (
    <div className="mx-auto w-full max-w-4xl space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link to="/alerts" className="text-xs text-ink-muted hover:text-ink">
            ← Back to alerts
          </Link>
          <h1 className="mt-1 text-2xl font-semibold text-ink">Investigation report</h1>
          <p className="mt-1 font-mono text-xs text-ink-muted">
            {report.investigation_id} · alert {report.alert_id} · status{" "}
            {report.status}
          </p>
        </div>
        <button
          type="button"
          className="soc-button soc-button-ghost"
          disabled
          title="PDF export is not available yet"
        >
          Export PDF (not yet available)
        </button>
      </div>

      <section className="soc-card border-dashed border-line-strong bg-surface-raised/40 p-5">
        <p className="text-sm font-semibold text-ink">
          AI Executive Synthesis — Coming Soon
        </p>
        <p className="mt-1 text-sm text-ink-muted">
          A single narrative summary written for SOC leadership will appear here.
          The underlying agent results below are already final.
        </p>
      </section>

      <section className="soc-card p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-ink">Summary</h2>
          <span className="rounded-full border border-accent/30 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium text-accent">
            Confidence {confidence}
          </span>
        </div>
        {Array.isArray(report.results) && report.results.length > 0 ? (
          <ul className="space-y-3">
            {report.results.map((result, index) => (
              <li
                key={index}
                className="rounded-lg border border-line bg-surface px-3 py-2.5"
              >
                {isRecord(result) ? (
                  <DetailList data={result} />
                ) : (
                  <p className="text-sm text-ink">{renderValue(result)}</p>
                )}
              </li>
            ))}
          </ul>
        ) : isRecord(report.results) && Object.keys(report.results).length > 0 ? (
          <DetailList data={report.results} />
        ) : (
          <p className="text-sm text-ink-muted">No summary was recorded.</p>
        )}
      </section>

      <section className="soc-card p-5">
        <h2 className="mb-3 text-sm font-semibold text-ink">Findings</h2>
        {report.findings.length === 0 ? (
          <p className="text-sm text-ink-muted">No findings were recorded.</p>
        ) : (
          <ul className="space-y-3">
            {report.findings.map((finding, index) => (
              <li
                key={index}
                className="rounded-lg border border-line bg-surface px-3 py-2.5"
              >
                {isRecord(finding) ? (
                  <DetailList data={finding} />
                ) : (
                  <p className="text-sm text-ink">{renderValue(finding)}</p>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="soc-card p-5">
        <h2 className="mb-3 text-sm font-semibold text-ink">Evidence</h2>
        {report.evidence.length === 0 ? (
          <p className="text-sm text-ink-muted">No evidence was recorded.</p>
        ) : (
          <ul className="space-y-3">
            {report.evidence.map((item, index) => {
              const eventId =
                isRecord(item) && typeof item.event_id === "string"
                  ? item.event_id
                  : null;
              return (
                <li
                  key={index}
                  className="rounded-lg border border-line bg-surface px-3 py-2.5"
                >
                  {eventId && (
                    <p className="mb-2 font-mono text-[11px] text-accent">
                      event_id: {eventId}
                    </p>
                  )}
                  {isRecord(item) ? (
                    <DetailList data={item} />
                  ) : (
                    <p className="text-sm text-ink">{renderValue(item)}</p>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="soc-card p-5">
        <h2 className="mb-1 text-sm font-semibold text-ink">Recommended actions</h2>
        <p className="mb-3 text-xs text-ink-muted">
          Approve or dismiss to record a decision for this session only. Nothing
          is executed, persisted, or sent to the backend.
        </p>
        {report.recommended_actions.length === 0 ? (
          <p className="text-sm text-ink-muted">No actions were recommended.</p>
        ) : (
          <div className="space-y-3">
            {report.recommended_actions.map((action, index) => (
              <ActionCard
                key={index}
                investigationId={report.investigation_id}
                action={action}
                index={index}
              />
            ))}
          </div>
        )}
      </section>

      <CollapsibleSection title="Outcomes" count={report.outcomes.length}>
        {report.outcomes.length === 0 ? (
          <p className="text-sm text-ink-muted">No agent outcomes were recorded.</p>
        ) : (
          <ul className="space-y-3">
            {report.outcomes.map((outcome, index) => (
              <li
                key={index}
                className="rounded-lg border border-line bg-surface px-3 py-2.5"
              >
                {isRecord(outcome) ? (
                  <DetailList data={outcome} />
                ) : (
                  <p className="text-sm text-ink">{renderValue(outcome)}</p>
                )}
              </li>
            ))}
          </ul>
        )}
      </CollapsibleSection>

      <CollapsibleSection title="Model activity" count={report.llm_events.length}>
        {report.llm_events.length === 0 ? (
          <p className="text-sm text-ink-muted">No model events were recorded.</p>
        ) : (
          <ul className="space-y-3">
            {report.llm_events.map((event, index) => (
              <li
                key={index}
                className="rounded-lg border border-line bg-surface px-3 py-2.5"
              >
                {isRecord(event) ? (
                  <DetailList data={event} />
                ) : (
                  <p className="text-sm text-ink">{renderValue(event)}</p>
                )}
              </li>
            ))}
          </ul>
        )}
      </CollapsibleSection>
    </div>
  );
}
