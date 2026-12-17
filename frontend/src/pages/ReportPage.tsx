import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { StatusBadge } from "../components/StatusBadge";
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

function pickText(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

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

function formatTimeWindow(start: unknown, end: unknown): string {
  const from = pickText(start);
  const to = pickText(end);
  if (!from && !to) {
    return "—";
  }
  if (from && to) {
    return `${formatTimestamp(from)} → ${formatTimestamp(to)}`;
  }
  return formatTimestamp(from ?? to ?? "");
}

function actionTitle(action: RecommendedAction, index: number): string {
  if (typeof action === "string") {
    return action;
  }
  const candidate =
    pickText(action.title) ??
    pickText(action.description) ??
    pickText(action.text) ??
    pickText(action.action);
  return candidate ?? `Recommended action ${index + 1}`;
}

function SummaryOverview({
  result,
  reportStatus,
}: {
  result: Record<string, unknown>;
  reportStatus: string;
}) {
  const details = isRecord(result.details) ? result.details : {};
  const correction = isRecord(details.assessment_correction)
    ? details.assessment_correction
    : {};
  const assessment =
    pickText(correction.verified_assessment) ??
    pickText(details.assessment) ??
    pickText(details.llm_assessment) ??
    "—";
  const status = pickText(result.status) ?? reportStatus;
  const agentId = pickText(result.agent_id) ?? "—";
  const eventCount =
    typeof details.event_count === "number"
      ? String(details.event_count)
      : "—";
  const window = isRecord(details.time_window) ? details.time_window : {};
  const missingEvidence = Array.isArray(details.missing_evidence)
    ? details.missing_evidence.filter(
        (item): item is string =>
          typeof item === "string" && item.trim().length > 0,
      )
    : [];

  const overview = [
    { label: "Status", value: status },
    { label: "Assessment", value: assessment },
    { label: "Agent ID", value: agentId },
    { label: "Event Count", value: eventCount },
    { label: "Time Window", value: formatTimeWindow(window.start, window.end) },
  ];

  return (
    <div className="space-y-3">
      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {overview.map((item) => (
          <div
            key={item.label}
            className="rounded-xl border border-line bg-surface px-3.5 py-3"
          >
            <dt className="text-[11px] font-medium text-ink-muted">
              {item.label}
            </dt>
            <dd className="mt-1 break-words text-sm font-medium text-ink">
              {item.value}
            </dd>
          </div>
        ))}
      </dl>
      <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
        <p className="text-[11px] font-medium text-ink-muted">
          Missing Evidence
        </p>
        {missingEvidence.length === 0 ? (
          <p className="mt-1 text-sm text-ink-muted">None recorded.</p>
        ) : (
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-sm text-ink">
            {missingEvidence.map((item, index) => (
              <li key={index}>{item}</li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function DetailList({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data);
  if (entries.length === 0) {
    return <p className="text-sm text-ink-muted">No details recorded.</p>;
  }
  return (
    <dl className="space-y-2.5">
      {entries.map(([key, value]) => (
        <div key={key} className="grid gap-1 sm:grid-cols-[11rem_1fr]">
          <dt className="text-xs font-medium text-ink-muted">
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
        className="flex w-full items-center justify-between px-5 py-3.5 text-left transition-colors hover:bg-surface-raised/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent"
      >
        <span className="flex items-center gap-2 text-sm font-semibold text-white">
          <span>{title}</span>
          <span className="rounded-full border border-line-strong bg-surface px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-ink-muted">
            {count}
          </span>
        </span>
        <span className="text-xs font-medium text-accent">
          {open ? "Collapse" : "Expand"}
        </span>
      </button>
      {open && (
        <div className="soc-panel-enter space-y-3 border-t border-line px-5 py-4">{children}</div>
      )}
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

  const title = actionTitle(action, index);
  const rationale =
    typeof action === "object" &&
    action !== null &&
    !Array.isArray(action) &&
    typeof action.rationale === "string"
      ? action.rationale
      : null;

  return (
    <div className="rounded-xl border border-line bg-surface p-4 transition-colors hover:border-line-strong">
      <p className="text-sm font-semibold text-white">{title}</p>
      {rationale && (
        <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">{rationale}</p>
      )}
      {decision && (
        <p
          className={`mt-2.5 inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
            decision === "approved"
              ? "border-sev-low/35 bg-sev-low/10 text-sev-low"
              : "border-line-strong bg-surface-raised text-ink-muted"
          }`}
        >
          {decision === "approved"
            ? "Approved (this session)"
            : "Dismissed (this session)"}
        </p>
      )}
      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          className="soc-button soc-button-primary px-3 py-1.5 text-xs"
          onClick={() => decide(investigationId, index, "approved")}
        >
          Approve
        </button>
        <button
          type="button"
          className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
          onClick={() => decide(investigationId, index, "dismissed")}
        >
          Dismiss
        </button>
        {decision && (
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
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
      <div className="mx-auto w-full max-w-5xl space-y-4">
        <div className="h-8 w-56 rounded bg-surface-raised motion-safe:animate-pulse" />
        <div className="h-40 rounded-xl bg-surface-raised motion-safe:animate-pulse" />
        <div className="h-40 rounded-xl bg-surface-raised motion-safe:animate-pulse" />
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="mx-auto w-full max-w-2xl">
        <div className="soc-card border-sev-critical/45 bg-sev-critical/10 p-6 text-center">
          <p className="text-sm font-semibold text-sev-critical">
            {error ?? "Report unavailable"}
          </p>
          <div className="mt-4 flex flex-wrap justify-center gap-2.5">
            <Link to="/investigations" className="soc-button soc-button-ghost text-xs">
              Back to investigations
            </Link>
            <Link to="/alerts" className="soc-button soc-button-ghost text-xs">
              Back to alerts
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const confidence =
    report.confidence === null ? "—" : `${Math.round(report.confidence * 100)}%`;

  const summaryResults: Record<string, unknown>[] = Array.isArray(
    report.results,
  )
    ? report.results.filter(isRecord)
    : isRecord(report.results) && Object.keys(report.results).length > 0
      ? [report.results]
      : [];

  return (
    <div className="mx-auto w-full max-w-5xl space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
            <Link to="/alerts" className="transition-colors hover:text-ink">
              ← Back to alerts
            </Link>
            <span aria-hidden="true">·</span>
            <Link to="/investigations" className="transition-colors hover:text-ink">
              All investigations
            </Link>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-white">
              Investigation report
            </h1>
            <StatusBadge status={report.status} />
            <span className="rounded-full border border-accent/35 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-accent">
              Confidence {confidence}
            </span>
          </div>
          <p className="mt-1.5 font-mono text-xs text-ink-muted">
            {report.investigation_id} · alert {report.alert_id}
          </p>
        </div>
        <button
          type="button"
          className="soc-button soc-button-ghost no-print"
          onClick={() => window.print()}
        >
          Export PDF
        </button>
      </div>

      {/* Executive Synthesis */}
      <section className="soc-card border-accent/35 bg-surface-raised/35 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm font-semibold text-white">
            Executive Synthesis
          </p>
          <span className="rounded-full border border-line-strong bg-surface px-2.5 py-0.5 text-[11px] tabular-nums text-ink-muted">
            {report.findings.length} finding{report.findings.length === 1 ? "" : "s"} ·{" "}
            {report.evidence.length} evidence item{report.evidence.length === 1 ? "" : "s"}
          </span>
        </div>
        <p className="mt-2.5 text-sm leading-relaxed text-ink">
          {(() => {
            const first = summaryResults[0];
            const details = first && isRecord(first.details) ? first.details : {};
            const correction = isRecord(details.assessment_correction)
              ? details.assessment_correction
              : {};
            const narrative =
              pickText(correction.verified_assessment) ??
              pickText(details.assessment) ??
              pickText(details.llm_assessment) ??
              pickText(first?.summary);
            if (narrative) {
              return narrative;
            }
            return `Investigation ${report.investigation_id} for alert ${report.alert_id} finished with status "${report.status}" (${confidence} confidence), recording ${report.findings.length} finding(s) and ${report.evidence.length} evidence item(s).`;
          })()}
        </p>
      </section>

      {/* Summary */}
      <section className="soc-card p-5">
        <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">Summary</h2>
          <span className="rounded-full border border-accent/30 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-accent">
            Confidence {confidence}
          </span>
        </div>
        {summaryResults.length === 0 ? (
          <p className="text-sm text-ink-muted">No summary was recorded.</p>
        ) : (
          <div className="space-y-4">
            {summaryResults.map((result, index) => (
              <SummaryOverview
                key={index}
                result={result}
                reportStatus={report.status}
              />
            ))}
          </div>
        )}
      </section>

      {/* Findings */}
      <section className="soc-card p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Findings</h2>
          <span className="font-mono text-xs tabular-nums text-ink-muted">
            {report.findings.length}
          </span>
        </div>
        {report.findings.length === 0 ? (
          <p className="text-sm text-ink-muted">No findings were recorded.</p>
        ) : (
          <ul className="space-y-3">
            {report.findings.map((finding, index) => (
              <li
                key={index}
                className="rounded-xl border border-line bg-surface px-4 py-3"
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

      {/* Evidence */}
      <section className="soc-card p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Evidence</h2>
          <span className="font-mono text-xs tabular-nums text-ink-muted">
            {report.evidence.length}
          </span>
        </div>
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
                  className="rounded-xl border border-line bg-surface px-4 py-3"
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

      {/* Recommended Actions */}
      <section className="soc-card p-5">
        <h2 className="mb-1 text-sm font-semibold text-white">
          Recommended actions
        </h2>
        <p className="mb-3.5 text-xs text-ink-muted">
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
                className="rounded-xl border border-line bg-surface px-4 py-3"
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
                className="rounded-xl border border-line bg-surface px-4 py-3"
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

      <details className="soc-card overflow-hidden">
        <summary className="cursor-pointer px-5 py-3.5 text-sm font-semibold text-white transition-colors hover:bg-surface-raised/50">
          Raw Telemetry
        </summary>
        <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all border-t border-line px-5 py-4 font-mono text-[11px] text-ink-muted">
          {JSON.stringify(report.results, null, 2)}
        </pre>
      </details>
    </div>
  );
}
