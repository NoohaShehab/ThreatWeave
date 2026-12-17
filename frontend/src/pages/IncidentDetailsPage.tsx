import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { IncidentStatusBadge } from "../components/IncidentStatusBadge";
import { SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge } from "../components/StatusBadge";
import { useAuthStore } from "../stores/auth";
import { useIncidentsStore } from "../stores/incidents";
import type {
  ActionExecutionRecord,
  ApprovalStatus,
  IncidentActionItem,
  IncidentStatus,
  InvestigationStatus,
} from "../types/api";

const INCIDENT_STATUS_OPTIONS: Array<{ value: IncidentStatus; label: string }> = [
  { value: "OPEN", label: "Open" },
  { value: "INVESTIGATING", label: "Investigating" },
  { value: "UNCERTAIN", label: "Uncertain" },
  { value: "CLOSED", label: "Closed" },
  { value: "MERGED", label: "Merged" },
];

function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(parsed);
}

function renderAny(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return JSON.stringify(value, null, 2);
}

const approvalBadgeStyles: Record<ApprovalStatus, string> = {
  PENDING_APPROVAL: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  APPROVED: "border-accent/40 bg-accent/10 text-accent",
  EXECUTED: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  REJECTED: "border-line-strong bg-surface-raised text-ink-muted",
  FAILED: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  CANCELLED: "border-line-strong bg-surface-raised text-ink-muted",
};

function IncidentActionsSection({
  incidentId,
  actions,
  executions,
  fallbackActions,
  loading,
  pendingActionId,
  feedback,
  canDecide,
  onApprove,
  onReject,
  onRollback,
  onDismissFeedback,
}: {
  incidentId: string;
  actions: IncidentActionItem[];
  executions: ActionExecutionRecord[];
  fallbackActions: Array<Record<string, unknown>>;
  loading: boolean;
  pendingActionId: string | null;
  feedback: { kind: "success" | "error"; message: string } | null;
  canDecide: boolean;
  onApprove: (incidentId: string, actionId: string, reason?: string) => Promise<void>;
  onReject: (incidentId: string, actionId: string, reason?: string) => Promise<void>;
  onRollback: (incidentId: string, actionId: string, reason?: string) => Promise<void>;
  onDismissFeedback: () => void;
}) {
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const execByActionId = new Map<string, ActionExecutionRecord>();
  for (const exec of executions) {
    if (!execByActionId.has(exec.action_id)) {
      execByActionId.set(exec.action_id, exec);
    }
  }

  const displayActions: IncidentActionItem[] =
    actions.length > 0
      ? actions
      : fallbackActions.map((raw, idx) => ({
          action_id: String(raw.action_id ?? `ACT-${idx + 1}`),
          action_type: String(raw.action_type ?? "CONTAINMENT_REVIEW"),
          name: typeof raw.name === "string" ? raw.name : undefined,
          description: String(
            raw.description ?? raw.title ?? raw.action_type ?? "Recommended action",
          ),
          target: String(raw.target ?? "—"),
          reason: String(raw.reason ?? ""),
          approval_status: (raw.approval_status as ApprovalStatus) ?? "PENDING_APPROVAL",
          approved_by:
            typeof raw.approved_by === "string" ? raw.approved_by : null,
          decision_reason:
            typeof raw.decision_reason === "string" ? raw.decision_reason : null,
        }));

  return (
    <section className="soc-card p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-white">
            Recommended Actions &amp; Response ({displayActions.length})
          </h2>
          <p className="mt-0.5 text-xs text-ink-muted">
            Approve to dispatch to the Response Agent, reject, or roll back
            executed containment actions.
          </p>
        </div>
        {loading && (
          <span className="text-xs text-ink-muted">Syncing actions…</span>
        )}
      </div>

      {feedback && (
        <div
          role={feedback.kind === "error" ? "alert" : "status"}
          aria-live="polite"
          className={`mb-4 flex items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
            feedback.kind === "error"
              ? "border-sev-critical/45 bg-sev-critical/10 text-sev-critical"
              : "border-sev-low/45 bg-sev-low/10 text-sev-low"
          }`}
        >
          <span>{feedback.message}</span>
          <button
            type="button"
            onClick={onDismissFeedback}
            className="rounded px-1.5 py-0.5 text-ink-muted transition-colors hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            Dismiss
          </button>
        </div>
      )}

      {displayActions.length === 0 ? (
        <p className="text-sm text-ink-muted">No recommended actions.</p>
      ) : (
        <div className="space-y-3">
          {displayActions.map((action) => {
            const exec = execByActionId.get(action.action_id);
            const effectiveStatus =
              exec?.approval_status ?? action.approval_status ?? "PENDING_APPROVAL";
            const isBusy = pendingActionId === action.action_id;
            const canApproveOrReject =
              effectiveStatus === "PENDING_APPROVAL" ||
              effectiveStatus === "FAILED";
            const canRollback =
              effectiveStatus === "EXECUTED" &&
              Boolean(exec?.rollback?.supported) &&
              !exec?.rollback?.rolled_back;

            return (
              <div
                key={action.action_id}
                className="rounded-xl border border-line bg-surface p-4 text-xs transition-colors hover:border-line-strong"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] font-semibold text-accent">
                        {action.action_id}
                      </span>
                      <span className="rounded-md border border-line bg-surface-raised px-2 py-0.5 font-mono text-[11px] text-ink-muted">
                        {action.action_type}
                      </span>
                      <span className="font-mono text-[11px] text-ink">
                        target: {action.target}
                      </span>
                    </div>
                    <p className="mt-2 text-sm font-semibold text-white">
                      {action.name || action.description}
                    </p>
                    {action.name && action.description !== action.name && (
                      <p className="mt-1 text-ink-muted">
                        {action.description}
                      </p>
                    )}
                    {action.reason && (
                      <p className="mt-1 text-ink-muted">
                        Reason: {action.reason}
                      </p>
                    )}
                  </div>
                  <span
                    className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                      approvalBadgeStyles[effectiveStatus] ??
                      "border-line-strong bg-surface-raised text-ink-muted"
                    }`}
                  >
                    {effectiveStatus.replace(/_/g, " ")}
                  </span>
                </div>

                {(action.approved_by || action.decision_reason) && (
                  <p className="mt-2.5 text-[11px] text-ink-muted">
                    {action.approved_by ? `By ${action.approved_by}` : ""}
                    {action.approved_by && action.decision_reason ? " · " : ""}
                    {action.decision_reason ?? ""}
                  </p>
                )}

                {exec && (
                  <div className="mt-3 rounded-xl border border-line/80 bg-surface-elevated p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-white">
                        Execution ({exec.mode})
                      </span>
                      <span className="font-mono text-[11px] text-ink-muted">
                        {exec.execution_id}
                      </span>
                    </div>
                    {exec.summary && (
                      <p className="mt-1.5 text-ink">{exec.summary}</p>
                    )}
                    {exec.error && (
                      <p className="mt-1.5 text-sev-critical">{exec.error}</p>
                    )}
                    {exec.tool_calls.length > 0 && (
                      <ul className="mt-2.5 space-y-2">
                        {exec.tool_calls.map((tc, idx) => (
                          <li
                            key={idx}
                            className="rounded-lg border border-line bg-surface px-3 py-2 font-mono text-[11px]"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-ink">
                                {tc.tool_name} ({tc.mode})
                              </span>
                              <span
                                className={`tabular-nums ${
                                  tc.success ? "text-sev-low" : "text-sev-critical"
                                }`}
                              >
                                {tc.success ? "OK" : "FAILED"} ·{" "}
                                {Math.round(tc.duration_ms)}ms
                              </span>
                            </div>
                            {tc.command_preview && (
                              <p className="mt-1 break-all text-accent">
                                $ {tc.command_preview}
                              </p>
                            )}
                            {tc.stdout && (
                              <pre className="mt-1 max-h-24 overflow-auto whitespace-pre-wrap text-ink-muted">
                                {tc.stdout}
                              </pre>
                            )}
                            {tc.stderr && (
                              <pre className="mt-1 max-h-24 overflow-auto whitespace-pre-wrap text-sev-critical">
                                {tc.stderr}
                              </pre>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                    {exec.rollback?.rolled_back && (
                      <p className="mt-2 text-[11px] text-sev-medium">
                        Rolled back by {exec.rollback.rolled_back_by ?? "analyst"}
                        {exec.rollback.rollback_reason
                          ? `: ${exec.rollback.rollback_reason}`
                          : ""}
                      </p>
                    )}
                  </div>
                )}

                {canDecide && (canApproveOrReject || canRollback) && (
                  <div className="mt-3.5 flex flex-wrap items-center gap-2 border-t border-line/70 pt-3">
                    <label htmlFor={`action-note-${action.action_id}`} className="sr-only">
                      Decision or rollback note for {action.action_id}
                    </label>
                    <input
                      id={`action-note-${action.action_id}`}
                      type="text"
                      autoComplete="off"
                      className="soc-input max-w-sm py-1.5 text-xs"
                      placeholder="Decision / rollback note (optional)…"
                      value={reasons[action.action_id] ?? ""}
                      onChange={(e) =>
                        setReasons((prev) => ({
                          ...prev,
                          [action.action_id]: e.target.value,
                        }))
                      }
                      disabled={isBusy}
                    />
                    {canApproveOrReject && (
                      <>
                        <button
                          type="button"
                          className="soc-button soc-button-primary px-3 py-1.5 text-xs"
                          disabled={isBusy}
                          onClick={() =>
                            void onApprove(
                              incidentId,
                              action.action_id,
                              reasons[action.action_id],
                            )
                          }
                        >
                          {isBusy ? "Executing…" : "Approve & Execute"}
                        </button>
                        <button
                          type="button"
                          className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
                          disabled={isBusy}
                          onClick={() =>
                            void onReject(
                              incidentId,
                              action.action_id,
                              reasons[action.action_id],
                            )
                          }
                        >
                          Reject
                        </button>
                      </>
                    )}
                    {canRollback && (
                      <button
                        type="button"
                        className="soc-button soc-button-ghost border-sev-medium/50 px-3 py-1.5 text-xs text-sev-medium"
                        disabled={isBusy}
                        onClick={() =>
                          void onRollback(
                            incidentId,
                            action.action_id,
                            reasons[action.action_id],
                          )
                        }
                      >
                        {isBusy ? "Rolling back…" : "Rollback"}
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function IncidentDetailsPage() {
  const { incidentId = "" } = useParams();
  const canUpdateIncidentStatus = useAuthStore(
    (state) => state.canUpdateIncidentStatus,
  );

  const detail = useIncidentsStore((state) => state.detail);
  const loadingDetail = useIncidentsStore((state) => state.loadingDetail);
  const detailError = useIncidentsStore((state) => state.detailError);
  const detailNotFound = useIncidentsStore((state) => state.detailNotFound);
  const updatingStatus = useIncidentsStore((state) => state.updatingStatus);
  const updateError = useIncidentsStore((state) => state.updateError);
  const updateSuccess = useIncidentsStore((state) => state.updateSuccess);
  const fetchIncidentDetail = useIncidentsStore(
    (state) => state.fetchIncidentDetail,
  );
  const updateIncidentStatus = useIncidentsStore(
    (state) => state.updateIncidentStatus,
  );
  const clearUpdateFeedback = useIncidentsStore(
    (state) => state.clearUpdateFeedback,
  );
  const actions = useIncidentsStore((state) => state.actions);
  const executions = useIncidentsStore((state) => state.executions);
  const loadingActions = useIncidentsStore((state) => state.loadingActions);
  const actionPendingId = useIncidentsStore((state) => state.actionPendingId);
  const actionFeedback = useIncidentsStore((state) => state.actionFeedback);
  const fetchIncidentActions = useIncidentsStore(
    (state) => state.fetchIncidentActions,
  );
  const approveIncidentAction = useIncidentsStore(
    (state) => state.approveIncidentAction,
  );
  const rejectIncidentAction = useIncidentsStore(
    (state) => state.rejectIncidentAction,
  );
  const rollbackIncidentAction = useIncidentsStore(
    (state) => state.rollbackIncidentAction,
  );
  const clearActionFeedback = useIncidentsStore(
    (state) => state.clearActionFeedback,
  );

  const [selectedStatus, setSelectedStatus] = useState<IncidentStatus>("OPEN");
  const [statusReason, setStatusReason] = useState("");

  useEffect(() => {
    if (incidentId) {
      void fetchIncidentDetail(incidentId);
      void fetchIncidentActions(incidentId);
    }
  }, [incidentId, fetchIncidentDetail, fetchIncidentActions]);

  useEffect(() => {
    if (detail) {
      setSelectedStatus(detail.status);
    }
  }, [detail]);

  const handleStatusSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!detail) return;
    const updated = await updateIncidentStatus(
      detail.incident_id,
      selectedStatus,
      statusReason,
    );
    if (updated) {
      setStatusReason("");
    }
  };

  if (loadingDetail) {
    return (
      <div className="mx-auto w-full max-w-6xl space-y-4">
        <div className="h-8 w-56 rounded bg-surface-raised motion-safe:animate-pulse" />
        <div className="h-44 rounded-xl bg-surface-raised motion-safe:animate-pulse" />
        <div className="h-44 rounded-xl bg-surface-raised motion-safe:animate-pulse" />
      </div>
    );
  }

  if (detailError || !detail) {
    return (
      <div className="mx-auto w-full max-w-2xl">
        <div className="soc-card border-sev-critical/45 bg-sev-critical/10 p-6 text-center">
          <p className="text-base font-semibold text-sev-critical">
            {detailNotFound
              ? `Incident ${incidentId} was not found`
              : detailError ?? "Unable to load incident details"}
          </p>
          <p className="mt-1 text-sm text-ink-muted">
            {detailNotFound
              ? "It may not exist in PostgreSQL or the ID may be incorrect."
              : "Check backend connectivity and try again."}
          </p>
          <div className="mt-4 flex justify-center gap-3">
            <Link to="/incidents" className="soc-button soc-button-ghost">
              Back to incidents
            </Link>
            {!detailNotFound && incidentId && (
              <button
                type="button"
                className="soc-button soc-button-primary"
                onClick={() => void fetchIncidentDetail(incidentId)}
              >
                Retry
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto w-full max-w-6xl space-y-5">
      {/* Header Summary Card */}
      <div className="soc-card border-t-2 border-t-accent/50 p-5">
        <Link
          to="/incidents"
          className="inline-flex items-center text-xs text-ink-muted transition-colors hover:text-ink"
        >
          ← Back to incidents
        </Link>
        <div className="mt-2.5 flex flex-wrap items-center gap-2.5">
          <span className="font-mono text-sm font-semibold text-accent">
            {detail.incident_id}
          </span>
          <SeverityBadge severity={detail.severity} />
          <IncidentStatusBadge status={detail.status} />
          <span className="rounded-full border border-accent/35 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-accent">
            Confidence {Math.round(detail.confidence * 100)}%
          </span>
        </div>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-white">
          {detail.title}
        </h1>
        <p className="mt-1.5 text-xs tabular-nums text-ink-muted">
          Created {formatTimestamp(detail.created_at)} · Updated{" "}
          {formatTimestamp(detail.updated_at)}
          {detail.first_observed_time &&
            ` · Observed ${formatTimestamp(detail.first_observed_time)} → ${formatTimestamp(detail.last_observed_time)}`}
        </p>
      </div>

      {/* Update Incident Status control (RBAC-gated) */}
      {canUpdateIncidentStatus && (
        <section
          className="soc-card p-5"
          aria-label="Update Incident Status"
        >
          <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Update Incident Status
              </h2>
              <p className="mt-0.5 text-xs text-ink-muted">
                Changes are persisted in PostgreSQL and recorded in the incident
                audit history.
              </p>
            </div>
          </div>

          {updateSuccess && (
            <div
              role="status"
              aria-live="polite"
              className="mb-3.5 flex items-center justify-between gap-2 rounded-xl border border-sev-low/45 bg-sev-low/10 px-3.5 py-2.5 text-xs text-sev-low"
            >
              <span>{updateSuccess}</span>
              <button
                type="button"
                onClick={clearUpdateFeedback}
                className="text-ink-muted hover:text-ink"
              >
                Dismiss
              </button>
            </div>
          )}

          {updateError && (
            <div
              role="alert"
              className="mb-3.5 flex items-center justify-between gap-2 rounded-xl border border-sev-critical/45 bg-sev-critical/10 px-3.5 py-2.5 text-xs text-sev-critical"
            >
              <span>{updateError}</span>
              <button
                type="button"
                onClick={clearUpdateFeedback}
                className="text-ink-muted hover:text-ink"
              >
                Dismiss
              </button>
            </div>
          )}

          <form
            onSubmit={handleStatusSubmit}
            className="grid grid-cols-1 gap-3 md:grid-cols-12"
          >
            <div className="md:col-span-3">
              <label
                htmlFor="incident-status-select"
                className="mb-1.5 block text-xs font-medium text-ink-muted"
              >
                Status
              </label>
              <select
                id="incident-status-select"
                className="soc-input"
                value={selectedStatus}
                onChange={(event) =>
                  setSelectedStatus(event.target.value as IncidentStatus)
                }
                disabled={updatingStatus}
              >
                {INCIDENT_STATUS_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="md:col-span-7">
              <label
                htmlFor="incident-status-reason"
                className="mb-1.5 block text-xs font-medium text-ink-muted"
              >
                Status note (optional)
              </label>
              <input
                id="incident-status-reason"
                type="text"
                autoComplete="off"
                className="soc-input"
                placeholder="Reason for status change (e.g. Contained host, verified false positive)…"
                value={statusReason}
                onChange={(event) => setStatusReason(event.target.value)}
                disabled={updatingStatus}
                maxLength={500}
              />
            </div>
            <div className="flex items-end md:col-span-2">
              <button
                type="submit"
                className="soc-button soc-button-primary w-full"
                disabled={updatingStatus}
              >
                {updatingStatus ? "Updating…" : "Update status"}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Overview & Assessment */}
      <section className="soc-card space-y-4 p-5">
        <h2 className="text-sm font-semibold text-white">Incident Overview</h2>
        <p className="whitespace-pre-wrap text-sm leading-relaxed text-ink">
          {detail.summary || "No summary recorded."}
        </p>

        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
            <dt className="text-[11px] font-medium text-ink-muted">
              Linked Alerts
            </dt>
            <dd className="mt-1 text-lg font-semibold tabular-nums text-white">
              {detail.linked_alerts_count}
            </dd>
          </div>
          <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
            <dt className="text-[11px] font-medium text-ink-muted">
              Linked Investigations
            </dt>
            <dd className="mt-1 text-lg font-semibold tabular-nums text-white">
              {detail.linked_investigations_count}
            </dd>
          </div>
          <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
            <dt className="text-[11px] font-medium text-ink-muted">
              Agent Sources
            </dt>
            <dd className="mt-1 text-sm font-medium text-ink">
              {detail.agent_sources.length > 0
                ? detail.agent_sources.join(", ")
                : "—"}
            </dd>
          </div>
          <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
            <dt className="text-[11px] font-medium text-ink-muted">
              Confidence Rationale
            </dt>
            <dd className="mt-1 text-xs leading-relaxed text-ink">
              {detail.confidence_rationale || "—"}
            </dd>
          </div>
        </dl>

        {detail.impact_assessment && (
          <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
            <p className="text-[11px] font-medium text-ink-muted">
              Impact Assessment
            </p>
            <p className="mt-1 text-sm leading-relaxed text-ink">
              {detail.impact_assessment}
            </p>
          </div>
        )}

        {detail.cross_agent_analysis && (
          <div className="rounded-xl border border-line bg-surface px-3.5 py-3">
            <p className="text-[11px] font-medium text-ink-muted">
              Cross-Agent Analysis
            </p>
            <p className="mt-1 text-sm leading-relaxed text-ink">
              {detail.cross_agent_analysis}
            </p>
          </div>
        )}

        {detail.confirmed_facts.length > 0 && (
          <div>
            <p className="mb-1.5 text-xs font-semibold text-white">
              Confirmed Facts
            </p>
            <ul className="list-disc space-y-1 pl-5 text-sm text-ink">
              {detail.confirmed_facts.map((fact, idx) => (
                <li key={idx}>{fact}</li>
              ))}
            </ul>
          </div>
        )}

        {detail.hypotheses.length > 0 && (
          <div>
            <p className="mb-1.5 text-xs font-semibold text-white">
              Hypotheses
            </p>
            <ul className="list-disc space-y-1 pl-5 text-sm text-ink-muted">
              {detail.hypotheses.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        )}

        {detail.missing_information.length > 0 && (
          <div>
            <p className="mb-1.5 text-xs font-semibold text-white">
              Missing Information
            </p>
            <ul className="list-disc space-y-1 pl-5 text-sm text-ink-muted">
              {detail.missing_information.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* Linked Alerts */}
      <section className="soc-card overflow-hidden">
        <div className="border-b border-line bg-surface-sidebar/50 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-white">
            Linked Alerts ({detail.linked_alerts.length || detail.alert_ids.length})
          </h2>
        </div>
        {detail.linked_alerts.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[44rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line bg-surface/60 text-[11px] font-medium uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-3">Alert ID</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Source → Target</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3 text-right">Report</th>
                </tr>
              </thead>
              <tbody>
                {detail.linked_alerts.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className="border-b border-line/60 transition-colors last:border-0 hover:bg-surface-raised/45"
                  >
                    <td className="px-4 py-3 font-mono text-xs font-medium text-accent">
                      {alert.alert_id}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="px-4 py-3 text-xs text-ink">
                      {alert.alert_type}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-ink">
                      {alert.source_ip} → {alert.target ?? "unknown"}
                    </td>
                    <td className="px-4 py-3 text-xs tabular-nums text-ink-muted">
                      {formatTimestamp(alert.event_timestamp)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {alert.investigation_id ? (
                        <Link
                          to={`/investigations/${alert.investigation_id}`}
                          className="soc-button soc-button-ghost px-2.5 py-1 text-xs"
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
        ) : detail.alert_ids.length > 0 ? (
          <div className="flex flex-wrap gap-2 p-5">
            {detail.alert_ids.map((aid) => (
              <span
                key={aid}
                className="rounded-lg border border-line bg-surface px-2.5 py-1 font-mono text-xs text-ink"
              >
                {aid}
              </span>
            ))}
          </div>
        ) : (
          <p className="p-5 text-sm text-ink-muted">No linked alerts recorded.</p>
        )}
      </section>

      {/* Linked Investigations & Findings */}
      <section className="soc-card p-5">
        <h2 className="mb-3.5 text-sm font-semibold text-white">
          Linked Investigations &amp; Findings (
          {detail.linked_investigations.length || detail.investigation_ids.length})
        </h2>
        {detail.linked_investigations.length > 0 ? (
          <div className="space-y-3">
            {detail.linked_investigations.map((inv) => (
              <div
                key={inv.investigation_id}
                className="rounded-xl border border-line bg-surface p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-xs font-semibold text-white">
                      {inv.investigation_id}
                    </span>
                    <StatusBadge status={inv.status as InvestigationStatus} />
                    <span className="font-mono text-xs text-ink-muted">
                      Alert {inv.alert_id}
                    </span>
                    {inv.confidence !== null && (
                      <span className="text-xs tabular-nums text-accent">
                        {Math.round(inv.confidence * 100)}% confidence
                      </span>
                    )}
                  </div>
                  <Link
                    to={`/investigations/${inv.investigation_id}`}
                    className="soc-button soc-button-ghost px-3 py-1 text-xs"
                  >
                    Open investigation report
                  </Link>
                </div>
                {inv.findings.length > 0 && (
                  <ul className="mt-2.5 list-disc space-y-1 pl-5 text-xs text-ink-muted">
                    {inv.findings.map((finding, idx) => (
                      <li key={idx}>{renderAny(finding)}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        ) : detail.investigation_ids.length > 0 ? (
          <div className="flex flex-wrap gap-2">
            {detail.investigation_ids.map((invId) => (
              <Link
                key={invId}
                to={`/investigations/${invId}`}
                className="soc-button soc-button-ghost px-3 py-1 font-mono text-xs"
              >
                {invId}
              </Link>
            ))}
          </div>
        ) : (
          <p className="text-sm text-ink-muted">
            No linked investigations recorded.
          </p>
        )}
      </section>

      {/* Attack Chain & Timeline */}
      {(detail.attack_chain.length > 0 || detail.timeline.length > 0) && (
        <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="soc-card p-5">
            <h2 className="mb-3.5 text-sm font-semibold text-white">
              Attack Chain ({detail.attack_chain.length})
            </h2>
            {detail.attack_chain.length === 0 ? (
              <p className="text-sm text-ink-muted">No attack chain steps.</p>
            ) : (
              <ol className="space-y-2.5">
                {detail.attack_chain.map((step, idx) => (
                  <li
                    key={idx}
                    className="rounded-xl border border-line bg-surface px-3.5 py-2.5 text-xs"
                  >
                    <p className="font-semibold text-white">
                      Step {String(step.order ?? idx + 1)} ·{" "}
                      {String(step.agent_source ?? "agent")}
                    </p>
                    <p className="mt-1 text-ink-muted">
                      {String(step.description ?? renderAny(step))}
                    </p>
                  </li>
                ))}
              </ol>
            )}
          </div>

          <div className="soc-card p-5">
            <h2 className="mb-3.5 text-sm font-semibold text-white">
              Timeline ({detail.timeline.length})
            </h2>
            {detail.timeline.length === 0 ? (
              <p className="text-sm text-ink-muted">No timeline entries.</p>
            ) : (
              <ul className="space-y-2.5">
                {detail.timeline.map((entry, idx) => (
                  <li
                    key={idx}
                    className="rounded-xl border border-line bg-surface px-3.5 py-2.5 text-xs"
                  >
                    <p className="font-mono text-[11px] tabular-nums text-accent">
                      {formatTimestamp(
                        (entry.event_time ?? entry.ingestion_time) as
                          | string
                          | undefined,
                      )}{" "}
                      · {String(entry.agent_id ?? "")}
                    </p>
                    <p className="mt-1 text-ink">
                      {String(entry.description ?? renderAny(entry))}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}

      {/* Recommended Actions & Response Execution */}
      <IncidentActionsSection
        incidentId={detail.incident_id}
        actions={actions}
        executions={executions}
        fallbackActions={detail.recommended_actions}
        loading={loadingActions}
        pendingActionId={actionPendingId}
        feedback={actionFeedback}
        canDecide={canUpdateIncidentStatus}
        onApprove={approveIncidentAction}
        onReject={rejectIncidentAction}
        onRollback={rollbackIncidentAction}
        onDismissFeedback={clearActionFeedback}
      />

      {/* Audit History */}
      <section className="soc-card p-5">
        <h2 className="mb-3.5 text-sm font-semibold text-white">
          Audit History ({detail.audit_history.length})
        </h2>
        {detail.audit_history.length === 0 ? (
          <p className="text-sm text-ink-muted">No audit entries recorded.</p>
        ) : (
          <ul className="space-y-2">
            {detail.audit_history.map((entry, idx) => (
              <li
                key={idx}
                className="flex flex-wrap items-start justify-between gap-2 rounded-xl border border-line bg-surface px-3.5 py-2.5 text-xs"
              >
                <div>
                  <span className="font-semibold text-white">{entry.action}</span>
                  <span className="mx-1.5 text-ink-muted">·</span>
                  <span className="text-ink-muted">{entry.reason}</span>
                </div>
                <span className="font-mono text-[11px] tabular-nums text-ink-muted">
                  {formatTimestamp(entry.timestamp)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
