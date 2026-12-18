import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { TechnicalDetailsDrawer } from "../components/TechnicalDetailsDrawer";
import { CorrelatedRecordsPanel } from "../features/incidents/CorrelatedRecordsPanel";
import { IncidentAssessmentGrid } from "../features/incidents/IncidentAssessmentGrid";
import { IncidentHeader } from "../features/incidents/IncidentHeader";
import { IncidentTimelineChain } from "../features/incidents/IncidentTimelineChain";
import { RecommendedActionCard } from "../features/response/RecommendedActionCard";
import { useAuthStore } from "../stores/auth";
import { useIncidentsStore } from "../stores/incidents";
import type {
  ActionExecutionRecord,
  ApprovalStatus,
  IncidentActionItem,
  IncidentStatus,
} from "../types/api";
import { formatTimestamp } from "../utils/socLabels";

const INCIDENT_STATUS_OPTIONS: Array<{ value: IncidentStatus; label: string }> = [
  { value: "OPEN", label: "Open" },
  { value: "INVESTIGATING", label: "Investigating" },
  { value: "UNCERTAIN", label: "Uncertain" },
  { value: "CLOSED", label: "Closed" },
  { value: "MERGED", label: "Merged" },
];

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
  const [expandEpoch, setExpandEpoch] = useState(0);
  const [expandAllTarget, setExpandAllTarget] = useState(false);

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

  const handleToggleExpandAll = () => {
    setExpandAllTarget((prev) => !prev);
    setExpandEpoch((n) => n + 1);
  };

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

  const execByActionId = new Map<string, ActionExecutionRecord>();
  for (const exec of executions) {
    if (!execByActionId.has(exec.action_id)) {
      execByActionId.set(exec.action_id, exec);
    }
  }

  const displayActions: IncidentActionItem[] =
    actions.length > 0
      ? actions
      : detail.recommended_actions.map((raw, idx) => ({
          action_id: String(raw.action_id ?? `ACT-${idx + 1}`),
          action_type: String(raw.action_type ?? "CONTAINMENT_REVIEW"),
          name: typeof raw.name === "string" ? raw.name : undefined,
          description: String(
            raw.description ?? raw.title ?? raw.action_type ?? "Recommended action",
          ),
          target: String(raw.target ?? "—"),
          reason: String(raw.reason ?? ""),
          expected_benefit:
            typeof raw.expected_benefit === "string" ? raw.expected_benefit : undefined,
          risks: Array.isArray(raw.risks)
            ? raw.risks.filter((r): r is string => typeof r === "string")
            : undefined,
          prerequisites: Array.isArray(raw.prerequisites)
            ? raw.prerequisites.filter((p): p is string => typeof p === "string")
            : undefined,
          confidence:
            typeof raw.confidence === "number" ? raw.confidence : undefined,
          approval_status: (raw.approval_status as ApprovalStatus) ?? "PENDING_APPROVAL",
          approved_by:
            typeof raw.approved_by === "string" ? raw.approved_by : null,
          decision_reason:
            typeof raw.decision_reason === "string" ? raw.decision_reason : null,
          decided_at:
            typeof raw.decided_at === "string" ? raw.decided_at : null,
        }));

  return (
    <div className="mx-auto w-full max-w-6xl space-y-5">
      <IncidentHeader
        detail={detail}
        expandAllTarget={expandAllTarget}
        onToggleExpandAll={handleToggleExpandAll}
      />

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

      <IncidentAssessmentGrid detail={detail} />

      {/* Recommended Actions & Response (Incidents ONLY) */}
      <section className="soc-card p-5" aria-label="Recommended actions and response">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Recommended Actions &amp; Response ({displayActions.length})
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Review rationale, risks, and target impact before approving execution.
            </p>
          </div>
          {loadingActions && (
            <span className="text-xs text-ink-muted">Syncing actions…</span>
          )}
        </div>

        {actionFeedback && (
          <div
            role={actionFeedback.kind === "error" ? "alert" : "status"}
            aria-live="polite"
            className={`mb-4 flex items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
              actionFeedback.kind === "error"
                ? "border-sev-critical/45 bg-sev-critical/10 text-sev-critical"
                : "border-sev-low/45 bg-sev-low/10 text-sev-low"
            }`}
          >
            <span>{actionFeedback.message}</span>
            <button
              type="button"
              onClick={clearActionFeedback}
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
            {displayActions.map((action) => (
              <RecommendedActionCard
                key={action.action_id}
                incidentId={detail.incident_id}
                action={action}
                execution={execByActionId.get(action.action_id)}
                isBusy={actionPendingId === action.action_id}
                canDecide={canUpdateIncidentStatus}
                onApprove={approveIncidentAction}
                onReject={rejectIncidentAction}
                onRollback={rollbackIncidentAction}
                expandEpoch={expandEpoch}
                expandAllTarget={expandAllTarget}
              />
            ))}
          </div>
        )}
      </section>

      <IncidentTimelineChain
        attackChain={detail.attack_chain}
        timeline={detail.timeline}
        expandEpoch={expandEpoch}
        expandAllTarget={expandAllTarget}
      />

      <CorrelatedRecordsPanel
        linkedAlerts={detail.linked_alerts}
        alertIds={detail.alert_ids}
        linkedInvestigations={detail.linked_investigations}
        investigationIds={detail.investigation_ids}
        expandEpoch={expandEpoch}
        expandAllTarget={expandAllTarget}
      />

      {/* Execution History, Audit Information & Raw Incident Technical Details */}
      <section className="soc-card p-5" aria-label="Audit history">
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

        <TechnicalDetailsDrawer
          className="mt-4"
          title="View Raw Incident Payload &amp; Evidence Metadata"
          badgeText={detail.incident_id}
          expandEpoch={expandEpoch}
          expandAllTarget={expandAllTarget}
        >
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
            {JSON.stringify(
              {
                incident_id: detail.incident_id,
                evidence: detail.evidence,
                details: detail.details,
                executions,
              },
              null,
              2,
            )}
          </pre>
        </TechnicalDetailsDrawer>
      </section>
    </div>
  );
}
