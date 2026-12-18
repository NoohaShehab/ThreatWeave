import { useState } from "react";

import type { ActionExecutionRecord, IncidentActionItem } from "../../types/api";
import {
  APPROVAL_STATUS_META,
  formatConfidence,
  formatTimestamp,
  getActionTypeMeta,
} from "../../utils/socLabels";
import {
  TechnicalDetailsDrawer,
  type ExpandControlProps,
} from "../../components/TechnicalDetailsDrawer";

interface RecommendedActionCardProps extends ExpandControlProps {
  incidentId: string;
  action: IncidentActionItem;
  execution?: ActionExecutionRecord;
  isBusy: boolean;
  canDecide: boolean;
  onApprove: (incidentId: string, actionId: string, reason?: string) => Promise<void>;
  onReject: (incidentId: string, actionId: string, reason?: string) => Promise<void>;
  onRollback: (incidentId: string, actionId: string, reason?: string) => Promise<void>;
}

export function RecommendedActionCard({
  incidentId,
  action,
  execution,
  isBusy,
  canDecide,
  onApprove,
  onReject,
  onRollback,
  expandEpoch,
  expandAllTarget,
}: RecommendedActionCardProps) {
  const [reasonNote, setReasonNote] = useState("");

  const effectiveStatus =
    execution?.approval_status ?? action.approval_status ?? "PENDING_APPROVAL";
  const statusMeta = APPROVAL_STATUS_META[effectiveStatus] ?? {
    label: effectiveStatus.replace(/_/g, " "),
    style: "border-line-strong bg-surface-raised text-ink-muted",
  };
  const typeMeta = getActionTypeMeta(action.action_type);

  const canApproveOrReject =
    effectiveStatus === "PENDING_APPROVAL" || effectiveStatus === "FAILED";
  const canRollback =
    effectiveStatus === "EXECUTED" &&
    Boolean(execution?.rollback?.supported) &&
    !execution?.rollback?.rolled_back;

  const risks = Array.isArray(action.risks)
    ? action.risks.filter((r): r is string => typeof r === "string" && r.trim().length > 0)
    : [];
  const prerequisites = Array.isArray(action.prerequisites)
    ? action.prerequisites.filter(
        (p): p is string => typeof p === "string" && p.trim().length > 0,
      )
    : [];

  return (
    <article className="rounded-xl border border-line bg-surface p-4 transition-colors hover:border-line-strong">
      {/* Level 1: Analyst-Friendly Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${typeMeta.badgeClass}`}
            >
              {typeMeta.category}
            </span>
            <span className="text-xs font-medium text-ink">
              {typeMeta.label}
            </span>
            {typeof action.confidence === "number" && (
              <span className="rounded-full border border-accent/30 bg-accent/10 px-2 py-0.5 text-[11px] font-medium tabular-nums text-accent">
                Confidence {formatConfidence(action.confidence)}
              </span>
            )}
          </div>
          <h3 className="text-sm font-semibold text-white">
            {action.name || action.description}
          </h3>
        </div>

        <span
          className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${statusMeta.style}`}
        >
          {statusMeta.label}
        </span>
      </div>

      {/* Level 1: Context & Rationale */}
      <div className="mt-3 space-y-2 text-xs leading-relaxed">
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line/70 bg-surface-elevated/60 px-3 py-2">
          <span className="font-medium text-ink-muted">Target Asset:</span>
          <span className="font-mono font-medium text-white">
            {action.target || "—"}
          </span>
        </div>

        {action.name && action.description !== action.name && (
          <p className="text-ink">{action.description}</p>
        )}

        {action.reason && (
          <div className="rounded-lg border border-line/60 bg-surface-sidebar/40 px-3 py-2">
            <p className="text-[11px] font-semibold uppercase tracking-wide text-ink-muted">
              Why Recommended
            </p>
            <p className="mt-0.5 text-ink">{action.reason}</p>
          </div>
        )}

        {(action.expected_benefit || risks.length > 0 || prerequisites.length > 0) && (
          <div className="grid gap-2 sm:grid-cols-2">
            {action.expected_benefit && (
              <div className="rounded-lg border border-sev-low/25 bg-sev-low/5 px-3 py-2">
                <p className="text-[11px] font-semibold text-sev-low">
                  Expected Benefit
                </p>
                <p className="mt-0.5 text-ink">{action.expected_benefit}</p>
              </div>
            )}
            {risks.length > 0 && (
              <div className="rounded-lg border border-sev-medium/25 bg-sev-medium/5 px-3 py-2">
                <p className="text-[11px] font-semibold text-sev-medium">
                  Potential Risks
                </p>
                <ul className="mt-0.5 list-disc space-y-0.5 pl-4 text-ink">
                  {risks.map((risk, idx) => (
                    <li key={idx}>{risk}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {prerequisites.length > 0 && (
          <p className="text-[11px] text-ink-muted">
            <span className="font-medium text-ink">Prerequisites:</span>{" "}
            {prerequisites.join(" · ")}
          </p>
        )}
      </div>

      {/* Decision & Execution Outcome Summary (Level 1) */}
      {(action.approved_by || action.decision_reason || execution) && (
        <div className="mt-3 rounded-lg border border-line/80 bg-surface-elevated/70 px-3 py-2.5 text-xs">
          {(action.approved_by || action.decision_reason || action.decided_at) && (
            <p className="text-[11px] text-ink-muted">
              {action.approved_by ? `Decision by ${action.approved_by}` : "Decision recorded"}
              {action.decided_at ? ` · ${formatTimestamp(action.decided_at)}` : ""}
              {action.decision_reason ? ` — ${action.decision_reason}` : ""}
            </p>
          )}
          {execution?.summary && (
            <p className="mt-1 text-ink">{execution.summary}</p>
          )}
          {execution?.error && (
            <p className="mt-1 text-sev-critical">{execution.error}</p>
          )}
          {execution?.rollback?.rolled_back && (
            <p className="mt-1 text-[11px] text-sev-medium">
              Rolled back by {execution.rollback.rolled_back_by ?? "analyst"}
              {execution.rollback.rollback_reason
                ? `: ${execution.rollback.rollback_reason}`
                : ""}
            </p>
          )}
        </div>
      )}

      {/* RBAC-gated Approval / Execution / Rollback Controls */}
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
            value={reasonNote}
            onChange={(e) => setReasonNote(e.target.value)}
            disabled={isBusy}
          />
          {canApproveOrReject && (
            <>
              <button
                type="button"
                className="soc-button soc-button-primary px-3 py-1.5 text-xs"
                disabled={isBusy}
                onClick={() =>
                  void onApprove(incidentId, action.action_id, reasonNote)
                }
              >
                {isBusy ? "Executing…" : "Approve & Execute"}
              </button>
              <button
                type="button"
                className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
                disabled={isBusy}
                onClick={() =>
                  void onReject(incidentId, action.action_id, reasonNote)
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
                void onRollback(incidentId, action.action_id, reasonNote)
              }
            >
              {isBusy ? "Rolling back…" : "Rollback"}
            </button>
          )}
        </div>
      )}

      {/* Level 2: Expandable Technical Details & Execution Traces */}
      <TechnicalDetailsDrawer
        className="mt-3"
        title="View Technical Details"
        badgeText={execution ? `${execution.tool_calls.length} tool call(s)` : action.action_id}
        expandEpoch={expandEpoch}
        expandAllTarget={expandAllTarget}
      >
        <div className="space-y-3 text-xs">
          <dl className="grid gap-2 sm:grid-cols-3">
            <div>
              <dt className="text-[11px] text-ink-muted">Action ID</dt>
              <dd className="font-mono text-accent">{action.action_id}</dd>
            </div>
            <div>
              <dt className="text-[11px] text-ink-muted">Raw Action Type</dt>
              <dd className="font-mono text-ink">{action.action_type}</dd>
            </div>
            {execution && (
              <div>
                <dt className="text-[11px] text-ink-muted">Execution ID &amp; Mode</dt>
                <dd className="font-mono text-ink">
                  {execution.execution_id} ({execution.mode})
                </dd>
              </div>
            )}
          </dl>

          {execution && execution.tool_calls.length > 0 && (
            <div className="space-y-2">
              <p className="text-[11px] font-semibold uppercase tracking-wide text-ink-muted">
                Execution Tool Calls
              </p>
              <ul className="space-y-2">
                {execution.tool_calls.map((tc, idx) => (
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
                        {tc.success ? "OK" : "FAILED"} · {Math.round(tc.duration_ms)}ms
                      </span>
                    </div>
                    {tc.command_preview && (
                      <p className="mt-1 break-all text-accent">
                        $ {tc.command_preview}
                      </p>
                    )}
                    {tc.stdout && (
                      <pre className="mt-1 max-h-28 overflow-auto whitespace-pre-wrap text-ink-muted">
                        {tc.stdout}
                      </pre>
                    )}
                    {tc.stderr && (
                      <pre className="mt-1 max-h-28 overflow-auto whitespace-pre-wrap text-sev-critical">
                        {tc.stderr}
                      </pre>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-surface p-3 font-mono text-[11px] text-ink-muted">
            {JSON.stringify({ action, execution: execution ?? null }, null, 2)}
          </pre>
        </div>
      </TechnicalDetailsDrawer>
    </article>
  );
}
