import { Link } from "react-router-dom";

import { SeverityBadge } from "../../components/SeverityBadge";
import { StatusBadge } from "../../components/StatusBadge";
import {
  TechnicalDetailsDrawer,
  type ExpandControlProps,
} from "../../components/TechnicalDetailsDrawer";
import type {
  AlertRow,
  InvestigationStatus,
  LinkedInvestigationSummary,
} from "../../types/api";
import {
  formatAlertType,
  formatConfidence,
  formatTimestamp,
  isRecord,
  pickText,
} from "../../utils/socLabels";

interface CorrelatedRecordsPanelProps extends ExpandControlProps {
  linkedAlerts: AlertRow[];
  alertIds: string[];
  linkedInvestigations: LinkedInvestigationSummary[];
  investigationIds: string[];
}

function formatFindingSummary(finding: unknown, idx: number): string {
  if (typeof finding === "string") return finding;
  if (isRecord(finding)) {
    return (
      pickText(finding.summary) ??
      pickText(finding.description) ??
      pickText(finding.title) ??
      pickText(finding.finding) ??
      `Finding #${idx + 1}`
    );
  }
  return String(finding);
}

export function CorrelatedRecordsPanel({
  linkedAlerts,
  alertIds,
  linkedInvestigations,
  investigationIds,
  expandEpoch,
  expandAllTarget,
}: CorrelatedRecordsPanelProps) {
  return (
    <div className="space-y-5">
      {/* Linked Alerts */}
      <section className="soc-card overflow-hidden" aria-label="Correlated alerts">
        <div className="border-b border-line bg-surface-sidebar/50 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-white">
            Correlated Alerts ({linkedAlerts.length || alertIds.length})
          </h2>
        </div>
        {linkedAlerts.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[44rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line bg-surface/60 text-[11px] font-medium uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-3">Alert</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Rule / Type</th>
                  <th className="px-4 py-3">Source → Target</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3 text-right">Investigation</th>
                </tr>
              </thead>
              <tbody>
                {linkedAlerts.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className="soc-table-row border-b border-line/60 last:border-0"
                  >
                    <td className="px-4 py-3 font-mono text-xs font-medium text-accent">
                      {alert.alert_id}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="px-4 py-3 text-xs text-ink">
                      <p className="font-medium text-white">
                        {alert.rule_title ?? formatAlertType(alert.alert_type)}
                      </p>
                      <p className="font-mono text-[11px] text-ink-muted">
                        {alert.rule_id}
                      </p>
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
        ) : alertIds.length > 0 ? (
          <div className="flex flex-wrap gap-2 p-5">
            {alertIds.map((aid) => (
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
      <section className="soc-card p-5" aria-label="Linked investigations">
        <h2 className="mb-3.5 text-sm font-semibold text-white">
          Linked Investigations &amp; Findings (
          {linkedInvestigations.length || investigationIds.length})
        </h2>
        {linkedInvestigations.length > 0 ? (
          <div className="space-y-3">
            {linkedInvestigations.map((inv) => (
              <article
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
                    <span className="text-xs tabular-nums text-accent">
                      Confidence: {formatConfidence(inv.confidence)}
                    </span>
                  </div>
                  <Link
                    to={`/investigations/${inv.investigation_id}`}
                    className="soc-button soc-button-ghost px-3 py-1 text-xs"
                  >
                    Open investigation report
                  </Link>
                </div>

                {inv.findings.length > 0 && (
                  <>
                    <ul className="mt-2.5 list-disc space-y-1 pl-5 text-xs leading-relaxed text-ink">
                      {inv.findings.map((finding, idx) => (
                        <li key={idx}>{formatFindingSummary(finding, idx)}</li>
                      ))}
                    </ul>
                    <TechnicalDetailsDrawer
                      className="mt-3"
                      title="View Raw Investigation Findings"
                      badgeText={`${inv.findings.length}`}
                      expandEpoch={expandEpoch}
                      expandAllTarget={expandAllTarget}
                    >
                      <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
                        {JSON.stringify(inv.findings, null, 2)}
                      </pre>
                    </TechnicalDetailsDrawer>
                  </>
                )}
              </article>
            ))}
          </div>
        ) : investigationIds.length > 0 ? (
          <div className="flex flex-wrap gap-2">
            {investigationIds.map((invId) => (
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
    </div>
  );
}
