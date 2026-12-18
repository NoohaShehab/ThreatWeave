import { Link } from "react-router-dom";

import { EntityChip } from "../../components/EntityChip";
import { SeverityBadge } from "../../components/SeverityBadge";
import { StatusBadge } from "../../components/StatusBadge";
import type { InvestigationStatus } from "../../types/api";
import {
  formatAlertType,
  formatConfidence,
  formatTimestamp,
  type PrimaryAlertMeta,
} from "../../utils/socLabels";

interface InvestigationHeaderProps {
  investigationId: string;
  alertId: string;
  status: InvestigationStatus;
  confidence: number | null;
  createdAt: string | null;
  primaryAlert?: PrimaryAlertMeta | null;
  isSimulated: boolean;
  expandAllTarget: boolean;
  onToggleExpandAll: () => void;
}

export function InvestigationHeader({
  investigationId,
  alertId,
  status,
  confidence,
  createdAt,
  primaryAlert,
  isSimulated,
  expandAllTarget,
  onToggleExpandAll,
}: InvestigationHeaderProps) {
  const ruleTitle =
    primaryAlert?.ruleTitle ??
    (primaryAlert?.alertType ? formatAlertType(primaryAlert.alertType) : null);
  const targetLabel = primaryAlert
    ? [primaryAlert.targetAsset, primaryAlert.targetIp].filter(Boolean).join(" / ") || "Unknown target"
    : null;

  return (
    <header className="soc-card border-t-2 border-t-accent/50 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
            <Link to="/alerts" className="transition-colors hover:text-ink">
              ← Back to alerts
            </Link>
            <span aria-hidden="true">·</span>
            <Link to="/investigations" className="transition-colors hover:text-ink">
              All investigations
            </Link>
          </div>

          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-semibold text-accent">
              {investigationId}
            </span>
            <StatusBadge status={status} />
            <span className="rounded-full border border-accent/35 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-accent">
              Confidence: {formatConfidence(confidence)}
            </span>
            {primaryAlert?.severity && (
              <SeverityBadge severity={primaryAlert.severity} />
            )}
            {isSimulated && (
              <EntityChip value="Simulated" tone="simulated" mono={false} />
            )}
          </div>

          <h1 className="mt-2.5 text-xl font-semibold tracking-tight text-white sm:text-2xl">
            {ruleTitle ?? "Investigation Report"}
          </h1>

          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-ink-muted">
            <EntityChip label="Alert" value={alertId} />
            {primaryAlert?.ruleId && (
              <EntityChip label="Rule" value={primaryAlert.ruleId} />
            )}
            {primaryAlert?.sourceIp && targetLabel && (
              <EntityChip
                label="Path"
                value={`${primaryAlert.sourceIp} → ${targetLabel}`}
                tone="accent"
              />
            )}
            {(primaryAlert?.timestamp || createdAt) && (
              <span className="text-xs tabular-nums text-ink-muted">
                {primaryAlert?.timestamp
                  ? `Triggered ${formatTimestamp(primaryAlert.timestamp)}`
                  : `Created ${formatTimestamp(createdAt)}`}
              </span>
            )}
          </div>
        </div>

        <div className="no-print flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={onToggleExpandAll}
          >
            {expandAllTarget ? "Collapse All Technical Details" : "Expand All Technical Details"}
          </button>
          <button
            type="button"
            className="soc-button soc-button-ghost px-3 py-1.5 text-xs"
            onClick={() => window.print()}
          >
            Export PDF
          </button>
        </div>
      </div>
    </header>
  );
}
