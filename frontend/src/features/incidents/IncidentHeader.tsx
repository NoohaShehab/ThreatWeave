import { Link } from "react-router-dom";

import { EntityChip } from "../../components/EntityChip";
import { IncidentStatusBadge } from "../../components/IncidentStatusBadge";
import { SeverityBadge } from "../../components/SeverityBadge";
import type { IncidentDetail } from "../../types/api";
import {
  formatConfidence,
  formatTimestamp,
  hasExplicitSimulationLabel,
  pickText,
} from "../../utils/socLabels";

interface IncidentHeaderProps {
  detail: IncidentDetail;
  expandAllTarget: boolean;
  onToggleExpandAll: () => void;
}

function collectAffectedAssets(detail: IncidentDetail): string[] {
  const assets = new Set<string>();
  for (const alert of detail.linked_alerts) {
    if (alert.target_asset) assets.add(alert.target_asset);
    else if (alert.target) assets.add(alert.target);
    else if (alert.target_ip) assets.add(alert.target_ip);
  }
  for (const act of detail.recommended_actions) {
    const tgt = pickText(act.target);
    if (tgt) assets.add(tgt);
  }
  return Array.from(assets).slice(0, 6);
}

export function IncidentHeader({
  detail,
  expandAllTarget,
  onToggleExpandAll,
}: IncidentHeaderProps) {
  const affectedAssets = collectAffectedAssets(detail);
  const isSimulated =
    hasExplicitSimulationLabel(detail.evidence) ||
    hasExplicitSimulationLabel(detail.details) ||
    hasExplicitSimulationLabel(detail.linked_alerts);

  return (
    <header className="soc-card border-t-2 border-t-accent/50 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <Link
            to="/incidents"
            className="inline-flex items-center text-xs text-ink-muted transition-colors hover:text-ink"
          >
            ← Back to incidents
          </Link>

          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-semibold text-accent">
              {detail.incident_id}
            </span>
            <SeverityBadge severity={detail.severity} />
            <IncidentStatusBadge status={detail.status} />
            <span className="rounded-full border border-accent/35 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium tabular-nums text-accent">
              Confidence: {formatConfidence(detail.confidence)}
            </span>
            {isSimulated && (
              <EntityChip value="Simulated" tone="simulated" mono={false} />
            )}
          </div>

          <h1 className="mt-2.5 text-xl font-semibold tracking-tight text-white sm:text-2xl">
            {detail.title}
          </h1>

          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            {affectedAssets.map((asset) => (
              <EntityChip key={asset} label="Asset" value={asset} tone="accent" />
            ))}
            <span className="text-xs tabular-nums text-ink-muted">
              Created {formatTimestamp(detail.created_at)} · Updated{" "}
              {formatTimestamp(detail.updated_at)}
              {detail.first_observed_time &&
                ` · Observed ${formatTimestamp(detail.first_observed_time)} → ${formatTimestamp(detail.last_observed_time)}`}
            </span>
          </div>
        </div>

        <button
          type="button"
          className="soc-button soc-button-ghost shrink-0 px-3 py-1.5 text-xs"
          onClick={onToggleExpandAll}
        >
          {expandAllTarget ? "Collapse All Technical Details" : "Expand All Technical Details"}
        </button>
      </div>
    </header>
  );
}
