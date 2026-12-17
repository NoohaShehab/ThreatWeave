import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useGSAP } from "@gsap/react";
import gsap from "gsap";

import { IncidentStatusBadge } from "../IncidentStatusBadge";
import { KpiCard } from "../KpiCard";
import { SeverityBadge } from "../SeverityBadge";
import { StatusBadge } from "../StatusBadge";
import { ThreatWeaveLogo, ThreatWeaveWordmark } from "../ThreatWeaveLogo";

gsap.registerPlugin(useGSAP);

type PreviewTab = "alerts" | "investigation" | "incident";

const PREVIEW_TABS: Array<{ id: PreviewTab; label: string }> = [
  { id: "alerts", label: "Alerts Queue" },
  { id: "investigation", label: "Investigation Report" },
  { id: "incident", label: "Incident Response" },
];

export function PlatformPreviewShowcase({
  reducedMotion = false,
}: {
  reducedMotion?: boolean;
}) {
  const [tab, setTab] = useState<PreviewTab>("alerts");
  const panelRef = useRef<HTMLDivElement>(null);

  useGSAP(
    () => {
      if (reducedMotion || !panelRef.current) return;
      const mm = gsap.matchMedia();
      mm.add("(prefers-reduced-motion: no-preference)", () => {
        gsap.fromTo(
          panelRef.current,
          { opacity: 0, y: 8 },
          {
            opacity: 1,
            y: 0,
            duration: 0.28,
            ease: "power2.out",
            clearProps: "transform,opacity",
          },
        );
      });
      return () => mm.revert();
    },
    { scope: panelRef, dependencies: [tab, reducedMotion], revertOnUpdate: true },
  );

  const handleTabKeyDown = (
    event: React.KeyboardEvent<HTMLButtonElement>,
    index: number,
  ) => {
    if (event.key === "ArrowRight") {
      event.preventDefault();
      setTab(PREVIEW_TABS[(index + 1) % PREVIEW_TABS.length].id);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      setTab(PREVIEW_TABS[(index - 1 + PREVIEW_TABS.length) % PREVIEW_TABS.length].id);
    }
  };

  return (
    <div className="overflow-hidden rounded-2xl border border-line-strong bg-[#080E1B]/95 shadow-[0_24px_80px_rgba(0,0,0,0.55)]">
      {/* Window Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-[#0b1324] px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <ThreatWeaveLogo className="h-7 w-7 shrink-0" />
          <div>
            <p className="text-xs font-semibold text-ink">
              <ThreatWeaveWordmark className="text-xs font-semibold text-white" />{" "}
              <span className="text-ink-muted">SOC Workspace</span>
            </p>
            <p className="text-[11px] text-ink-muted">
              Component preview — live data loads after sign-in
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Dashboard views">
          {PREVIEW_TABS.map((item, idx) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                id={`preview-tab-${item.id}`}
                aria-selected={active}
                aria-controls={`preview-panel-${item.id}`}
                onClick={() => setTab(item.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
                className={`relative rounded-lg border px-3 py-1.5 text-xs font-medium transition-[border-color,background-color,color,box-shadow] duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                  active
                    ? "border-accent/70 bg-accent/15 text-accent shadow-[0_0_16px_rgba(34,211,238,0.16)]"
                    : "border-line bg-surface text-ink-muted hover:border-line-strong hover:bg-surface-raised/60 hover:text-ink"
                }`}
              >
                {item.label}
                {active && (
                  <span
                    className="absolute inset-x-2.5 -bottom-px h-0.5 rounded-full bg-accent"
                    aria-hidden="true"
                  />
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab Content rendered using genuine ThreatWeave UI components */}
      <div className="p-4 sm:p-6">
        <div
          ref={panelRef}
          role="tabpanel"
          id={`preview-panel-${tab}`}
          aria-labelledby={`preview-tab-${tab}`}
        >
          {tab === "alerts" && (
            <div className="space-y-5">
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                <KpiCard label="Total alerts" value="—" hint="Live counter" />
                <KpiCard label="Duplicates collapsed" value="—" hint="Deduplication" accent="warning" />
                <KpiCard label="In progress" value="—" hint="Worker queue" />
                <KpiCard label="Completed" value="—" hint="Reports ready" accent="success" />
                <KpiCard label="Failed" value="—" hint="Error state" accent="critical" />
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <div className="soc-card p-4 transition-colors duration-200 hover:border-line-strong">
                  <div className="mb-3 flex items-center justify-between">
                    <h4 className="text-sm font-semibold text-ink">Severity &amp; Status Tokens</h4>
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-accent/30 bg-accent/10 px-2.5 py-0.5 text-[11px] font-medium text-accent">
                      <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                      SSE Live Stream
                    </span>
                  </div>
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity="critical" />
                      <SeverityBadge severity="high" />
                      <SeverityBadge severity="medium" />
                      <SeverityBadge severity="low" />
                      <SeverityBadge severity="info" />
                    </div>
                    <div className="flex flex-wrap items-center gap-2 border-t border-line pt-3">
                      <StatusBadge status="queued" />
                      <StatusBadge status="running" />
                      <StatusBadge status="completed" />
                      <StatusBadge status="partial" />
                      <StatusBadge status="failed" />
                    </div>
                  </div>
                </div>

                <div className="soc-card p-4 transition-colors duration-200 hover:border-line-strong">
                  <h4 className="text-sm font-semibold text-ink">Alert Queue Capabilities</h4>
                  <ul className="mt-2.5 space-y-2 text-xs text-ink-muted">
                    <li>• Keyword, IP, severity, alert-type, and time-range filtering</li>
                    <li>• Automatic duplicate alert collapsing per investigation key</li>
                    <li>• Expandable inline inspection for rule ID, target asset, and confidence</li>
                    <li>• Worker pool capacity monitoring and live activity log</li>
                  </ul>
                </div>
              </div>
            </div>
          )}

          {tab === "investigation" && (
            <div className="grid gap-4 lg:grid-cols-12">
              <div className="soc-card p-4 transition-colors duration-200 hover:border-line-strong lg:col-span-7">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
                  <h4 className="text-sm font-semibold text-ink">
                    Investigation Report Structure
                  </h4>
                  <StatusBadge status="completed" />
                </div>
                <dl className="mt-3 grid gap-2.5 sm:grid-cols-2">
                  {[
                    { label: "Assessment", value: "Verified multi-agent verdict" },
                    { label: "Agent ID", value: "network / web / os_agent" },
                    { label: "Time Window", value: "Correlated event bounds" },
                    { label: "Missing Evidence", value: "Explicit gap reporting" },
                  ].map((field) => (
                    <div
                      key={field.label}
                      className="rounded-lg border border-line bg-surface px-3 py-2 transition-colors duration-150 hover:border-line-strong"
                    >
                      <dt className="text-[11px] uppercase tracking-wide text-ink-muted">
                        {field.label}
                      </dt>
                      <dd className="mt-1 text-xs text-ink">{field.value}</dd>
                    </div>
                  ))}
                </dl>
              </div>

              <div className="soc-card p-4 transition-colors duration-200 hover:border-line-strong lg:col-span-5">
                <h4 className="text-sm font-semibold text-ink">Collapsible Evidence Sections</h4>
                <div className="mt-3 space-y-2 text-xs text-ink-muted">
                  {["Findings", "Evidence", "Outcomes", "LLM Events", "Recommended Actions"].map(
                    (section) => (
                      <div
                        key={section}
                        className="flex items-center justify-between rounded-lg border border-line bg-surface px-3 py-2 transition-colors duration-150 hover:border-accent/40 hover:text-ink"
                      >
                        <span className="font-medium text-ink">{section}</span>
                        <span>Expandable</span>
                      </div>
                    ),
                  )}
                </div>
              </div>
            </div>
          )}

          {tab === "incident" && (
            <div className="grid gap-4 lg:grid-cols-12">
              <div className="soc-card p-4 transition-colors duration-200 hover:border-line-strong lg:col-span-6">
                <h4 className="text-sm font-semibold text-ink">Incident Lifecycle States</h4>
                <div className="mt-3 flex flex-wrap gap-2">
                  <IncidentStatusBadge status="OPEN" />
                  <IncidentStatusBadge status="INVESTIGATING" />
                  <IncidentStatusBadge status="UNCERTAIN" />
                  <IncidentStatusBadge status="CLOSED" />
                  <IncidentStatusBadge status="MERGED" />
                </div>
                <p className="mt-3 text-xs leading-relaxed text-ink-muted">
                  Correlated alerts synthesize into unified incident records with timeline bounds,
                  linked investigations, and role-gated status transitions.
                </p>
              </div>

              <div className="soc-card p-4 transition-colors duration-200 hover:border-line-strong lg:col-span-6">
                <h4 className="text-sm font-semibold text-ink">
                  Human-in-the-Loop Response Workflow
                </h4>
                <p className="mt-2 text-xs leading-relaxed text-ink-muted">
                  Recommended containment actions remain in{" "}
                  <span className="font-mono text-sev-medium">PENDING_APPROVAL</span> until a
                  SOC analyst or administrator explicitly approves, rejects, or rolls back an
                  executed action.
                </p>
                <div className="mt-4 flex flex-wrap items-center gap-2">
                  <span className="rounded-lg border border-accent/40 bg-accent/15 px-3 py-1.5 text-xs font-medium text-accent">
                    Approve &amp; Execute
                  </span>
                  <span className="rounded-lg border border-line-strong bg-surface px-3 py-1.5 text-xs font-medium text-ink-muted">
                    Reject
                  </span>
                  <span className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 px-3 py-1.5 text-xs font-medium text-sev-critical">
                    Rollback
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
          <p className="text-xs text-ink-muted">
            Sign in with your SOC analyst or administrator account to view live alerts,
            investigations, and incidents.
          </p>
          <Link
            to="/alerts"
            className="soc-button soc-button-primary px-4 py-2 text-xs transition-[transform,background-color,box-shadow] duration-200 hover:-translate-y-0.5 hover:shadow-[0_0_20px_rgba(34,211,238,0.25)]"
          >
            Open Live Dashboard
          </Link>
        </div>
      </div>
    </div>
  );
}
