import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { TechnicalDetailsDrawer } from "../components/TechnicalDetailsDrawer";
import { AgentCoverageStrip } from "../features/investigation/AgentCoverageStrip";
import { EvidenceCard } from "../features/investigation/EvidenceCard";
import { ExecutiveSynthesisCard } from "../features/investigation/ExecutiveSynthesisCard";
import { FindingCard } from "../features/investigation/FindingCard";
import { InvestigationHeader } from "../features/investigation/InvestigationHeader";
import { InvestigationTimeline } from "../features/investigation/InvestigationTimeline";
import { MitreAttackStrip } from "../features/investigation/MitreAttackStrip";
import { ApiError, request } from "../services/api";
import type { InvestigationRecord, ReportPayload } from "../types/api";
import {
  extractPrimaryAlertMeta,
  formatAgentLabel,
  hasExplicitSimulationLabel,
  isRecord,
  pickText,
} from "../utils/socLabels";

export function ReportPage() {
  const { id = "" } = useParams();
  const [report, setReport] = useState<ReportPayload | null>(null);
  const [record, setRecord] = useState<InvestigationRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const [expandEpoch, setExpandEpoch] = useState(0);
  const [expandAllTarget, setExpandAllTarget] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    Promise.allSettled([
      request<ReportPayload>(`/investigations/${id}/report`),
      request<InvestigationRecord>(`/investigations/${id}`),
    ])
      .then(([reportRes, recordRes]) => {
        if (cancelled) return;
        if (recordRes.status === "fulfilled") {
          setRecord(recordRes.value);
        }
        if (reportRes.status === "fulfilled") {
          setReport(reportRes.value);
        } else {
          const caught = reportRes.reason;
          setError(
            caught instanceof ApiError
              ? caught.status === 409
                ? "This investigation is still running. The report appears when it finishes."
                : caught.message
              : "Unable to load the report",
          );
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [id]);

  const handleToggleExpandAll = () => {
    setExpandAllTarget((prev) => !prev);
    setExpandEpoch((n) => n + 1);
  };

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

  const summaryResults: Record<string, unknown>[] = Array.isArray(report.results)
    ? report.results.filter(isRecord)
    : isRecord(report.results) && Object.keys(report.results).length > 0
      ? [report.results]
      : [];

  const primaryAlert = extractPrimaryAlertMeta(record?.primary_alert);
  const primaryDetails = primaryAlert?.details ?? null;

  const isSimulated =
    hasExplicitSimulationLabel(record?.primary_alert) ||
    hasExplicitSimulationLabel(report.evidence);

  return (
    <div className="mx-auto w-full max-w-5xl space-y-5">
      <InvestigationHeader
        investigationId={report.investigation_id}
        alertId={report.alert_id}
        status={report.status}
        confidence={report.confidence}
        createdAt={report.created_at}
        primaryAlert={primaryAlert}
        isSimulated={isSimulated}
        expandAllTarget={expandAllTarget}
        onToggleExpandAll={handleToggleExpandAll}
      />

      <ExecutiveSynthesisCard
        investigationId={report.investigation_id}
        alertId={report.alert_id}
        status={report.status}
        confidence={report.confidence}
        results={summaryResults}
        findingsCount={report.findings.length}
        evidenceCount={report.evidence.length}
      />

      <AgentCoverageStrip
        results={summaryResults}
        outcomes={report.outcomes}
      />

      <MitreAttackStrip
        primaryAlertDetails={primaryDetails}
        findings={report.findings}
      />

      {/* Findings */}
      <section className="soc-card p-5" aria-label="Findings">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Findings ({report.findings.length})
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Analytical observations recorded by specialist agents.
            </p>
          </div>
        </div>
        {report.findings.length === 0 ? (
          <p className="text-sm text-ink-muted">No findings were recorded.</p>
        ) : (
          <div className="space-y-3">
            {report.findings.map((finding, index) => (
              <FindingCard
                key={index}
                finding={finding}
                index={index}
                expandEpoch={expandEpoch}
                expandAllTarget={expandAllTarget}
              />
            ))}
          </div>
        )}
      </section>

      {/* Evidence */}
      <section className="soc-card p-5" aria-label="Collected evidence">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Collected Evidence ({report.evidence.length})
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Formatted telemetry events supporting this investigation.
            </p>
          </div>
        </div>
        {report.evidence.length === 0 ? (
          <p className="text-sm text-ink-muted">No evidence was recorded.</p>
        ) : (
          <div className="space-y-3">
            {report.evidence.map((item, index) => (
              <EvidenceCard
                key={index}
                item={item}
                index={index}
                expandEpoch={expandEpoch}
                expandAllTarget={expandAllTarget}
              />
            ))}
          </div>
        )}
      </section>

      {/* Investigation Timeline (strictly timestamped events only) */}
      <InvestigationTimeline
        record={record}
        primaryAlert={primaryAlert}
        evidence={report.evidence}
        reportCreatedAt={report.created_at}
      />

      {/* Level 2: Collapsed-by-default Technical Details */}
      <section className="space-y-3" aria-label="Technical details">
        <TechnicalDetailsDrawer
          title="Agent Outcomes &amp; Execution Metadata"
          badgeText={`${report.outcomes.length}`}
          expandEpoch={expandEpoch}
          expandAllTarget={expandAllTarget}
        >
          {report.outcomes.length === 0 ? (
            <p className="text-xs text-ink-muted">No agent outcomes were recorded.</p>
          ) : (
            <div className="space-y-2.5">
              {report.outcomes.map((outcome, idx) => {
                const rec = isRecord(outcome) ? outcome : {};
                const agentId = pickText(rec.agent_id) ?? `Outcome #${idx + 1}`;
                const execStatus = pickText(rec.execution_status) ?? "—";
                return (
                  <div
                    key={idx}
                    className="rounded-lg border border-line bg-surface p-3 text-xs"
                  >
                    <p className="font-semibold text-white">
                      {formatAgentLabel(agentId)} · {execStatus}
                    </p>
                    <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
                      {JSON.stringify(outcome, null, 2)}
                    </pre>
                  </div>
                );
              })}
            </div>
          )}
        </TechnicalDetailsDrawer>

        <TechnicalDetailsDrawer
          title="Model Activity (LLM Events)"
          badgeText={`${report.llm_events.length}`}
          expandEpoch={expandEpoch}
          expandAllTarget={expandAllTarget}
        >
          {report.llm_events.length === 0 ? (
            <p className="text-xs text-ink-muted">No model events were recorded.</p>
          ) : (
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
              {JSON.stringify(report.llm_events, null, 2)}
            </pre>
          )}
        </TechnicalDetailsDrawer>

        <TechnicalDetailsDrawer
          title="Raw Investigation Telemetry (Results Payload)"
          badgeText={`${summaryResults.length}`}
          expandEpoch={expandEpoch}
          expandAllTarget={expandAllTarget}
        >
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
            {JSON.stringify(report.results, null, 2)}
          </pre>
        </TechnicalDetailsDrawer>
      </section>
    </div>
  );
}
