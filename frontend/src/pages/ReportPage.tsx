import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { PaginationBar } from "../components/PaginationBar";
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
  const [evidencePage, setEvidencePage] = useState(1);
  const [evidencePageSize, setEvidencePageSize] = useState(10);

  useEffect(() => {
    setEvidencePage(1);
  }, [id]);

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

  const evidenceTotal = report.evidence.length;
  const evidenceTotalPages = evidenceTotal > 0 ? Math.ceil(evidenceTotal / evidencePageSize) : 0;
  const safeEvidencePage = Math.min(Math.max(evidencePage, 1), Math.max(evidenceTotalPages, 1));
  const evidenceStart = (safeEvidencePage - 1) * evidencePageSize;
  const pagedEvidence = report.evidence.slice(evidenceStart, evidenceStart + evidencePageSize);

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
      <section className="soc-card overflow-hidden" aria-label="Collected evidence">
        <div className="p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Collected Evidence ({evidenceTotal})
              </h2>
              <p className="mt-0.5 text-xs text-ink-muted">
                Formatted telemetry events supporting this investigation.
              </p>
            </div>
            {evidenceTotal > 0 && (
              <p className="text-xs tabular-nums text-ink-muted">
                Page {safeEvidencePage} of {Math.max(evidenceTotalPages, 1)}
              </p>
            )}
          </div>
          {evidenceTotal === 0 ? (
            <p className="text-sm text-ink-muted">No evidence was recorded.</p>
          ) : (
            <div className="space-y-3">
              {pagedEvidence.map((item, offset) => {
                const globalIndex = evidenceStart + offset;
                return (
                  <EvidenceCard
                    key={globalIndex}
                    item={item}
                    index={globalIndex}
                    expandEpoch={expandEpoch}
                    expandAllTarget={expandAllTarget}
                  />
                );
              })}
            </div>
          )}
        </div>
        {evidenceTotal > 0 && (
          <PaginationBar
            ariaLabel="Collected evidence pagination"
            page={safeEvidencePage}
            pageSize={evidencePageSize}
            totalPages={evidenceTotalPages}
            totalItems={evidenceTotal}
            itemCount={pagedEvidence.length}
            pageSizeOptions={[5, 10, 20, 50]}
            onPageChange={(nextPage) => setEvidencePage(nextPage)}
            onPageSizeChange={(nextSize) => {
              setEvidencePageSize(nextSize);
              setEvidencePage(1);
            }}
          />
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
