import { useEffect, useMemo, useState } from "react";

import { PaginationBar } from "../../components/PaginationBar";
import type { InvestigationRecord } from "../../types/api";
import {
  formatFieldLabel,
  formatShortTimestamp,
  isRecord,
  pickText,
  type PrimaryAlertMeta,
} from "../../utils/socLabels";

interface InvestigationTimelineProps {
  record?: InvestigationRecord | null;
  primaryAlert?: PrimaryAlertMeta | null;
  evidence: unknown[];
  reportCreatedAt: string | null;
}

interface TimelineEvent {
  ts: string;
  epoch: number;
  source: string;
  description: string;
}

const DEFAULT_PAGE_SIZE = 10;
const PAGE_SIZE_OPTIONS = [5, 10, 20, 50];

function parseEpoch(ts: string | null): number | null {
  if (!ts) return null;
  const ms = Date.parse(ts);
  return Number.isNaN(ms) ? null : ms;
}

export function InvestigationTimeline({
  record,
  primaryAlert,
  evidence,
  reportCreatedAt,
}: InvestigationTimelineProps) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);

  useEffect(() => {
    setPage(1);
  }, [record?.investigation_id, primaryAlert?.alertId]);

  const events = useMemo(() => {
    const collected: TimelineEvent[] = [];

    if (primaryAlert?.timestamp) {
      const ep = parseEpoch(primaryAlert.timestamp);
      if (ep !== null) {
        collected.push({
          ts: primaryAlert.timestamp,
          epoch: ep,
          source: "Detection Alert",
          description: `Alert ${primaryAlert.alertId ?? "unknown"} (${primaryAlert.ruleId ?? "rule"}) triggered from ${primaryAlert.sourceIp ?? "unknown"}`,
        });
      }
    }

    for (const item of evidence) {
      if (!isRecord(item)) continue;
      const ts = pickText(item.timestamp) ?? pickText(item["@timestamp"]);
      const ep = parseEpoch(ts);
      if (!ts || ep === null) continue;

      const src =
        pickText(item.log_source) ??
        pickText(item.event_dataset) ??
        pickText(item.data_stream) ??
        "Evidence";
      const summary =
        pickText(item.url_original)
          ? `${pickText(item.http_method) ?? "HTTP"} ${pickText(item.url_original)}`
          : pickText(item.message) ??
            pickText(item.dns_query) ??
            `Event recorded (${src})`;
      collected.push({
        ts,
        epoch: ep,
        source: formatFieldLabel(src),
        description: summary,
      });
    }

    if (record?.created_at) {
      const ep = parseEpoch(record.created_at);
      if (ep !== null) {
        collected.push({
          ts: record.created_at,
          epoch: ep,
          source: "Investigation Queued",
          description: `Investigation ${record.investigation_id} created`,
        });
      }
    }

    const finishedTs = record?.completed_at ?? reportCreatedAt;
    if (finishedTs) {
      const ep = parseEpoch(finishedTs);
      if (ep !== null) {
        collected.push({
          ts: finishedTs,
          epoch: ep,
          source: "Report Persisted",
          description: `Investigation report recorded`,
        });
      }
    }

    collected.sort((a, b) => a.epoch - b.epoch);
    return collected;
  }, [record, primaryAlert, evidence, reportCreatedAt]);

  const totalPages = events.length > 0 ? Math.ceil(events.length / pageSize) : 0;
  const safePage = Math.min(Math.max(page, 1), Math.max(totalPages, 1));
  const startIndex = (safePage - 1) * pageSize;
  const pagedEvents = events.slice(startIndex, startIndex + pageSize);

  return (
    <section className="soc-card overflow-hidden" aria-label="Investigation timeline">
      <div className="p-5">
        <div className="mb-3.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Investigation Timeline ({events.length})
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Chronological sequence of events with recorded timestamps.
            </p>
          </div>
          {events.length > 0 && (
            <p className="text-xs tabular-nums text-ink-muted">
              Page {safePage} of {Math.max(totalPages, 1)}
            </p>
          )}
        </div>

        {events.length === 0 ? (
          <p className="text-sm text-ink-muted">
            No timestamped events recorded for this investigation.
          </p>
        ) : (
          <ol className="relative space-y-3 border-l border-line pl-4">
            {pagedEvents.map((ev, offset) => {
              const globalIdx = startIndex + offset;
              return (
                <li key={`${ev.ts}-${ev.source}-${globalIdx}`} className="relative">
                  <span
                    className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-accent bg-surface"
                    aria-hidden="true"
                  />
                  <div className="rounded-xl border border-line/80 bg-surface px-3.5 py-2.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-white">{ev.source}</span>
                      <span className="font-mono text-[11px] tabular-nums text-accent">
                        {formatShortTimestamp(ev.ts)}
                      </span>
                    </div>
                    <p className="mt-1 break-all text-ink-muted">{ev.description}</p>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </div>

      {events.length > 0 && (
        <PaginationBar
          ariaLabel="Investigation timeline pagination"
          page={safePage}
          pageSize={pageSize}
          totalPages={totalPages}
          totalItems={events.length}
          itemCount={pagedEvents.length}
          pageSizeOptions={PAGE_SIZE_OPTIONS}
          onPageChange={(nextPage) => setPage(nextPage)}
          onPageSizeChange={(nextSize) => {
            setPageSize(nextSize);
            setPage(1);
          }}
        />
      )}
    </section>
  );
}
