import { EntityChip } from "../../components/EntityChip";
import {
  TechnicalDetailsDrawer,
  type ExpandControlProps,
} from "../../components/TechnicalDetailsDrawer";
import {
  formatFieldLabel,
  formatShortTimestamp,
  hasExplicitSimulationLabel,
  isRecord,
  pickText,
} from "../../utils/socLabels";

interface EvidenceCardProps extends ExpandControlProps {
  item: unknown;
  index: number;
}

export function EvidenceCard({
  item,
  index,
  expandEpoch,
  expandAllTarget,
}: EvidenceCardProps) {
  if (!isRecord(item)) {
    return (
      <article className="rounded-xl border border-line bg-surface px-4 py-3 text-sm text-ink">
        {String(item)}
      </article>
    );
  }

  const logSource =
    pickText(item.log_source) ??
    pickText(item.event_dataset) ??
    pickText(item.data_stream) ??
    "Telemetry";
  const timestamp = pickText(item.timestamp) ?? pickText(item["@timestamp"]);
  const httpMethod = pickText(item.http_method);
  const urlOriginal = pickText(item.url_original) ?? pickText(item.url);
  const dnsQuery = pickText(item.dns_query) ?? pickText(item.query);
  const message = pickText(item.message) ?? pickText(item.summary) ?? pickText(item.description);
  const srcIp = pickText(item.source_ip) ?? (isRecord(item.source) ? pickText(item.source.ip) : null);
  const dstIp =
    pickText(item.destination_ip) ??
    (isRecord(item.destination) ? pickText(item.destination.ip) : null);
  const eventId = pickText(item.event_id) ?? pickText(item.doc_id);
  const isSimulated = hasExplicitSimulationLabel(item);

  return (
    <article className="rounded-xl border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-full border border-line-strong bg-surface-raised px-2.5 py-0.5 text-[11px] font-medium text-white">
            {formatFieldLabel(logSource)}
          </span>
          {isSimulated && (
            <EntityChip value="Simulated" tone="simulated" mono={false} />
          )}
          {srcIp && (
            <EntityChip
              label="Flow"
              value={dstIp ? `${srcIp} → ${dstIp}` : srcIp}
            />
          )}
        </div>
        <span className="font-mono text-[11px] tabular-nums text-ink-muted">
          {timestamp ? formatShortTimestamp(timestamp) : `Item #${index + 1}`}
        </span>
      </div>

      <div className="mt-2.5 space-y-1.5 text-xs">
        {(httpMethod || urlOriginal) && (
          <p className="break-all rounded-lg border border-line/70 bg-surface-elevated/50 px-3 py-2 font-mono text-ink">
            {httpMethod && <span className="font-semibold text-accent">{httpMethod} </span>}
            {urlOriginal ?? ""}
          </p>
        )}
        {dnsQuery && (
          <p className="break-all font-mono text-ink">
            <span className="text-ink-muted">DNS Query: </span>
            {dnsQuery}
          </p>
        )}
        {message && <p className="leading-relaxed text-ink">{message}</p>}
        {!httpMethod && !urlOriginal && !dnsQuery && !message && (
          <p className="text-ink-muted">
            Structured event reference recorded ({logSource}). Expand technical details to inspect full fields.
          </p>
        )}
      </div>

      <TechnicalDetailsDrawer
        className="mt-3"
        title="View Technical Details"
        badgeText={eventId ?? undefined}
        expandEpoch={expandEpoch}
        expandAllTarget={expandAllTarget}
      >
        <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-muted">
          {JSON.stringify(item, null, 2)}
        </pre>
      </TechnicalDetailsDrawer>
    </article>
  );
}
