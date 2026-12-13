import type { InvestigationStatus } from "../types/api";

const statusStyles: Record<string, string> = {
  queued: "bg-sev-info/10 text-sev-info border-sev-info/30",
  running: "bg-accent/10 text-accent border-accent/30",
  completed: "bg-sev-low/10 text-sev-low border-sev-low/30",
  partial: "bg-sev-medium/10 text-sev-medium border-sev-medium/30",
  failed: "bg-sev-critical/10 text-sev-critical border-sev-critical/30",
};

const statusLabels: Record<string, string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  partial: "Partial",
  failed: "Failed",
};

export function StatusBadge({ status }: { status: InvestigationStatus | null }) {
  const key = status ?? "unknown";
  const style =
    statusStyles[key] ?? "bg-surface-raised text-ink-muted border-line-strong";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${style}`}
    >
      {(key === "running" || key === "queued") && (
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" />
      )}
      {statusLabels[key] ?? "Unknown"}
    </span>
  );
}
