import type { IncidentStatus } from "../types/api";

const statusStyles: Record<string, string> = {
  OPEN: "bg-sev-critical/12 text-sev-critical border-sev-critical/40",
  INVESTIGATING: "bg-accent/12 text-accent border-accent/40",
  UNCERTAIN: "bg-sev-medium/10 text-sev-medium border-sev-medium/35",
  CLOSED: "bg-sev-low/10 text-sev-low border-sev-low/35",
  MERGED: "bg-surface-raised text-ink-muted border-line-strong",
};

const statusLabels: Record<string, string> = {
  OPEN: "Open",
  INVESTIGATING: "Investigating",
  UNCERTAIN: "Uncertain",
  CLOSED: "Closed",
  MERGED: "Merged",
};

export function IncidentStatusBadge({
  status,
}: {
  status: IncidentStatus | string;
}) {
  const key = status.toUpperCase();
  const style =
    statusStyles[key] ?? "bg-surface-raised text-ink-muted border-line-strong";

  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${style}`}
    >
      {(key === "OPEN" || key === "INVESTIGATING") && (
        <span
          className="h-1.5 w-1.5 rounded-full bg-current motion-safe:animate-pulse"
          aria-hidden="true"
        />
      )}
      {statusLabels[key] ?? status}
    </span>
  );
}
