import { useAlertsStore, type StreamStatus } from "../stores/alerts";

const styles: Record<StreamStatus, string> = {
  open: "border-sev-low/35 bg-sev-low/10 text-sev-low",
  connecting: "border-sev-medium/35 bg-sev-medium/10 text-sev-medium",
  closed: "border-line-strong bg-surface-raised text-ink-muted",
  error: "border-sev-critical/35 bg-sev-critical/10 text-sev-critical",
};

const labels: Record<StreamStatus, string> = {
  open: "Live stream connected",
  connecting: "Connecting…",
  closed: "Stream idle",
  error: "Stream unavailable",
};

export function StreamBadge() {
  const status = useAlertsStore((state) => state.streamStatus);

  return (
    <span
      className={`inline-flex items-center gap-2 whitespace-nowrap rounded-full border px-3 py-1 text-[11px] font-medium ${styles[status]}`}
      aria-live="polite"
    >
      <span
        className={`h-1.5 w-1.5 rounded-full bg-current ${
          status === "open"
            ? "soc-status-node"
            : status === "connecting"
              ? "motion-safe:animate-pulse"
              : ""
        }`}
        aria-hidden="true"
      />
      {labels[status]}
    </span>
  );
}
