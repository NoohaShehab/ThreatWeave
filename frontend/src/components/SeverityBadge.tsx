const severityStyles: Record<string, { badge: string; dot: string }> = {
  critical: {
    badge: "bg-sev-critical/15 text-sev-critical border-sev-critical/45",
    dot: "bg-sev-critical",
  },
  high: {
    badge: "bg-sev-high/15 text-sev-high border-sev-high/45",
    dot: "bg-sev-high",
  },
  medium: {
    badge: "bg-sev-medium/15 text-sev-medium border-sev-medium/40",
    dot: "bg-sev-medium",
  },
  low: {
    badge: "bg-sev-low/12 text-sev-low border-sev-low/40",
    dot: "bg-sev-low",
  },
  info: {
    badge: "bg-sev-info/12 text-sev-info border-sev-info/40",
    dot: "bg-sev-info",
  },
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  const style = severityStyles[key] ?? {
    badge: "bg-surface-raised text-ink-muted border-line-strong",
    dot: "bg-ink-muted",
  };

  return (
    <span
      className={`inline-flex min-w-[4.75rem] items-center justify-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${style.badge}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} aria-hidden="true" />
      <span>{key}</span>
    </span>
  );
}
