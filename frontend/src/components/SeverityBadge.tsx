const severityStyles: Record<string, string> = {
  critical: "bg-sev-critical/15 text-sev-critical border-sev-critical/40",
  high: "bg-sev-high/15 text-sev-high border-sev-high/40",
  medium: "bg-sev-medium/15 text-sev-medium border-sev-medium/40",
  low: "bg-sev-low/15 text-sev-low border-sev-low/40",
  info: "bg-sev-info/15 text-sev-info border-sev-info/40",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  const style =
    severityStyles[key] ??
    "bg-surface-raised text-ink-muted border-line-strong";

  return (
    <span
      className={`inline-flex min-w-[4.5rem] items-center justify-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${style}`}
    >
      {key}
    </span>
  );
}
