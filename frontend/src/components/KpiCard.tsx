interface KpiCardProps {
  label: string;
  value: number | string;
  hint?: string;
  accent?: "default" | "critical" | "success" | "warning";
}

const accentClasses: Record<string, string> = {
  default: "text-ink",
  critical: "text-sev-critical",
  success: "text-sev-low",
  warning: "text-sev-medium",
};

export function KpiCard({
  label,
  value,
  hint,
  accent = "default",
}: KpiCardProps) {
  return (
    <div className="soc-card p-4 md:p-5">
      <p className="text-xs font-medium uppercase tracking-wide text-ink-muted">
        {label}
      </p>
      <p
        className={`mt-2 text-3xl font-semibold tabular-nums ${accentClasses[accent]}`}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-xs text-ink-muted">{hint}</p>}
    </div>
  );
}
