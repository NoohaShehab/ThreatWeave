interface KpiCardProps {
  label: string;
  value: number | string;
  hint?: string;
  accent?: "default" | "critical" | "success" | "warning";
}

const accentStyles: Record<
  NonNullable<KpiCardProps["accent"]>,
  { value: string; dot: string; border: string }
> = {
  default: {
    value: "text-white",
    dot: "bg-accent",
    border: "border-t-accent/45",
  },
  critical: {
    value: "text-sev-critical",
    dot: "bg-sev-critical",
    border: "border-t-sev-critical/60",
  },
  success: {
    value: "text-sev-low",
    dot: "bg-sev-low",
    border: "border-t-sev-low/60",
  },
  warning: {
    value: "text-sev-medium",
    dot: "bg-sev-medium",
    border: "border-t-sev-medium/60",
  },
};

export function KpiCard({
  label,
  value,
  hint,
  accent = "default",
}: KpiCardProps) {
  const palette = accentStyles[accent];

  const showPulse = accent === "critical" && Number(value) > 0;

  return (
    <div
      data-web-card
      data-web-tone={accent === "critical" ? "threat" : "cyan"}
      className={`soc-card soc-card-interactive border-t-2 ${palette.border} p-4 md:p-5`}
    >
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-medium text-ink-muted">{label}</p>
        <span
          className={`h-1.5 w-1.5 shrink-0 rounded-full ${palette.dot} ${
            showPulse ? "soc-status-node text-sev-critical" : ""
          }`}
          aria-hidden="true"
        />
      </div>
      <p
        className={`mt-2.5 text-2xl font-semibold tracking-tight tabular-nums sm:text-3xl ${palette.value}`}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-[11px] text-ink-muted">{hint}</p>}
    </div>
  );
}
