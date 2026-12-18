interface EntityChipProps {
  label?: string;
  value: string;
  tone?: "default" | "accent" | "mitre" | "simulated";
  mono?: boolean;
}

const toneClasses: Record<NonNullable<EntityChipProps["tone"]>, string> = {
  default: "border-line bg-surface text-ink",
  accent: "border-accent/35 bg-accent/10 text-accent",
  mitre: "border-sev-high/35 bg-sev-high/10 text-sev-high",
  simulated: "border-sev-info/40 bg-sev-info/10 text-sev-info",
};

export function EntityChip({
  label,
  value,
  tone = "default",
  mono = true,
}: EntityChipProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] ${toneClasses[tone]}`}
    >
      {label && (
        <span className="font-sans text-[10px] font-medium uppercase tracking-wide text-ink-muted">
          {label}
        </span>
      )}
      <span className={mono ? "font-mono font-medium" : "font-medium"}>
        {value}
      </span>
    </span>
  );
}
