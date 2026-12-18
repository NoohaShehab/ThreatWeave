import { EntityChip } from "../../components/EntityChip";
import { isRecord } from "../../utils/socLabels";

interface MitreAttackStripProps {
  primaryAlertDetails?: Record<string, unknown> | null;
  findings: unknown[];
}

const MITRE_ID_RE = /\bT\d{4}(?:\.\d{3})?\b/g;

function extractMitreTechniques(
  details: Record<string, unknown> | null | undefined,
  findings: unknown[],
): string[] {
  const found = new Set<string>();

  if (details) {
    const rawList = details.mitre_techniques;
    if (Array.isArray(rawList)) {
      for (const item of rawList) {
        if (typeof item === "string" && item.trim()) {
          found.add(item.trim().toUpperCase());
        }
      }
    }
    const tags = details.tags;
    if (Array.isArray(tags)) {
      for (const tag of tags) {
        if (typeof tag === "string") {
          const matches = tag.toUpperCase().match(MITRE_ID_RE);
          if (matches) matches.forEach((m) => found.add(m));
        }
      }
    }
  }

  for (const f of findings) {
    const text = typeof f === "string" ? f : isRecord(f) ? JSON.stringify(f) : "";
    const matches = text.toUpperCase().match(MITRE_ID_RE);
    if (matches) matches.forEach((m) => found.add(m));
  }

  return Array.from(found).sort();
}

export function MitreAttackStrip({
  primaryAlertDetails,
  findings,
}: MitreAttackStripProps) {
  const techniques = extractMitreTechniques(primaryAlertDetails, findings);

  return (
    <section className="soc-card p-4 md:px-5" aria-label="MITRE ATT&CK context">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
          MITRE ATT&amp;CK Context
        </h2>
        {techniques.length === 0 ? (
          <span className="text-xs text-ink-muted">
            No MITRE ATT&amp;CK techniques recorded on this alert.
          </span>
        ) : (
          <div className="flex flex-wrap gap-2">
            {techniques.map((tech) => (
              <EntityChip key={tech} value={tech} tone="mitre" />
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
