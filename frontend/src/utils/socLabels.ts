import type { ApprovalStatus } from "../types/api";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function pickText(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

export function formatFieldLabel(value: string): string {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(parsed);
}

export function formatShortTimestamp(value: string | null | undefined): string {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(parsed);
}

export function formatConfidence(confidence: number | null | undefined): string {
  if (typeof confidence !== "number" || Number.isNaN(confidence)) {
    return "Unavailable";
  }
  return `${Math.round(confidence * 100)}%`;
}

const AGENT_LABELS: Record<string, string> = {
  web: "Web Agent",
  web_agent: "Web Agent",
  network: "Network Agent",
  network_agent: "Network Agent",
  os: "OS Agent",
  os_agent: "OS Agent",
  correlator: "Correlator Agent",
  response: "Response Agent",
  orchestrator: "Orchestrator",
};

export function formatAgentLabel(agentId: string | null | undefined): string {
  if (!agentId) return "Agent";
  const key = agentId.trim().toLowerCase();
  return AGENT_LABELS[key] ?? formatFieldLabel(agentId);
}

const ALERT_TYPE_LABELS: Record<string, string> = {
  w_01: "Web SQL Injection (W-01)",
  w_02: "Web Command Injection (W-02)",
  w_03: "Web Path Traversal & LFI (W-03)",
  w_04: "SSRF & Outbound Correlation (W-04)",
  confirmed_ssrf_correlated: "Confirmed Correlated SSRF (W-04)",
  unconfirmed_ssrf_attempt: "Unconfirmed SSRF Attempt (W-04)",
  w_05: "Suspicious Web File Upload (W-05)",
  w_06: "Web Login Brute Force (W-06)",
  w_07: "Web Path Enumeration Burst (W-07)",
  n_01_debian: "TCP Vertical Port Scan (N-01)",
  n_01_webserver: "TCP Vertical Port Scan (N-01)",
  n_02_debian: "UDP Vertical Port Scan (N-02)",
  n_02_webserver: "UDP Vertical Port Scan (N-02)",
  n_03_debian: "Slow Port Scan (N-03)",
  n_03_webserver: "Slow Port Scan (N-03)",
  n_04_horizontal: "Horizontal Port Scan (N-04)",
  n_05_debian: "Service Enumeration (N-05)",
  n_05_webserver: "Service Enumeration (N-05)",
  h_01_debian: "SSH Brute Force (H-01)",
  h_01_webserver: "SSH Brute Force (H-01)",
  h_02_debian: "SSH Login After Failures (H-02)",
  h_02_webserver: "SSH Login After Failures (H-02)",
  h_03: "Suspicious Sudo Activity (H-03)",
  h_04: "New User Account Creation (H-04)",
  h_05: "Privilege Escalation Indicators (H-05)",
  h_06: "Suspicious Process Execution (H-06)",
  h_07: "Host Persistence Modification (H-07)",
  h_08: "Sensitive Config Access (H-08)",
  h_09: "Security Service Modification (H-09)",
  sig_w_01: "Sigma Web SQL Injection",
  sig_w_02: "Sigma Web Command / XSS",
  sig_w_03: "Sigma Path Traversal",
  sig_w_04: "Sigma Web Exploit Probe",
  sig_n_01: "External DNS Interaction",
};

export function formatAlertType(alertType: string | null | undefined): string {
  if (!alertType) return "Unknown alert";
  const key = alertType.trim().toLowerCase();
  return ALERT_TYPE_LABELS[key] ?? formatFieldLabel(alertType);
}

export interface ActionTypeMeta {
  label: string;
  category: string;
  badgeClass: string;
}

const ACTION_TYPE_META: Record<string, ActionTypeMeta> = {
  VERIFY_AUTHORIZED_ACTIVITY: {
    label: "Verify Authorized Activity",
    category: "Investigation · Low Risk",
    badgeClass: "border-sev-info/40 bg-sev-info/10 text-sev-info",
  },
  CONTAINMENT_REVIEW: {
    label: "Containment Review",
    category: "Review · Low Risk",
    badgeClass: "border-sev-info/40 bg-sev-info/10 text-sev-info",
  },
  BLOCK_PORT: {
    label: "Block Network Port",
    category: "Containment · Medium Risk",
    badgeClass: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
  BLOCK_IP: {
    label: "Block Source IP",
    category: "Containment · Medium Risk",
    badgeClass: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
  KILL_PROCESS: {
    label: "Terminate Process",
    category: "Containment · High Risk",
    badgeClass: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  },
  DISABLE_ACCOUNT: {
    label: "Disable User Account",
    category: "Identity · High Risk",
    badgeClass: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  },
  ISOLATE_HOST: {
    label: "Isolate Host from Network",
    category: "Containment · Critical Risk",
    badgeClass: "border-sev-critical/45 bg-sev-critical/10 text-sev-critical",
  },
};

export function getActionTypeMeta(actionType: string | null | undefined): ActionTypeMeta {
  if (!actionType) {
    return {
      label: "Recommended Action",
      category: "Response",
      badgeClass: "border-line-strong bg-surface-raised text-ink-muted",
    };
  }
  const key = actionType.trim().toUpperCase();
  return (
    ACTION_TYPE_META[key] ?? {
      label: formatFieldLabel(actionType.toLowerCase()),
      category: "Response Action",
      badgeClass: "border-line-strong bg-surface-raised text-ink-muted",
    }
  );
}

export const APPROVAL_STATUS_META: Record<
  ApprovalStatus,
  { label: string; style: string }
> = {
  PENDING_APPROVAL: {
    label: "Awaiting Approval",
    style: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  },
  APPROVED: {
    label: "Approved",
    style: "border-accent/40 bg-accent/10 text-accent",
  },
  EXECUTED: {
    label: "Executed",
    style: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  },
  REJECTED: {
    label: "Rejected",
    style: "border-line-strong bg-surface-raised text-ink-muted",
  },
  FAILED: {
    label: "Execution Failed",
    style: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  },
  CANCELLED: {
    label: "Cancelled",
    style: "border-line-strong bg-surface-raised text-ink-muted",
  },
};

/**
 * Detect whether a payload explicitly carries `labels.simulation === true`.
 * Never infers simulation from `scenario_id` or URL strings alone.
 */
export function hasExplicitSimulationLabel(value: unknown, depth = 0): boolean {
  if (depth > 4 || value === null || value === undefined) return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasExplicitSimulationLabel(item, depth + 1));
  }
  if (!isRecord(value)) return false;

  if (isRecord(value.labels) && value.labels.simulation === true) {
    return true;
  }

  for (const nested of Object.values(value)) {
    if (isRecord(nested) || Array.isArray(nested)) {
      if (hasExplicitSimulationLabel(nested, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

export interface PrimaryAlertMeta {
  alertId: string | null;
  ruleId: string | null;
  ruleTitle: string | null;
  alertType: string | null;
  severity: string | null;
  sourceIp: string | null;
  targetIp: string | null;
  targetAsset: string | null;
  timestamp: string | null;
  details: Record<string, unknown> | null;
}

export function extractPrimaryAlertMeta(pa: unknown): PrimaryAlertMeta | null {
  if (!isRecord(pa)) return null;
  const details = isRecord(pa.details) ? pa.details : null;
  const src = isRecord(pa.source) ? pa.source : null;
  const tgt = isRecord(pa.target) ? pa.target : null;

  return {
    alertId: pickText(pa.alert_id),
    ruleId: pickText(pa.rule_id),
    ruleTitle: details ? pickText(details.rule_title) : null,
    alertType: pickText(pa.alert_type),
    severity: pickText(pa.severity),
    sourceIp: src ? pickText(src.ip) : null,
    targetIp: tgt ? pickText(tgt.ip) : null,
    targetAsset: tgt ? pickText(tgt.asset) : null,
    timestamp: pickText(pa.timestamp),
    details,
  };
}
