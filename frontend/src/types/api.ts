export type Role = "admin" | "soc_analyst";
export type AccountStatus = "active" | "suspended";
export type InvestigationStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed";

export interface User {
  id: string;
  username: string;
  full_name: string;
  role: Role;
  status: AccountStatus;
  created_at: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: User;
}

export interface UserListResponse {
  users: User[];
}

export interface AlertRow {
  alert_id: string;
  alert_type: string;
  severity: string;
  source_ip: string;
  target: string | null;
  event_timestamp: string;
  duplicate_count: number;
  investigation_id: string | null;
  status: InvestigationStatus | null;
  confidence: number | null;
}

export interface AlertTotals {
  alerts: number;
  duplicates_collapsed: number;
  in_progress: number;
  completed: number;
  failed: number;
}

export interface AlertsPage {
  items: AlertRow[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
  totals: AlertTotals;
}

export interface QueueStats {
  queued_jobs: number;
  active_workers: number;
  max_workers: number;
  active_investigation_ids: string[];
}

export interface InvestigationRecord {
  investigation_id: string;
  dedup_key: string;
  status: InvestigationStatus;
  alert_ids: string[];
  primary_alert: unknown;
  progress: unknown[];
  report: Record<string, unknown> | null;
  error: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface InvestigationsPage {
  investigations: InvestigationRecord[];
  stats: QueueStats;
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export type RecommendedAction =
  | string
  | {
      action?: string;
      title?: string;
      description?: string;
      text?: string;
      rationale?: string;
      [key: string]: unknown;
    };

export interface ReportPayload {
  investigation_id: string;
  alert_id: string;
  status: Exclude<InvestigationStatus, "queued" | "running">;
  confidence: number | null;
  results: Record<string, unknown> | unknown[];
  findings: unknown[];
  evidence: unknown[];
  outcomes: unknown[];
  llm_events: unknown[];
  recommended_actions: RecommendedAction[];
  created_at: string | null;
}

interface BaseEvent {
  investigation_id: string;
  alert_id: string;
}

export interface InvestigationQueuedEvent extends BaseEvent {
  event: "investigation_queued";
  data: BaseEvent & {
    alert_type: string;
    severity: string;
    dedup_key: string;
    source_ip: string;
    target: string;
    event_timestamp: string;
    duplicate_count: number;
    status: InvestigationStatus;
  };
}

export interface AlertDeduplicatedEvent extends BaseEvent {
  event: "alert_deduplicated";
  data: BaseEvent & {
    dedup_key: string;
    linked_alert_ids: string[];
    duplicate_count: number | null;
    alert_type: string;
    severity: string;
  };
}

export type SseEventName =
  | "connected"
  | "investigation_queued"
  | "alert_deduplicated"
  | "worker_started"
  | "investigation_progress"
  | "investigation_completed"
  | "investigation_failed";

export interface SseEvent {
  event: SseEventName;
  data: Record<string, unknown>;
}
