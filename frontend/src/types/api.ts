export type Role = "admin" | "soc_analyst";
export type AccountStatus = "active" | "suspended";
export type InvestigationStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed";
export type IncidentStatus =
  | "OPEN"
  | "INVESTIGATING"
  | "UNCERTAIN"
  | "CLOSED"
  | "MERGED";

export interface User {
  id: string;
  username: string;
  full_name: string;
  role: Role;
  status: AccountStatus;
  created_at: string;
  permissions?: string[];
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
  rule_id?: string | null;
  rule_title?: string | null;
  target_ip?: string | null;
  target_asset?: string | null;
  description?: string | null;
}

export interface AlertFilters {
  severity: string;
  alert_type: string;
  start_time: string;
  end_time: string;
  search: string;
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
  | "investigation_failed"
  | "incident_created"
  | "incident_updated"
  | "action_executed"
  | "action_failed"
  | "action_rejected"
  | "action_rolled_back";

export interface SseEvent {
  event: SseEventName;
  data: Record<string, unknown>;
}

export interface IncidentSummary {
  incident_id: string;
  title: string;
  summary: string;
  severity: string;
  status: IncidentStatus;
  confidence: number;
  alert_ids: string[];
  investigation_ids: string[];
  finding_ids: string[];
  linked_alerts_count: number;
  linked_investigations_count: number;
  agent_sources: string[];
  first_observed_time: string | null;
  last_observed_time: string | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentsPage {
  items: IncidentSummary[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export interface LinkedInvestigationSummary {
  investigation_id: string;
  alert_id: string;
  status: InvestigationStatus | string;
  confidence: number | null;
  findings: unknown[];
  recommended_actions: RecommendedAction[];
  created_at: string;
  completed_at: string | null;
}

export interface IncidentAuditEntry {
  timestamp: string;
  action: string;
  reason: string;
  alert_ids?: string[];
  finding_ids?: string[];
  details?: Record<string, unknown>;
}

export interface IncidentDetail extends IncidentSummary {
  confidence_rationale: string;
  confirmed_facts: string[];
  hypotheses: string[];
  cross_agent_analysis: string;
  impact_assessment: string;
  unconfirmed_impact: string[];
  missing_information: string[];
  attack_chain: Array<Record<string, unknown>>;
  timeline: Array<Record<string, unknown>>;
  evidence: Array<Record<string, unknown>>;
  recommended_actions: Array<Record<string, unknown>>;
  audit_history: IncidentAuditEntry[];
  details: Record<string, unknown>;
  linked_alerts: AlertRow[];
  linked_investigations: LinkedInvestigationSummary[];
}

export interface IncidentStatusUpdateRequest {
  status: IncidentStatus;
  reason?: string;
}

export type ApprovalStatus =
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED"
  | "EXECUTED"
  | "FAILED"
  | "CANCELLED";

export type ExecutionMode = "dry_run" | "docker" | "ssh" | "local";

export interface ToolCallRecord {
  tool_name: string;
  arguments: Record<string, unknown>;
  command_preview: string | null;
  mode: ExecutionMode;
  success: boolean;
  verified: boolean;
  stdout: string;
  stderr: string;
  duration_ms: number;
  executed_at: string;
}

export interface RollbackSpec {
  supported: boolean;
  tool_name: string | null;
  arguments: Record<string, unknown>;
  command_preview: string | null;
  rolled_back: boolean;
  rolled_back_at: string | null;
  rolled_back_by: string | null;
  rollback_reason: string | null;
}

export interface ActionExecutionRecord {
  execution_id: string;
  incident_id: string;
  action_id: string;
  action_type: string;
  target: string;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  decision_reason: string | null;
  mode: ExecutionMode;
  tool_calls: ToolCallRecord[];
  summary: string;
  error: string | null;
  rollback: RollbackSpec | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentActionItem {
  action_id: string;
  incident_id?: string | null;
  action_type: string;
  name?: string;
  description: string;
  target: string;
  reason: string;
  expected_benefit?: string;
  risks?: string[];
  prerequisites?: string[];
  confidence?: number;
  approval_status: ApprovalStatus;
  approved_by?: string | null;
  decision_reason?: string | null;
  decided_at?: string | null;
  [key: string]: unknown;
}

export interface IncidentActionsResponse {
  incident_id: string;
  actions: IncidentActionItem[];
  executions: ActionExecutionRecord[];
}

export interface ActionDecisionResponse {
  action: IncidentActionItem;
  execution: ActionExecutionRecord | null;
}
