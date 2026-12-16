import { create } from "zustand";

import { ApiError, request } from "../services/api";
import type {
  AlertFilters,
  AlertRow,
  AlertTotals,
  AlertsPage,
  InvestigationStatus,
  InvestigationsPage,
  QueueStats,
  SseEvent,
} from "../types/api";

export interface Toast {
  id: string;
  investigationId: string;
  title: string;
  detail: string;
  count: number;
  kind: "new" | "deduplicated";
  createdAt: number;
}

export type StreamStatus = "connecting" | "open" | "closed" | "error";

export interface ActivityItem {
  id: string;
  event: string;
  message: string;
  tone: "info" | "success" | "warning" | "danger" | "muted";
  time: string;
  payload: Record<string, unknown>;
}

interface AlertsState {
  rows: AlertRow[];
  totals: AlertTotals | null;
  page: number;
  pageSize: number;
  totalPages: number;
  totalItems: number;
  filters: AlertFilters;
  loading: boolean;
  error: string | null;
  toasts: Toast[];
  stats: QueueStats | null;
  streamStatus: StreamStatus;
  activity: ActivityItem[];
  rawActivity: boolean;
  fetchPage: (page?: number, filters?: AlertFilters) => Promise<void>;
  setFilters: (filters: Partial<AlertFilters>) => Promise<void>;
  resetFilters: () => Promise<void>;
  fetchTotals: () => Promise<void>;
  fetchStats: () => Promise<void>;
  applyEvent: (event: SseEvent) => void;
  dismissToast: (id: string) => void;
  setStreamStatus: (status: StreamStatus) => void;
  toggleRawActivity: () => void;
  clearActivity: () => void;
}

const DEFAULT_PAGE_SIZE = 50;

export const EMPTY_ALERT_FILTERS: AlertFilters = {
  severity: "all",
  alert_type: "",
  start_time: "",
  end_time: "",
  search: "",
};

function toIsoParam(localValue: string): string | null {
  const trimmed = localValue.trim();
  if (!trimmed) return null;
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) return trimmed;
  return parsed.toISOString();
}

function buildAlertsQuery(
  page: number,
  pageSize: number,
  filters: AlertFilters,
): string {
  const params = new URLSearchParams({
    page: String(page),
    page_size: String(pageSize),
  });
  if (filters.severity && filters.severity !== "all") {
    params.set("severity", filters.severity);
  }
  if (filters.alert_type.trim()) {
    params.set("alert_type", filters.alert_type.trim());
  }
  const startIso = toIsoParam(filters.start_time);
  if (startIso) {
    params.set("start_time", startIso);
  }
  const endIso = toIsoParam(filters.end_time);
  if (endIso) {
    params.set("end_time", endIso);
  }
  if (filters.search.trim()) {
    params.set("search", filters.search.trim());
  }
  return `/alerts?${params.toString()}`;
}

function matchesActiveFilters(row: AlertRow, filters: AlertFilters): boolean {
  if (
    filters.severity &&
    filters.severity !== "all" &&
    row.severity.toLowerCase() !== filters.severity.toLowerCase()
  ) {
    return false;
  }
  if (
    filters.alert_type.trim() &&
    !row.alert_type.toLowerCase().includes(filters.alert_type.trim().toLowerCase())
  ) {
    return false;
  }
  const ts = new Date(row.event_timestamp).getTime();
  if (!Number.isNaN(ts)) {
    if (filters.start_time.trim()) {
      const startMs = new Date(filters.start_time).getTime();
      if (!Number.isNaN(startMs) && ts < startMs) return false;
    }
    if (filters.end_time.trim()) {
      const endMs = new Date(filters.end_time).getTime();
      if (!Number.isNaN(endMs) && ts > endMs) return false;
    }
  }
  if (filters.search.trim()) {
    const q = filters.search.trim().toLowerCase();
    const haystack = [
      row.alert_id,
      row.alert_type,
      row.source_ip,
      row.target ?? "",
      row.rule_title ?? "",
    ]
      .join(" ")
      .toLowerCase();
    if (!haystack.includes(q)) return false;
  }
  return true;
}

function messageOf(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  return "Unable to load alerts";
}

function describeEvent(
  name: string,
  data: Record<string, unknown>,
): { message: string; tone: ActivityItem["tone"] } {
  const id = String(data.investigation_id ?? "");
  const alertType =
    typeof data.alert_type === "string"
      ? data.alert_type.replace(/_/g, " ")
      : "security alert";
  switch (name) {
    case "connected":
      return { message: "Connected to live event stream.", tone: "success" };
    case "investigation_queued":
      return { message: `New alert queued as ${id} (${alertType}).`, tone: "info" };
    case "alert_deduplicated":
      return {
        message: `Duplicate alert ${String(data.alert_id ?? "")} merged into ${id}.`,
        tone: "warning",
      };
    case "worker_started":
      return {
        message: `Worker picked up ${id} (${data.active_workers ?? "?"}/${data.max_jobs ?? "?"} busy).`,
        tone: "info",
      };
    case "investigation_progress": {
      const step = String(data.step ?? "");
      const stepData =
        typeof data.data === "object" && data.data !== null
          ? (data.data as Record<string, unknown>)
          : {};
      const agent =
        typeof stepData.agent === "string" && stepData.agent.trim()
          ? stepData.agent.trim()
          : null;

      if (step === "agent_started" && agent) {
        return { message: `${id}: ${agent} started.`, tone: "info" };
      }
      if (step === "agent_completed" && agent) {
        return { message: `${id}: ${agent} finished.`, tone: "success" };
      }
      if (step === "agent_failed" && agent) {
        const failStatus =
          typeof stepData.status === "string" && stepData.status.trim()
            ? stepData.status.trim()
            : "failed";
        return { message: `${id}: ${agent} ${failStatus}.`, tone: "danger" };
      }
      if (
        step === "routing_completed" &&
        Array.isArray(stepData.selected_agents) &&
        stepData.selected_agents.length > 0
      ) {
        return {
          message: `${id}: routing completed (${stepData.selected_agents.map(String).join(", ")}).`,
          tone: "muted",
        };
      }
      if (step === "pivot_triggered" && typeof stepData.target_agent === "string") {
        return {
          message: `${id}: pivot triggered → ${stepData.target_agent}.`,
          tone: "warning",
        };
      }
      return {
        message: `${id}: ${step.replace(/_/g, " ")}.`,
        tone: "muted",
      };
    }
    case "investigation_completed":
      return {
        message: `${id} finished (${String(data.status ?? "completed")}).`,
        tone: "success",
      };
    case "investigation_failed":
      return {
        message: `${id} failed: ${String(data.error ?? "unknown error")}.`,
        tone: "danger",
      };
    case "incident_created":
      return {
        message: `Incident ${String(data.incident_id ?? "")} created${data.title ? `: ${String(data.title)}` : ""}.`,
        tone: "warning",
      };
    case "incident_updated":
      return {
        message: `Incident ${String(data.incident_id ?? "")} updated with new findings.`,
        tone: "info",
      };
    case "action_executed":
      return {
        message: `Action ${String(data.action_id ?? "")} executed on ${String(data.incident_id ?? "")}.`,
        tone: "success",
      };
    case "action_failed":
      return {
        message: `Action ${String(data.action_id ?? "")} failed on ${String(data.incident_id ?? "")}.`,
        tone: "danger",
      };
    case "action_rejected":
      return {
        message: `Action ${String(data.action_id ?? "")} rejected on ${String(data.incident_id ?? "")}.`,
        tone: "muted",
      };
    case "action_rolled_back":
      return {
        message: `Action ${String(data.action_id ?? "")} rolled back on ${String(data.incident_id ?? "")}.`,
        tone: "warning",
      };
    default:
      return { message: `${name}${id ? `: ${id}` : ""}`, tone: "muted" };
  }
}

function buildActivity(
  name: string,
  data: Record<string, unknown>,
): ActivityItem {
  const described = describeEvent(name, data);
  return {
    id: `${name}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    event: name,
    message: described.message,
    tone: described.tone,
    time: new Date().toISOString(),
    payload: data,
  };
}

function extractReportConfidence(report: unknown): number | null {
  if (typeof report !== "object" || report === null) return null;
  const obj = report as Record<string, unknown>;
  if (typeof obj.confidence === "number") return obj.confidence;

  const nested =
    typeof obj.report === "object" && obj.report !== null
      ? (obj.report as Record<string, unknown>)
      : obj;
  if (typeof nested.confidence === "number") return nested.confidence;

  if (Array.isArray(nested.results)) {
    const scores = nested.results
      .filter(
        (item): item is Record<string, unknown> =>
          typeof item === "object" &&
          item !== null &&
          typeof (item as Record<string, unknown>).confidence === "number",
      )
      .map((item) => item.confidence as number);
    if (scores.length > 0) {
      return Math.max(...scores);
    }
  }
  return null;
}

export const useAlertsStore = create<AlertsState>((set, get) => ({
  rows: [],
  totals: null,
  page: 1,
  pageSize: DEFAULT_PAGE_SIZE,
  totalPages: 0,
  totalItems: 0,
  filters: EMPTY_ALERT_FILTERS,
  loading: false,
  error: null,
  toasts: [],
  stats: null,
  streamStatus: "closed",
  activity: [],
  rawActivity: false,

  async fetchPage(page, filtersOverride) {
    const target = page ?? get().page;
    const activeFilters = filtersOverride ?? get().filters;
    set({ loading: true, error: null });
    try {
      const data = await request<AlertsPage>(
        buildAlertsQuery(target, get().pageSize, activeFilters),
      );
      set({
        rows: data.items,
        totals: data.totals,
        page: data.page,
        pageSize: data.page_size,
        totalPages: data.total_pages,
        totalItems: data.total_items,
        loading: false,
      });
    } catch (error) {
      set({ loading: false, error: messageOf(error) });
    }
  },

  async setFilters(partial) {
    const nextFilters = { ...get().filters, ...partial };
    set({ filters: nextFilters });
    await get().fetchPage(1, nextFilters);
  },

  async resetFilters() {
    set({ filters: EMPTY_ALERT_FILTERS });
    await get().fetchPage(1, EMPTY_ALERT_FILTERS);
  },

  async fetchTotals() {
    try {
      const totals = await request<AlertTotals>("/alerts/summary");
      set({ totals });
    } catch {
      // Keep the last known totals; the table error banner is authoritative.
    }
  },

  async fetchStats() {
    try {
      const data = await request<InvestigationsPage>(
        "/investigations?page=1&page_size=1",
      );
      set({ stats: data.stats });
    } catch {
      // Keep the last known worker stats.
    }
  },

  applyEvent(event) {
    const { event: name, data } = event;

    if (name !== "connected") {
      void get().fetchStats();
    }
    set((state) => ({
      activity: [buildActivity(name, data), ...state.activity].slice(0, 40),
    }));

    if (name === "connected") {
      return;
    }

    if (name === "investigation_queued") {
      const row: AlertRow = {
        alert_id: String(data.alert_id),
        alert_type: String(data.alert_type ?? "unknown"),
        severity: String(data.severity ?? "info"),
        source_ip: String(data.source_ip ?? "unknown"),
        target: (data.target as string | null) ?? "unknown",
        event_timestamp: String(data.event_timestamp ?? new Date().toISOString()),
        duplicate_count: Number(data.duplicate_count ?? 1),
        investigation_id: String(data.investigation_id),
        status: (data.status as InvestigationStatus) ?? "queued",
        confidence: null,
      };
      set((state) => {
        const shouldInsert =
          state.page === 1 && matchesActiveFilters(row, state.filters);
        return {
          // New alerts belong to the newest page; on any other page or when
          // filtered out, the rows on screen must not shift.
          rows: shouldInsert
            ? [
                row,
                ...state.rows.filter((item) => item.alert_id !== row.alert_id),
              ].slice(0, state.pageSize)
            : state.rows,
          totalItems: shouldInsert ? state.totalItems + 1 : state.totalItems,
          totals: state.totals
            ? {
                ...state.totals,
                alerts: state.totals.alerts + 1,
                in_progress: state.totals.in_progress + 1,
              }
            : state.totals,
          toasts: [
            {
              id: `toast-${row.investigation_id}`,
              investigationId: row.investigation_id!,
              title: "New alert queued",
              detail: `${row.severity.toUpperCase()} · ${row.alert_type} · ${row.source_ip} → ${row.target ?? "unknown"}`,
              count: 1,
              kind: "new" as const,
              createdAt: Date.now(),
            },
            ...state.toasts.filter(
              (toast) => toast.investigationId !== row.investigation_id,
            ),
          ],
        };
      });
      void get().fetchTotals();
      return;
    }

    if (name === "alert_deduplicated") {
      const investigationId = String(data.investigation_id);
      const alertId = String(data.alert_id);
      set((state) => {
        const existing = state.rows.find(
          (row) => row.investigation_id === investigationId,
        );
        const nextCount =
          typeof data.duplicate_count === "number"
            ? data.duplicate_count
            : (existing?.duplicate_count ?? 1) + 1;

        const existingToast = state.toasts.find(
          (toast) => toast.investigationId === investigationId,
        );

        return {
          rows: state.rows.map((row) =>
            row.investigation_id === investigationId
              ? { ...row, duplicate_count: nextCount }
              : row,
          ),
          totals: state.totals
            ? {
                ...state.totals,
                duplicates_collapsed: state.totals.duplicates_collapsed + 1,
              }
            : state.totals,
          toasts: existingToast
            ? state.toasts.map((toast) =>
                toast.id === existingToast.id
                  ? { ...toast, count: toast.count + 1, createdAt: Date.now() }
                  : toast,
              )
            : [
                {
                  id: `toast-${investigationId}`,
                  investigationId,
                  title: "Duplicate alert collapsed",
                  detail: `${alertId} linked to the existing investigation`,
                  count: 1,
                  kind: "deduplicated" as const,
                  createdAt: Date.now(),
                },
                ...state.toasts,
              ],
        };
      });
      void get().fetchTotals();
      return;
    }

    if (
      name === "worker_started" ||
      name === "investigation_progress" ||
      name === "investigation_completed" ||
      name === "investigation_failed"
    ) {
      const investigationId = String(data.investigation_id);
      const nextStatus: InvestigationStatus =
        name === "worker_started" || name === "investigation_progress"
          ? "running"
          : name === "investigation_completed"
            ? ((data.status as InvestigationStatus) ?? "completed")
            : "failed";

      const nextConfidence =
        name === "investigation_completed"
          ? extractReportConfidence(data.report)
          : null;

      set((state) => {
        const updatedRows = state.rows.map((row) =>
          row.investigation_id === investigationId
            ? {
                ...row,
                status: nextStatus,
                ...(nextConfidence !== null ? { confidence: nextConfidence } : {}),
              }
            : row,
        );
        const previous = state.rows.find(
          (row) => row.investigation_id === investigationId,
        )?.status;
        const wasInProgress =
          previous === "queued" || previous === "running" || previous == null;
        const totals = state.totals
          ? {
              ...state.totals,
              in_progress:
                wasInProgress && nextStatus !== "running"
                  ? Math.max(0, state.totals.in_progress - 1)
                  : state.totals.in_progress,
              completed:
                nextStatus === "completed"
                  ? state.totals.completed + 1
                  : state.totals.completed,
              failed:
                nextStatus === "failed"
                  ? state.totals.failed + 1
                  : state.totals.failed,
            }
          : state.totals;
        return { rows: updatedRows, totals };
      });
      if (
        name === "investigation_completed" ||
        name === "investigation_failed"
      ) {
        void get().fetchPage(get().page);
      }
    }
  },

  dismissToast(id) {
    set((state) => ({ toasts: state.toasts.filter((toast) => toast.id !== id) }));
  },

  setStreamStatus(status) {
    set({ streamStatus: status });
  },

  toggleRawActivity() {
    set((state) => ({ rawActivity: !state.rawActivity }));
  },

  clearActivity() {
    set({ activity: [] });
  },
}));
