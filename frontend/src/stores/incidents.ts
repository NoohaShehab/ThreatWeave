import { create } from "zustand";

import { ApiError, request } from "../services/api";
import type {
  ActionDecisionResponse,
  ActionExecutionRecord,
  IncidentActionItem,
  IncidentActionsResponse,
  IncidentDetail,
  IncidentStatus,
  IncidentSummary,
  IncidentsPage,
  SseEvent,
} from "../types/api";

export interface IncidentFilters {
  status: string;
  severity: string;
  search: string;
}

export const EMPTY_INCIDENT_FILTERS: IncidentFilters = {
  status: "all",
  severity: "all",
  search: "",
};

interface IncidentsState {
  items: IncidentSummary[];
  page: number;
  pageSize: number;
  totalPages: number;
  totalItems: number;
  filters: IncidentFilters;
  loading: boolean;
  error: string | null;

  detail: IncidentDetail | null;
  loadingDetail: boolean;
  detailError: string | null;
  detailNotFound: boolean;

  updatingStatus: boolean;
  updateError: string | null;
  updateSuccess: string | null;

  actions: IncidentActionItem[];
  executions: ActionExecutionRecord[];
  loadingActions: boolean;
  actionPendingId: string | null;
  actionFeedback: { kind: "success" | "error"; message: string } | null;

  fetchIncidents: (page?: number, filters?: IncidentFilters) => Promise<void>;
  setPageSize: (pageSize: number) => Promise<void>;
  setFilters: (partial: Partial<IncidentFilters>) => Promise<void>;
  resetFilters: () => Promise<void>;
  fetchIncidentDetail: (incidentId: string) => Promise<void>;
  fetchIncidentActions: (incidentId: string) => Promise<void>;
  approveIncidentAction: (
    incidentId: string,
    actionId: string,
    decisionReason?: string,
  ) => Promise<void>;
  rejectIncidentAction: (
    incidentId: string,
    actionId: string,
    decisionReason?: string,
  ) => Promise<void>;
  rollbackIncidentAction: (
    incidentId: string,
    actionId: string,
    reason?: string,
  ) => Promise<void>;
  clearActionFeedback: () => void;
  updateIncidentStatus: (
    incidentId: string,
    status: IncidentStatus,
    reason?: string,
  ) => Promise<IncidentDetail | null>;
  clearUpdateFeedback: () => void;
  applyEvent: (event: SseEvent) => void;
}

const DEFAULT_PAGE_SIZE = 20;

function messageOf(error: unknown, fallback: string): string {
  return error instanceof ApiError ? error.message : fallback;
}

function buildIncidentsQuery(
  page: number,
  pageSize: number,
  filters: IncidentFilters,
): string {
  const params = new URLSearchParams({
    page: String(page),
    page_size: String(pageSize),
  });
  if (filters.status && filters.status !== "all") {
    params.set("status", filters.status);
  }
  if (filters.severity && filters.severity !== "all") {
    params.set("severity", filters.severity);
  }
  if (filters.search.trim()) {
    params.set("search", filters.search.trim());
  }
  return `/incidents?${params.toString()}`;
}

export const useIncidentsStore = create<IncidentsState>((set, get) => ({
  items: [],
  page: 1,
  pageSize: DEFAULT_PAGE_SIZE,
  totalPages: 0,
  totalItems: 0,
  filters: EMPTY_INCIDENT_FILTERS,
  loading: false,
  error: null,

  detail: null,
  loadingDetail: false,
  detailError: null,
  detailNotFound: false,

  updatingStatus: false,
  updateError: null,
  updateSuccess: null,

  actions: [],
  executions: [],
  loadingActions: false,
  actionPendingId: null,
  actionFeedback: null,

  async fetchIncidents(page, filtersOverride) {
    const target = page ?? get().page;
    const activeFilters = filtersOverride ?? get().filters;
    set({ loading: true, error: null });
    try {
      const data = await request<IncidentsPage>(
        buildIncidentsQuery(target, get().pageSize, activeFilters),
      );
      set({
        items: data.items,
        page: data.page,
        pageSize: data.page_size,
        totalPages: data.total_pages,
        totalItems: data.total_items,
        loading: false,
      });
    } catch (error) {
      set({
        loading: false,
        error: messageOf(error, "Unable to load incidents"),
      });
    }
  },

  async setPageSize(pageSize) {
    const nextSize = Math.min(Math.max(Math.trunc(pageSize) || DEFAULT_PAGE_SIZE, 1), 100);
    if (nextSize === get().pageSize && get().page === 1) {
      return;
    }
    set({ pageSize: nextSize, page: 1 });
    await get().fetchIncidents(1);
  },

  async setFilters(partial) {
    const nextFilters = { ...get().filters, ...partial };
    set({ filters: nextFilters });
    await get().fetchIncidents(1, nextFilters);
  },

  async resetFilters() {
    set({ filters: EMPTY_INCIDENT_FILTERS });
    await get().fetchIncidents(1, EMPTY_INCIDENT_FILTERS);
  },

  async fetchIncidentDetail(incidentId) {
    set({
      loadingDetail: true,
      detailError: null,
      detailNotFound: false,
      updateError: null,
      updateSuccess: null,
      actionFeedback: null,
    });
    try {
      const detail = await request<IncidentDetail>(
        `/incidents/${encodeURIComponent(incidentId)}`,
      );
      set({
        detail,
        loadingDetail: false,
        detailNotFound: false,
      });
    } catch (error) {
      const notFound = error instanceof ApiError && error.status === 404;
      set({
        detail: null,
        loadingDetail: false,
        detailNotFound: notFound,
        detailError: messageOf(error, "Unable to load incident details"),
      });
    }
  },

  async fetchIncidentActions(incidentId) {
    set({ loadingActions: true });
    try {
      const data = await request<IncidentActionsResponse>(
        `/incidents/${encodeURIComponent(incidentId)}/actions`,
      );
      set({
        actions: data.actions,
        executions: data.executions,
        loadingActions: false,
      });
    } catch {
      set({ loadingActions: false });
    }
  },

  async approveIncidentAction(incidentId, actionId, decisionReason) {
    set({ actionPendingId: actionId, actionFeedback: null });
    try {
      const res = await request<ActionDecisionResponse>(
        `/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(actionId)}/approve`,
        {
          method: "POST",
          body: JSON.stringify({
            decision_reason: decisionReason?.trim() ?? "",
            parameters: {},
          }),
        },
      );
      set((state) => ({
        actionPendingId: null,
        actions: state.actions.map((a) =>
          a.action_id === res.action.action_id ? res.action : a,
        ),
        executions: res.execution
          ? [
              res.execution,
              ...state.executions.filter(
                (e) => e.execution_id !== res.execution!.execution_id,
              ),
            ]
          : state.executions,
        actionFeedback: {
          kind:
            res.execution?.approval_status === "FAILED" ? "error" : "success",
          message:
            res.execution?.summary ||
            `Action ${res.action.action_id} ${res.action.approval_status.toLowerCase()}.`,
        },
      }));
      void get().fetchIncidentDetail(incidentId);
    } catch (error) {
      set({
        actionPendingId: null,
        actionFeedback: {
          kind: "error",
          message: messageOf(error, "Unable to approve and execute action"),
        },
      });
    }
  },

  async rejectIncidentAction(incidentId, actionId, decisionReason) {
    set({ actionPendingId: actionId, actionFeedback: null });
    try {
      const res = await request<ActionDecisionResponse>(
        `/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(actionId)}/reject`,
        {
          method: "POST",
          body: JSON.stringify({
            decision_reason: decisionReason?.trim() ?? "",
            parameters: {},
          }),
        },
      );
      set((state) => ({
        actionPendingId: null,
        actions: state.actions.map((a) =>
          a.action_id === res.action.action_id ? res.action : a,
        ),
        executions: res.execution
          ? [
              res.execution,
              ...state.executions.filter(
                (e) => e.execution_id !== res.execution!.execution_id,
              ),
            ]
          : state.executions,
        actionFeedback: {
          kind: "success",
          message: `Action ${res.action.action_id} rejected.`,
        },
      }));
      void get().fetchIncidentDetail(incidentId);
    } catch (error) {
      set({
        actionPendingId: null,
        actionFeedback: {
          kind: "error",
          message: messageOf(error, "Unable to reject action"),
        },
      });
    }
  },

  async rollbackIncidentAction(incidentId, actionId, reason) {
    set({ actionPendingId: actionId, actionFeedback: null });
    try {
      const res = await request<ActionDecisionResponse>(
        `/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(actionId)}/rollback`,
        {
          method: "POST",
          body: JSON.stringify({
            reason: reason?.trim() ?? "",
          }),
        },
      );
      set((state) => ({
        actionPendingId: null,
        actions: state.actions.map((a) =>
          a.action_id === res.action.action_id ? res.action : a,
        ),
        executions: res.execution
          ? [
              res.execution,
              ...state.executions.filter(
                (e) => e.execution_id !== res.execution!.execution_id,
              ),
            ]
          : state.executions,
        actionFeedback: {
          kind: "success",
          message: `Action ${res.action.action_id} rolled back.`,
        },
      }));
      void get().fetchIncidentDetail(incidentId);
    } catch (error) {
      set({
        actionPendingId: null,
        actionFeedback: {
          kind: "error",
          message: messageOf(error, "Unable to roll back action"),
        },
      });
    }
  },

  clearActionFeedback() {
    set({ actionFeedback: null });
  },

  async updateIncidentStatus(incidentId, status, reason) {
    set({ updatingStatus: true, updateError: null, updateSuccess: null });
    try {
      const updated = await request<IncidentDetail>(
        `/incidents/${encodeURIComponent(incidentId)}/status`,
        {
          method: "PATCH",
          body: JSON.stringify({
            status,
            reason: reason?.trim() ? reason.trim() : undefined,
          }),
        },
      );
      set((state) => ({
        detail: updated,
        items: state.items.map((item) =>
          item.incident_id === updated.incident_id
            ? {
                ...item,
                status: updated.status,
                updated_at: updated.updated_at,
              }
            : item,
        ),
        updatingStatus: false,
        updateSuccess: `Incident status updated to ${updated.status}.`,
      }));
      return updated;
    } catch (error) {
      set({
        updatingStatus: false,
        updateError: messageOf(error, "Unable to update incident status"),
      });
      return null;
    }
  },

  clearUpdateFeedback() {
    set({ updateError: null, updateSuccess: null });
  },

  applyEvent(event) {
    const { event: name, data } = event;
    const eventIncidentId =
      typeof data.incident_id === "string" ? data.incident_id : null;

    if (name === "incident_created" || name === "incident_updated") {
      void get().fetchIncidents(get().page);
      if (
        eventIncidentId &&
        get().detail?.incident_id === eventIncidentId
      ) {
        void get().fetchIncidentDetail(eventIncidentId);
        void get().fetchIncidentActions(eventIncidentId);
      }
      return;
    }

    if (
      (name === "action_executed" ||
        name === "action_failed" ||
        name === "action_rejected" ||
        name === "action_rolled_back") &&
      eventIncidentId &&
      get().detail?.incident_id === eventIncidentId
    ) {
      void get().fetchIncidentActions(eventIncidentId);
    }
  },
}));
