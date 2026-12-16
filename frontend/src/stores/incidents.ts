import { create } from "zustand";

import { ApiError, request } from "../services/api";
import type {
  IncidentDetail,
  IncidentStatus,
  IncidentSummary,
  IncidentsPage,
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

  fetchIncidents: (page?: number, filters?: IncidentFilters) => Promise<void>;
  setFilters: (partial: Partial<IncidentFilters>) => Promise<void>;
  resetFilters: () => Promise<void>;
  fetchIncidentDetail: (incidentId: string) => Promise<void>;
  updateIncidentStatus: (
    incidentId: string,
    status: IncidentStatus,
    reason?: string,
  ) => Promise<IncidentDetail | null>;
  clearUpdateFeedback: () => void;
}

const DEFAULT_PAGE_SIZE = 50;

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
}));
