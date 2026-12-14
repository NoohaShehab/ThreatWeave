import { create } from "zustand";

import { ApiError, request } from "../services/api";
import type { AccountStatus, Role, User, UserListResponse } from "../types/api";

interface CreateUserInput {
  full_name: string;
  username: string;
  password: string;
  role: Role;
}

interface TeamState {
  users: User[];
  loading: boolean;
  error: string | null;
  fetchUsers: () => Promise<void>;
  createUser: (input: CreateUserInput) => Promise<void>;
  setStatus: (userId: string, status: AccountStatus) => Promise<void>;
  deleteUser: (userId: string) => Promise<void>;
  clearError: () => void;
}

function messageOf(error: unknown, fallback: string): string {
  return error instanceof ApiError ? error.message : fallback;
}

export const useTeamStore = create<TeamState>((set) => ({
  users: [],
  loading: false,
  error: null,

  async fetchUsers() {
    set({ loading: true, error: null });
    try {
      const data = await request<UserListResponse>("/users");
      set({ users: data.users, loading: false });
    } catch (error) {
      set({ loading: false, error: messageOf(error, "Unable to load accounts") });
    }
  },

  async createUser(input) {
    set({ error: null });
    try {
      const user = await request<User>("/users", {
        method: "POST",
        body: JSON.stringify(input),
      });
      set((state) => ({ users: [user, ...state.users] }));
    } catch (error) {
      set({ error: messageOf(error, "Unable to create the account") });
      throw error;
    }
  },

  async setStatus(userId, status) {
    set({ error: null });
    try {
      const user = await request<User>(`/users/${userId}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      set((state) => ({
        users: state.users.map((item) => (item.id === user.id ? user : item)),
      }));
    } catch (error) {
      set({ error: messageOf(error, "Unable to update the account") });
      throw error;
    }
  },

  async deleteUser(userId) {
    set({ error: null });
    try {
      await request<void>(`/users/${userId}`, { method: "DELETE" });
      set((state) => ({
        users: state.users.filter((item) => item.id !== userId),
      }));
    } catch (error) {
      set({ error: messageOf(error, "Unable to delete the account") });
      throw error;
    }
  },

  clearError() {
    set({ error: null });
  },
}));
