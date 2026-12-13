import { create } from "zustand";

import { ApiError, api } from "../services/api";
import type { User } from "../types/api";

const TOKEN_KEY = "threatweave.token";
const USER_KEY = "threatweave.user";

interface AuthState {
  token: string | null;
  user: User | null;
  status: "idle" | "authenticating" | "authenticated" | "error";
  error: string | null;
  isAdmin: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  hydrate: () => void;
}

function readSession(): { token: string | null; user: User | null } {
  try {
    const token = sessionStorage.getItem(TOKEN_KEY);
    const rawUser = sessionStorage.getItem(USER_KEY);
    return {
      token,
      user: rawUser ? (JSON.parse(rawUser) as User) : null,
    };
  } catch {
    return { token: null, user: null };
  }
}

function persistSession(token: string, user: User): void {
  sessionStorage.setItem(TOKEN_KEY, token);
  sessionStorage.setItem(USER_KEY, JSON.stringify(user));
}

function clearSession(): void {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(USER_KEY);
}

const initial = readSession();

export const useAuthStore = create<AuthState>((set) => ({
  token: initial.token,
  user: initial.user,
  status: initial.token ? "authenticated" : "idle",
  error: null,
  isAdmin: initial.user?.role === "admin",

  async login(username: string, password: string) {
    set({ status: "authenticating", error: null });
    try {
      const response = await api.login(username.trim(), password);
      persistSession(response.access_token, response.user);
      set({
        token: response.access_token,
        user: response.user,
        status: "authenticated",
        error: null,
        isAdmin: response.user.role === "admin",
      });
    } catch (error) {
      const message =
        error instanceof ApiError
          ? error.status === 429
            ? "Too many sign-in attempts. Try again shortly."
            : error.message
          : "Unable to reach the server";
      clearSession();
      set({
        token: null,
        user: null,
        status: "error",
        error: message,
        isAdmin: false,
      });
      throw error;
    }
  },

  logout() {
    clearSession();
    set({
      token: null,
      user: null,
      status: "idle",
      error: null,
      isAdmin: false,
    });
  },

  hydrate() {
    const { token, user } = readSession();
    set({
      token,
      user,
      status: token ? "authenticated" : "idle",
      isAdmin: user?.role === "admin",
    });
  },
}));
