import { useEffect, useMemo, useState } from "react";

import { KpiCard } from "../components/KpiCard";
import { RefreshIcon } from "../components/SocIcons";
import { useAuthStore } from "../stores/auth";
import { useTeamStore } from "../stores/team";
import type { Role } from "../types/api";

const initialForm = {
  full_name: "",
  username: "",
  password: "",
  role: "soc_analyst" as Role,
};

export function TeamPage() {
  const currentUser = useAuthStore((state) => state.user);
  const users = useTeamStore((state) => state.users);
  const loading = useTeamStore((state) => state.loading);
  const error = useTeamStore((state) => state.error);
  const fetchUsers = useTeamStore((state) => state.fetchUsers);
  const createUser = useTeamStore((state) => state.createUser);
  const setStatus = useTeamStore((state) => state.setStatus);
  const deleteUser = useTeamStore((state) => state.deleteUser);
  const clearError = useTeamStore((state) => state.clearError);

  const [form, setForm] = useState(initialForm);
  const [pending, setPending] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  useEffect(() => {
    void fetchUsers();
  }, [fetchUsers]);

  const counts = useMemo(() => {
    let active = 0;
    let suspended = 0;
    let admins = 0;
    for (const u of users) {
      if (u.status === "active") active += 1;
      else suspended += 1;
      if (u.role === "admin") admins += 1;
    }
    return { active, suspended, admins };
  }, [users]);

  const handleCreate = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPending(true);
    clearError();
    try {
      await createUser(form);
      setForm(initialForm);
    } catch {
      // Error text is rendered from the store.
    } finally {
      setPending(false);
    }
  };

  const handleToggle = async (userId: string, status: "active" | "suspended") => {
    clearError();
    try {
      await setStatus(userId, status);
    } catch {
      // Error text is rendered from the store.
    }
  };

  const handleDelete = async (userId: string) => {
    clearError();
    try {
      await deleteUser(userId);
      setConfirmDelete(null);
    } catch {
      // Error text is rendered from the store.
    }
  };

  return (
    <div className="mx-auto w-full max-w-6xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Team management
          </h1>
          <p className="mt-1 text-sm text-ink-muted">
            Create analyst accounts, suspend access, and remove accounts. Roles
            are fixed at creation time.
          </p>
        </div>
        <button
          type="button"
          className="soc-button soc-button-ghost"
          onClick={() => void fetchUsers()}
          disabled={loading}
        >
          <RefreshIcon
            className={`h-4 w-4 ${loading ? "motion-safe:animate-spin" : ""}`}
          />
          <span>{loading ? "Refreshing…" : "Refresh"}</span>
        </button>
      </div>

      {/* Team Overview KPIs */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Team summary">
        <KpiCard label="Total accounts" value={users.length} hint="Provisioned" />
        <KpiCard label="Active" value={counts.active} hint="Can sign in" accent="success" />
        <KpiCard label="Suspended" value={counts.suspended} hint="Access paused" accent="warning" />
        <KpiCard label="Administrators" value={counts.admins} hint="Full governance" />
      </section>

      {error && (
        <div
          role="alert"
          className="soc-card border-sev-critical/45 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
        >
          {error}
        </div>
      )}

      {/* Create Account Form */}
      <section className="soc-card p-5">
        <h2 className="mb-3.5 text-sm font-semibold text-white">
          Create account
        </h2>
        <form
          onSubmit={handleCreate}
          className="grid gap-3 md:grid-cols-2 lg:grid-cols-5"
        >
          <div className="lg:col-span-2">
            <label
              className="mb-1.5 block text-xs font-medium text-ink-muted"
              htmlFor="full_name"
            >
              Full name
            </label>
            <input
              id="full_name"
              name="full_name"
              autoComplete="name"
              className="soc-input"
              placeholder="e.g. Nadia Hassan…"
              value={form.full_name}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, full_name: event.target.value }))
              }
              required
            />
          </div>
          <div>
            <label
              className="mb-1.5 block text-xs font-medium text-ink-muted"
              htmlFor="new_username"
            >
              Username
            </label>
            <input
              id="new_username"
              name="username"
              autoComplete="off"
              spellCheck={false}
              className="soc-input"
              placeholder="e.g. nhassan…"
              value={form.username}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, username: event.target.value }))
              }
              required
            />
          </div>
          <div>
            <label
              className="mb-1.5 block text-xs font-medium text-ink-muted"
              htmlFor="new_password"
            >
              Password
            </label>
            <input
              id="new_password"
              name="password"
              type="password"
              autoComplete="new-password"
              minLength={8}
              className="soc-input"
              placeholder="Min 8 characters…"
              value={form.password}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, password: event.target.value }))
              }
              required
            />
          </div>
          <div>
            <label
              className="mb-1.5 block text-xs font-medium text-ink-muted"
              htmlFor="new_role"
            >
              Role
            </label>
            <select
              id="new_role"
              name="role"
              className="soc-input"
              value={form.role}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, role: event.target.value as Role }))
              }
            >
              <option value="soc_analyst">SOC Analyst</option>
              <option value="admin">Administrator</option>
            </select>
          </div>
          <div className="pt-1 lg:col-span-5">
            <button
              type="submit"
              className="soc-button soc-button-primary"
              disabled={pending}
            >
              {pending ? "Creating…" : "Create account"}
            </button>
          </div>
        </form>
      </section>

      {/* Accounts Table */}
      <section className="soc-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-line bg-surface-sidebar/50 px-4 py-3.5 md:px-5">
          <h2 className="text-sm font-semibold text-white">Accounts</h2>
          <span className="text-xs tabular-nums text-ink-muted">
            {users.length} account{users.length === 1 ? "" : "s"}
          </span>
        </div>

        {loading && users.length === 0 ? (
          <div className="space-y-2.5 p-4 md:p-5">
            {Array.from({ length: 4 }).map((_, index) => (
              <div
                key={index}
                className="h-12 rounded-lg bg-surface-raised/60 motion-safe:animate-pulse"
              />
            ))}
          </div>
        ) : users.length === 0 ? (
          <p className="p-6 text-sm text-ink-muted">No accounts found.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[42rem] border-collapse text-left">
              <thead>
                <tr className="border-b border-line bg-surface/60 text-[11px] font-medium uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Username</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const isSelf = user.id === currentUser?.id;
                  return (
                    <tr
                      key={user.id}
                      className="border-b border-line/60 transition-colors last:border-0 hover:bg-surface-raised/45"
                    >
                      <td className="px-4 py-3 text-sm font-medium text-white">
                        {user.full_name}
                        {isSelf && (
                          <span className="ml-2 rounded-md border border-accent/30 bg-accent/15 px-1.5 py-0.5 text-[10px] font-semibold text-accent">
                            You
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-ink-muted">
                        {user.username}
                      </td>
                      <td className="px-4 py-3 text-xs">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                            user.role === "admin"
                              ? "border-secondary/40 bg-secondary/10 text-blue-300"
                              : "border-line-strong bg-surface-raised text-ink-muted"
                          }`}
                        >
                          {user.role === "admin" ? "Administrator" : "SOC Analyst"}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                            user.status === "active"
                              ? "border-sev-low/35 bg-sev-low/10 text-sev-low"
                              : "border-sev-medium/35 bg-sev-medium/10 text-sev-medium"
                          }`}
                        >
                          <span
                            className="h-1.5 w-1.5 rounded-full bg-current"
                            aria-hidden="true"
                          />
                          {user.status === "active" ? "Active" : "Suspended"}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap justify-end gap-2">
                          <button
                            type="button"
                            className="soc-button soc-button-ghost px-2.5 py-1 text-[11px]"
                            onClick={() =>
                              void handleToggle(
                                user.id,
                                user.status === "active" ? "suspended" : "active",
                              )
                            }
                            disabled={isSelf}
                            title={
                              isSelf
                                ? "You cannot change your own account status"
                                : undefined
                            }
                          >
                            {user.status === "active" ? "Suspend" : "Reactivate"}
                          </button>
                          {confirmDelete === user.id ? (
                            <>
                              <button
                                type="button"
                                className="soc-button soc-button-danger px-2.5 py-1 text-[11px]"
                                onClick={() => void handleDelete(user.id)}
                              >
                                Confirm delete
                              </button>
                              <button
                                type="button"
                                className="soc-button soc-button-ghost px-2.5 py-1 text-[11px]"
                                onClick={() => setConfirmDelete(null)}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="soc-button soc-button-ghost px-2.5 py-1 text-[11px] hover:border-sev-critical hover:text-sev-critical"
                              onClick={() => setConfirmDelete(user.id)}
                              disabled={isSelf}
                              title={
                                isSelf ? "You cannot delete your own account" : undefined
                              }
                            >
                              Delete
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
