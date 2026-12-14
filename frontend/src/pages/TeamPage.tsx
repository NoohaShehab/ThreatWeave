import { useEffect, useState } from "react";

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
    <div className="mx-auto w-full max-w-5xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-ink">Team management</h1>
        <p className="mt-1 text-sm text-ink-muted">
          Create analyst accounts, suspend access, and remove accounts. Roles
          are fixed at creation time.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="soc-card border-sev-critical/40 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical"
        >
          {error}
        </div>
      )}

      <section className="soc-card p-4">
        <h2 className="mb-3 text-sm font-semibold text-ink">Create account</h2>
        <form
          onSubmit={handleCreate}
          className="grid gap-3 md:grid-cols-2 lg:grid-cols-5"
        >
          <div className="lg:col-span-2">
            <label className="mb-1 block text-xs text-ink-muted" htmlFor="full_name">
              Full name
            </label>
            <input
              id="full_name"
              className="soc-input"
              value={form.full_name}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, full_name: event.target.value }))
              }
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-ink-muted" htmlFor="new_username">
              Username
            </label>
            <input
              id="new_username"
              className="soc-input"
              value={form.username}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, username: event.target.value }))
              }
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-ink-muted" htmlFor="new_password">
              Password
            </label>
            <input
              id="new_password"
              type="password"
              minLength={8}
              className="soc-input"
              value={form.password}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, password: event.target.value }))
              }
              required
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-ink-muted" htmlFor="new_role">
              Role
            </label>
            <select
              id="new_role"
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
          <div className="lg:col-span-5">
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

      <section className="soc-card overflow-hidden">
        <div className="border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold text-ink">Accounts</h2>
        </div>

        {loading && users.length === 0 ? (
          <p className="p-6 text-sm text-ink-muted">Loading accounts…</p>
        ) : users.length === 0 ? (
          <p className="p-6 text-sm text-ink-muted">No accounts found.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[40rem] text-left">
              <thead>
                <tr className="border-b border-line text-[11px] uppercase tracking-wide text-ink-muted">
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">Username</th>
                  <th className="px-4 py-2.5 font-medium">Role</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const isSelf = user.id === currentUser?.id;
                  return (
                    <tr
                      key={user.id}
                      className="border-b border-line/60 last:border-0"
                    >
                      <td className="px-4 py-2.5 text-sm text-ink">
                        {user.full_name}
                        {isSelf && (
                          <span className="ml-2 rounded bg-accent/15 px-1.5 py-0.5 text-[10px] font-semibold text-accent">
                            You
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-ink-muted">
                        {user.username}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-ink">
                        {user.role === "admin" ? "Administrator" : "SOC Analyst"}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                            user.status === "active"
                              ? "border-sev-low/30 bg-sev-low/10 text-sev-low"
                              : "border-sev-medium/30 bg-sev-medium/10 text-sev-medium"
                          }`}
                        >
                          {user.status === "active" ? "Active" : "Suspended"}
                        </span>
                      </td>
                      <td className="px-4 py-2.5">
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
                                className="soc-button bg-sev-critical/15 px-2.5 py-1 text-[11px] text-sev-critical"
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
