import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";

import { useAuthStore } from "../stores/auth";

export function LoginPage() {
  const navigate = useNavigate();
  const token = useAuthStore((state) => state.token);
  const login = useAuthStore((state) => state.login);
  const status = useAuthStore((state) => state.status);
  const error = useAuthStore((state) => state.error);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const pending = status === "authenticating";

  if (token) {
    return <Navigate to="/alerts" replace />;
  }

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending) return;
    try {
      await login(username, password);
      navigate("/alerts", { replace: true });
    } catch {
      // The store surfaces the message; keep the form mounted.
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-surface px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-accent-strong text-base font-bold text-white">
            TW
          </div>
          <h1 className="text-xl font-semibold text-ink">ThreatWeave SOC</h1>
          <p className="mt-1 text-sm text-ink-muted">
            Sign in to review alerts and investigations.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="soc-card space-y-4 p-6">
          <div>
            <label
              htmlFor="username"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-ink-muted"
            >
              Username
            </label>
            <input
              id="username"
              name="username"
              autoComplete="username"
              className="soc-input"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              required
              autoFocus
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-ink-muted"
            >
              Password
            </label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              className="soc-input"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </div>

          {error && (
            <p
              role="alert"
              className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-sev-critical"
            >
              {error}
            </p>
          )}

          <button
            type="submit"
            className="soc-button soc-button-primary w-full"
            disabled={pending}
          >
            {pending ? "Signing in…" : "Sign in"}
          </button>

          <p className="text-center text-xs text-ink-muted">
            Accounts are provisioned by an administrator. Self-registration is
            disabled.
          </p>
        </form>
      </div>
    </div>
  );
}
