import { NavLink, Outlet, useNavigate } from "react-router-dom";

import { StreamBadge } from "./StreamBadge";
import { useAuthStore } from "../stores/auth";

const navItemClass = ({ isActive }: { isActive: boolean }) =>
  [
    "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
    isActive
      ? "bg-surface-raised text-ink border border-line-strong"
      : "text-ink-muted border border-transparent hover:text-ink hover:bg-surface-raised/60",
  ].join(" ");

export function Layout() {
  const user = useAuthStore((state) => state.user);
  const isAdmin = useAuthStore((state) => state.isAdmin);
  const logout = useAuthStore((state) => state.logout);
  const navigate = useNavigate();

  const handleSignOut = () => {
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="flex min-h-screen bg-surface">
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 self-start flex-col overflow-y-auto border-r border-line bg-surface-elevated/70 p-4 md:flex">
        <div className="mb-8 flex items-center gap-3 px-1">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent-strong text-sm font-bold text-white">
            TW
          </div>
          <div>
            <p className="text-sm font-semibold text-ink">ThreatWeave</p>
            <p className="text-[11px] text-ink-muted">SOC workspace</p>
          </div>
        </div>

        <nav className="flex flex-1 flex-col gap-1">
          <NavLink to="/alerts" className={navItemClass}>
            Alerts
          </NavLink>
          <NavLink to="/investigations" className={navItemClass}>
            Investigations
          </NavLink>
          <NavLink to="/incidents" className={navItemClass}>
            Incidents
          </NavLink>
          {isAdmin && (
            <NavLink to="/team" className={navItemClass}>
              Team Management
            </NavLink>
          )}
        </nav>

        <div className="mt-6 border-t border-line pt-4">
          <p className="truncate text-sm font-medium text-ink">
            {user?.full_name ?? "Signed in"}
          </p>
          <p className="mb-3 truncate text-xs text-ink-muted">
            {user?.username} · {user?.role === "admin" ? "Administrator" : "SOC Analyst"}
          </p>
          <button
            type="button"
            onClick={handleSignOut}
            className="soc-button soc-button-ghost w-full"
          >
            Sign out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between gap-3 border-b border-line bg-surface-elevated/60 px-4 py-3 md:px-8">
          <div className="flex items-center gap-2 md:hidden">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-accent-strong text-xs font-bold text-white">
              TW
            </div>
            <span className="text-sm font-semibold">ThreatWeave SOC</span>
          </div>
          <div className="hidden md:block">
            <p className="text-sm font-semibold text-ink">Security operations</p>
            <p className="text-xs text-ink-muted">
              Automated alert triage and investigation
            </p>
          </div>
          <div className="flex items-center gap-3">
            <StreamBadge />
            <button
              type="button"
              onClick={handleSignOut}
              className="soc-button soc-button-ghost md:hidden"
            >
              Sign out
            </button>
          </div>
        </header>

        <nav className="flex items-center gap-1 overflow-x-auto border-b border-line bg-surface-elevated/40 px-4 py-2 md:hidden">
          <NavLink to="/alerts" className={navItemClass}>
            Alerts
          </NavLink>
          <NavLink to="/investigations" className={navItemClass}>
            Investigations
          </NavLink>
          <NavLink to="/incidents" className={navItemClass}>
            Incidents
          </NavLink>
          {isAdmin && (
            <NavLink to="/team" className={navItemClass}>
              Team
            </NavLink>
          )}
        </nav>

        <main className="flex-1 px-4 py-6 md:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
