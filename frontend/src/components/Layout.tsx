import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";

import {
  AlertsIcon,
  IncidentsIcon,
  InvestigationsIcon,
  SignOutIcon,
  TeamIcon,
} from "./SocIcons";
import { StreamBadge } from "./StreamBadge";
import { ThreatWeaveLogo, ThreatWeaveWordmark } from "./ThreatWeaveLogo";
import { useAuthStore } from "../stores/auth";

const navItemClass = ({ isActive }: { isActive: boolean }) =>
  [
    "group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-[background-color,border-color,color] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent",
    isActive
      ? "bg-surface-raised/90 text-white border border-accent/35 shadow-[0_0_16px_rgba(34,211,238,0.08)]"
      : "text-ink-muted border border-transparent hover:text-ink hover:bg-surface-raised/50",
  ].join(" ");

const mobileNavItemClass = ({ isActive }: { isActive: boolean }) =>
  [
    "flex shrink-0 items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent",
    isActive
      ? "bg-surface-raised text-white border border-accent/40"
      : "text-ink-muted border border-transparent hover:text-ink hover:bg-surface-raised/50",
  ].join(" ");

function getPageMeta(pathname: string): { title: string; subtitle: string } {
  if (pathname.startsWith("/investigations/")) {
    return {
      title: "Investigation Report",
      subtitle: "Multi-agent synthesis, findings, evidence, and recommended actions",
    };
  }
  if (pathname.startsWith("/investigations")) {
    return {
      title: "Investigations",
      subtitle: "Durable investigation history and worker execution status",
    };
  }
  if (pathname.startsWith("/incidents/")) {
    return {
      title: "Incident Workspace",
      subtitle: "Correlated context, attack timeline, and approval-gated response",
    };
  }
  if (pathname.startsWith("/incidents")) {
    return {
      title: "Incidents",
      subtitle: "Correlated security incidents synthesized from alert investigations",
    };
  }
  if (pathname.startsWith("/team")) {
    return {
      title: "Team Management",
      subtitle: "Provision analyst accounts, manage access status, and govern roles",
    };
  }
  return {
    title: "Alerts Operations",
    subtitle: "Live detection stream, deduplication, worker pool, and triage queue",
  };
}

function getInitials(name?: string | null, username?: string | null): string {
  const source = (name || username || "TW").trim();
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export function Layout() {
  const user = useAuthStore((state) => state.user);
  const isAdmin = useAuthStore((state) => state.isAdmin);
  const logout = useAuthStore((state) => state.logout);
  const navigate = useNavigate();
  const location = useLocation();

  const pageMeta = getPageMeta(location.pathname);

  const handleSignOut = () => {
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="soc-workspace-bg flex min-h-screen bg-surface text-ink">
      {/* Desktop Sidebar */}
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 self-start flex-col overflow-y-auto border-r border-line bg-surface-sidebar/95 p-4 md:flex">
        <div className="mb-7 flex items-center gap-3 px-1 pt-0.5">
          <ThreatWeaveLogo className="h-9 w-9 shrink-0" />
          <div className="min-w-0">
            <ThreatWeaveWordmark className="block truncate text-sm font-semibold tracking-tight text-white" />
            <p className="text-[11px] text-ink-muted">SOC Operations</p>
          </div>
        </div>

        <p className="mb-2 px-3 text-[11px] font-medium text-ink-muted/80">
          Workspace
        </p>

        <nav className="flex flex-1 flex-col gap-1" aria-label="SOC navigation">
          <NavLink to="/alerts" className={navItemClass}>
            {({ isActive }) => (
              <>
                {isActive && (
                  <span
                    className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-accent"
                    aria-hidden="true"
                  />
                )}
                <AlertsIcon className={isActive ? "h-4 w-4 text-accent" : "h-4 w-4"} />
                <span>Alerts</span>
              </>
            )}
          </NavLink>

          <NavLink to="/investigations" className={navItemClass}>
            {({ isActive }) => (
              <>
                {isActive && (
                  <span
                    className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-accent"
                    aria-hidden="true"
                  />
                )}
                <InvestigationsIcon className={isActive ? "h-4 w-4 text-accent" : "h-4 w-4"} />
                <span>Investigations</span>
              </>
            )}
          </NavLink>

          <NavLink to="/incidents" className={navItemClass}>
            {({ isActive }) => (
              <>
                {isActive && (
                  <span
                    className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-accent"
                    aria-hidden="true"
                  />
                )}
                <IncidentsIcon className={isActive ? "h-4 w-4 text-accent" : "h-4 w-4"} />
                <span>Incidents</span>
              </>
            )}
          </NavLink>

          {isAdmin && (
            <>
              <div className="my-2 border-t border-line/70" />
              <p className="mb-1 px-3 text-[11px] font-medium text-ink-muted/80">
                Administration
              </p>
              <NavLink to="/team" className={navItemClass}>
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span
                        className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-accent"
                        aria-hidden="true"
                      />
                    )}
                    <TeamIcon className={isActive ? "h-4 w-4 text-accent" : "h-4 w-4"} />
                    <span>Team Management</span>
                  </>
                )}
              </NavLink>
            </>
          )}
        </nav>

        {/* User Profile & Sign Out */}
        <div className="mt-6 rounded-xl border border-line bg-surface-elevated/80 p-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-accent/30 bg-accent/10 text-xs font-semibold text-accent">
              {getInitials(user?.full_name, user?.username)}
            </div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-semibold text-ink">
                {user?.full_name ?? "Signed in"}
              </p>
              <p className="truncate text-[11px] text-ink-muted">
                {user?.username} · {user?.role === "admin" ? "Admin" : "Analyst"}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleSignOut}
            className="soc-button soc-button-ghost mt-3 w-full py-1.5 text-xs"
          >
            <SignOutIcon className="h-3.5 w-3.5" />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-line bg-surface-sidebar/90 px-4 py-3 backdrop-blur-md md:px-8">
          <div className="flex min-w-0 items-center gap-2.5 md:hidden">
            <ThreatWeaveLogo className="h-8 w-8 shrink-0" />
            <div className="min-w-0">
              <ThreatWeaveWordmark className="block truncate text-sm font-semibold text-white" />
              <p className="truncate text-[11px] text-ink-muted">{pageMeta.title}</p>
            </div>
          </div>

          <div className="hidden min-w-0 md:block">
            <p className="truncate text-sm font-semibold text-white">{pageMeta.title}</p>
            <p className="truncate text-xs text-ink-muted">{pageMeta.subtitle}</p>
          </div>

          <div className="flex shrink-0 items-center gap-2.5 sm:gap-3">
            <StreamBadge />
            <div className="hidden items-center gap-2 rounded-full border border-line bg-surface-elevated px-2.5 py-1 transition-colors duration-150 hover:border-line-strong lg:flex">
              <span className="soc-status-node h-1.5 w-1.5 rounded-full bg-accent text-accent" aria-hidden="true" />
              <span className="max-w-[9rem] truncate text-[11px] font-medium text-ink">
                {user?.username ?? "analyst"}
              </span>
            </div>
            <button
              type="button"
              onClick={handleSignOut}
              className="soc-button soc-button-ghost px-2.5 py-1.5 text-xs md:hidden"
            >
              Sign out
            </button>
          </div>
        </header>

        {/* Mobile Navigation Strip */}
        <nav
          aria-label="Mobile SOC navigation"
          className="flex items-center gap-1.5 overflow-x-auto border-b border-line bg-surface-sidebar/60 px-4 py-2 md:hidden"
        >
          <NavLink to="/alerts" className={mobileNavItemClass}>
            <AlertsIcon className="h-3.5 w-3.5" />
            <span>Alerts</span>
          </NavLink>
          <NavLink to="/investigations" className={mobileNavItemClass}>
            <InvestigationsIcon className="h-3.5 w-3.5" />
            <span>Investigations</span>
          </NavLink>
          <NavLink to="/incidents" className={mobileNavItemClass}>
            <IncidentsIcon className="h-3.5 w-3.5" />
            <span>Incidents</span>
          </NavLink>
          {isAdmin && (
            <NavLink to="/team" className={mobileNavItemClass}>
              <TeamIcon className="h-3.5 w-3.5" />
              <span>Team</span>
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
