import { useEffect, useRef, useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { useGSAP } from "@gsap/react";
import gsap from "gsap";

import { ThreatWeaveLogo, ThreatWeaveWordmark } from "../components/ThreatWeaveLogo";
import { CyberNetworkCanvas } from "../components/login/CyberNetworkCanvas";
import { useAuthStore } from "../stores/auth";

gsap.registerPlugin(useGSAP);

function EyeIcon({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <path
        d="M2.5 10s2.8-5 7.5-5 7.5 5 7.5 5-2.8 5-7.5 5-7.5-5-7.5-5z"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <circle cx="10" cy="10" r="2.25" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

function EyeOffIcon({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 20 20" fill="none" className={className} aria-hidden="true">
      <path
        d="M3 3l14 14M8.4 8.5a2.25 2.25 0 003.1 3.1M5.6 5.7C3.7 7 2.5 10 2.5 10s2.8 5 7.5 5c1.5 0 2.9-.4 4-.9M12.3 5.3c2.8.8 5.2 4.7 5.2 4.7s-.8 1.5-2.3 2.8"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function LoginPage() {
  const navigate = useNavigate();
  const token = useAuthStore((state) => state.token);
  const login = useAuthStore((state) => state.login);
  const status = useAuthStore((state) => state.status);
  const error = useAuthStore((state) => state.error);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    if (typeof window === "undefined" || !window.matchMedia) return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  });

  const pageRef = useRef<HTMLDivElement>(null);
  const networkPanelRef = useRef<HTMLDivElement>(null);
  const networkPointerRef = useRef({ x: 0.5, y: 0.5, active: false });

  const pending = status === "authenticating";

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setReducedMotion(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  useGSAP(
    () => {
      const mm = gsap.matchMedia();
      mm.add("(prefers-reduced-motion: no-preference)", () => {
        gsap.from(".login-brand-stagger", {
          y: 16,
          opacity: 0,
          duration: 0.65,
          stagger: 0.08,
          ease: "power3.out",
          clearProps: "transform,opacity",
        });

        gsap.from(".login-form-stagger", {
          y: 14,
          opacity: 0,
          duration: 0.55,
          stagger: 0.07,
          delay: 0.08,
          ease: "power2.out",
          clearProps: "transform,opacity",
        });
      });

      return () => mm.revert();
    },
    { scope: pageRef },
  );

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

  const handlePagePointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (reducedMotion || event.pointerType === "touch") return;
    const panel = networkPanelRef.current;
    if (!panel) return;
    const rect = panel.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const nx = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width));
    const ny = Math.min(1, Math.max(0, (event.clientY - rect.top) / rect.height));
    networkPointerRef.current = { x: nx, y: ny, active: true };
  };

  const handlePagePointerLeave = () => {
    networkPointerRef.current = { x: 0.5, y: 0.5, active: false };
  };

  return (
    <div
      ref={pageRef}
      onPointerMove={handlePagePointerMove}
      onPointerLeave={handlePagePointerLeave}
      className="relative min-h-screen overflow-x-hidden bg-[#040812] text-ink lg:grid lg:grid-cols-12"
    >

      {/* Left Side (~60%): Cyber Intelligence Environment */}
      <section
        ref={networkPanelRef}
        aria-label="ThreatWeave intelligence network"
        className="relative isolate flex flex-col justify-between overflow-hidden border-b border-line/70 px-6 py-8 sm:px-10 lg:col-span-7 lg:border-b-0 lg:border-r lg:px-14 lg:py-12"
      >
        {/* Subtle radial atmospheric depth */}
        <div
          className="pointer-events-none absolute inset-0 -z-20"
          style={{
            background:
              "radial-gradient(circle at 38% 42%, rgba(32,201,232,0.12), rgba(52,120,246,0.06) 38%, rgba(8,14,27,1) 76%), radial-gradient(circle at 72% 28%, rgba(239,83,101,0.055), transparent 36%)",
          }}
        />

        {/* Animated interconnected network canvas */}
        <div className="pointer-events-none absolute inset-0 -z-10 opacity-90">
          <CyberNetworkCanvas
            reducedMotion={reducedMotion}
            pointerRef={networkPointerRef}
          />
        </div>

        {/* Soft contrast scrim behind left copy */}
        <div
          className="pointer-events-none absolute inset-0 -z-10"
          style={{
            background:
              "linear-gradient(180deg, rgba(4,8,18,0.65) 0%, rgba(4,8,18,0.22) 50%, rgba(4,8,18,0.82) 100%)",
          }}
        />

        {/* Top Brand Link */}
        <div className="login-brand-stagger flex items-center justify-between gap-4">
          <Link
            to="/"
            className="inline-flex items-center gap-3 rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            <ThreatWeaveLogo className="h-9 w-9 shrink-0" />
            <div>
              <ThreatWeaveWordmark className="block text-base font-semibold tracking-tight text-white" />
              <span className="block text-[11px] text-ink-muted">
                AI-Powered SOC Platform
              </span>
            </div>
          </Link>

          <Link
            to="/"
            className="rounded-lg border border-line-strong/80 bg-[#080f1e]/80 px-3 py-1.5 text-xs font-medium text-ink-muted backdrop-blur-sm transition-colors hover:border-accent/60 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent lg:hidden"
          >
            Overview
          </Link>
        </div>

        {/* Center / Bottom Tagline & Architecture Pillars */}
        <div className="my-8 max-w-xl lg:my-0">
          <div className="login-brand-stagger inline-flex items-center gap-2 rounded-full border border-accent/30 bg-[#080f1e]/80 px-3 py-1 text-xs font-medium text-accent backdrop-blur-sm">
            <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
            <span>Threat Intelligence Mesh</span>
          </div>

          <h2
            className="login-brand-stagger mt-4 text-2xl font-semibold leading-tight tracking-tight text-white sm:text-3xl lg:text-4xl"
            style={{ textWrap: "balance" }}
          >
            One Network. Multiple Agents. Unified Intelligence.
          </h2>

          <p className="login-brand-stagger mt-3.5 hidden max-w-[50ch] text-sm leading-relaxed text-ink-muted sm:block">
            Connect fragmented security signals, triage correlated detections with
            specialized AI agents, and govern containment actions from one unified
            workspace.
          </p>
        </div>

        <div className="login-brand-stagger hidden grid-cols-3 gap-4 border-t border-line/70 pt-5 text-xs lg:grid">
          <div>
            <p className="font-medium text-white">Live Correlation</p>
            <p className="mt-0.5 text-ink-muted">SSE telemetry &amp; incident graph</p>
          </div>
          <div>
            <p className="font-medium text-white">Domain Agents</p>
            <p className="mt-0.5 text-ink-muted">Network, Web &amp; OS triage</p>
          </div>
          <div>
            <p className="font-medium text-white">Human Oversight</p>
            <p className="mt-0.5 text-ink-muted">Approval-gated response</p>
          </div>
        </div>
      </section>

      {/* Right Side (~40%): Secure Login */}
      <main className="relative flex items-center justify-center bg-[#060b17] px-4 py-10 sm:px-8 lg:col-span-5 lg:px-10">
        <div
          className="pointer-events-none absolute inset-0 -z-10 opacity-70"
          style={{
            background:
              "radial-gradient(circle at 50% 25%, rgba(34,211,238,0.06), transparent 60%)",
          }}
        />

        <div className="w-full max-w-md">
          <div className="rounded-2xl border border-line-strong/80 bg-[#0b1426]/85 p-6 shadow-[0_24px_70px_rgba(0,0,0,0.55)] backdrop-blur-md sm:p-8">
            <div className="login-form-stagger mb-6">
              <div className="mb-4 flex items-center gap-3">
                <ThreatWeaveLogo className="h-10 w-10 shrink-0" />
                <div>
                  <p className="text-xs font-medium text-accent">
                    Secure Workspace Access
                  </p>
                  <h1 className="text-2xl font-semibold tracking-tight text-white">
                    Welcome Back
                  </h1>
                </div>
              </div>
              <p className="text-sm text-ink-muted">
                Sign in with your analyst credentials to access alerts,
                investigations, and incidents.
              </p>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="login-form-stagger">
                <label
                  htmlFor="username"
                  className="mb-1.5 block text-xs font-medium text-ink-muted"
                >
                  Username
                </label>
                <input
                  id="username"
                  name="username"
                  type="text"
                  autoComplete="username"
                  spellCheck={false}
                  className="soc-input"
                  placeholder="Enter your SOC username…"
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  required
                  autoFocus
                />
              </div>

              <div className="login-form-stagger">
                <label
                  htmlFor="password"
                  className="mb-1.5 block text-xs font-medium text-ink-muted"
                >
                  Password
                </label>
                <div className="relative">
                  <input
                    id="password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    className="soc-input pr-10"
                    placeholder="Enter your password…"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    aria-pressed={showPassword}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-ink-muted transition-colors hover:bg-surface-raised hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                  >
                    {showPassword ? (
                      <EyeOffIcon className="h-4 w-4" />
                    ) : (
                      <EyeIcon className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              {error && (
                <p
                  role="alert"
                  aria-live="polite"
                  className="rounded-xl border border-sev-critical/45 bg-sev-critical/10 px-3.5 py-2.5 text-sm text-sev-critical"
                >
                  {error}
                </p>
              )}

              <div className="login-form-stagger pt-1">
                <button
                  type="submit"
                  className="soc-button soc-button-primary w-full py-2.5"
                  disabled={pending}
                >
                  {pending && (
                    <span
                      className="h-3.5 w-3.5 rounded-full border-2 border-current border-t-transparent motion-safe:animate-spin"
                      aria-hidden="true"
                    />
                  )}
                  <span>{pending ? "Signing in…" : "Sign in"}</span>
                </button>
              </div>

              <p className="login-form-stagger pt-1 text-center text-xs leading-relaxed text-ink-muted">
                Protected by role-based access control. Accounts are provisioned by
                an administrator; self-registration is disabled.
              </p>
            </form>
          </div>

          <p className="login-form-stagger mt-6 text-center text-xs text-ink-muted">
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              <span>← Back to ThreatWeave overview</span>
            </Link>
          </p>
        </div>
      </main>
    </div>
  );
}
