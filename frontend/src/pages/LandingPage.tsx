import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useGSAP } from "@gsap/react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";

import { ThreatWeaveLogo, ThreatWeaveWordmark } from "../components/ThreatWeaveLogo";
import { FinalCtaWebCanvas } from "../components/landing/FinalCtaWebCanvas";
import { MultiAgentWebDiagram } from "../components/landing/MultiAgentWebDiagram";
import { PlatformPreviewShowcase } from "../components/landing/PlatformPreviewShowcase";
import type { HeroPointerState } from "../components/landing/SpiderModel";
import { SpiderWebFallback } from "../components/landing/SpiderWebFallback";

gsap.registerPlugin(useGSAP, ScrollTrigger);

const SpiderHeroScene = lazy(
  () => import("../components/landing/SpiderHeroScene"),
);

type MacroPhase = "detection" | "investigation" | "response";

const CHALLENGES = [
  {
    title: "Alert Overload",
    detail:
      "High-volume rule triggers flood triage queues with repeated detections, burying genuine threats under duplicate noise.",
    accent: "text-sev-critical",
  },
  {
    title: "Fragmented Security Signals",
    detail:
      "Network, web, and host events sit in separate telemetry streams, forcing analysts to pivot manually between tools.",
    accent: "text-accent",
  },
  {
    title: "Difficult Event Correlation",
    detail:
      "Isolated alerts hide how an initial probe, web exploit, and privilege escalation belong to the same incident.",
    accent: "text-blue-400",
  },
  {
    title: "Time-Consuming Investigations",
    detail:
      "Gathering supporting logs, verifying confidence, and documenting evidence slows containment when every minute counts.",
    accent: "text-sev-medium",
  },
];

const PIPELINE_STEPS: Array<{
  step: string;
  title: string;
  phase: MacroPhase;
  phaseLabel: string;
  description: string;
}> = [
  {
    step: "01",
    title: "Log Ingestion",
    phase: "detection",
    phaseLabel: "Detection",
    description:
      "Collects security telemetry and normalizes incoming records into consistent event structures.",
  },
  {
    step: "02",
    title: "Detection",
    phase: "detection",
    phaseLabel: "Detection",
    description:
      "Evaluates normalized events against Sigma and Python detection rules while collapsing duplicate alerts.",
  },
  {
    step: "03",
    title: "Correlation",
    phase: "detection",
    phaseLabel: "Detection",
    description:
      "Links related detections across shared source IPs, assets, and time windows into unified incidents.",
  },
  {
    step: "04",
    title: "AI Investigation",
    phase: "investigation",
    phaseLabel: "Investigation",
    description:
      "Dispatches queued investigations to specialized domain agents with real-time progress streamed via SSE.",
  },
  {
    step: "05",
    title: "Recommendations",
    phase: "investigation",
    phaseLabel: "Investigation",
    description:
      "Produces confidence-scored findings, supporting evidence, missing-evidence checks, and containment actions.",
  },
  {
    step: "06",
    title: "Response",
    phase: "response",
    phaseLabel: "Response",
    description:
      "Executes containment actions through the Response Agent after analyst approval, with full rollback support.",
  },
];

const MACRO_PHASES: Array<{ id: MacroPhase; label: string; detail: string }> = [
  { id: "detection", label: "Detection", detail: "Ingest · Rules · Correlate" },
  { id: "investigation", label: "Investigation", detail: "Multi-Agent · Findings" },
  { id: "response", label: "Response", detail: "Analyst-Approved Execution" },
];

const STRENGTHS = [
  {
    title: "Connected Security Intelligence",
    description:
      "Bridges isolated detections into correlated incident narratives so analysts see how signals relate.",
  },
  {
    title: "AI-Assisted Investigations",
    description:
      "Automates evidence collection and structured verdict generation across network, web, and host telemetry.",
  },
  {
    title: "Event Correlation",
    description:
      "Groups related alerts and collapses duplicates into single investigation threads to cut triage fatigue.",
  },
  {
    title: "Actionable Recommendations",
    description:
      "Presents prioritized containment options with explicit analyst approval, rejection, and rollback controls.",
  },
  {
    title: "Unified SOC Visibility",
    description:
      "Combines live SSE event feeds, worker pool status, durable reports, and role-based team management.",
  },
];

function SectionNodeConnector({ accent = "cyan" }: { accent?: "cyan" | "blue" | "red" }) {
  const dotColor =
    accent === "red"
      ? "bg-sev-critical shadow-[0_0_14px_rgba(239,83,101,0.75)]"
      : accent === "blue"
        ? "bg-secondary shadow-[0_0_14px_rgba(52,120,246,0.75)]"
        : "bg-accent shadow-[0_0_14px_rgba(32,201,232,0.75)]";

  const ringColor =
    accent === "red"
      ? "border-sev-critical/45"
      : accent === "blue"
        ? "border-secondary/45"
        : "border-accent/45";

  const strandGradient =
    accent === "red"
      ? "from-transparent via-sev-critical/50 to-transparent"
      : accent === "blue"
        ? "from-transparent via-secondary/50 to-transparent"
        : "from-transparent via-accent/50 to-transparent";

  return (
    <div
      className="pointer-events-none absolute left-1/2 top-0 z-10 flex -translate-x-1/2 -translate-y-1/2 flex-col items-center"
      aria-hidden="true"
    >
      <span
        className={`network-seam-strand h-10 w-px origin-center bg-gradient-to-b ${strandGradient}`}
      />
      <span
        className={`network-seam-node relative -mt-6 flex h-3 w-3 items-center justify-center rounded-full ${dotColor}`}
      >
        <span className={`absolute -inset-1.5 rounded-full border ${ringColor}`} />
      </span>
    </div>
  );
}

export function LandingPage() {
  const pageRef = useRef<HTMLDivElement>(null);
  const heroPointerRef = useRef<HeroPointerState>({ x: 0, y: 0, active: false });
  const ctaPointerRef = useRef<{ x: number; y: number; active: boolean }>({
    x: 0.5,
    y: 0.5,
    active: false,
  });
  const [hoveredStage, setHoveredStage] = useState<string | null>(null);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    if (typeof window === "undefined" || !window.matchMedia) return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  });

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setReducedMotion(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const handleHeroPointerMove = (event: React.PointerEvent<HTMLElement>) => {
    if (reducedMotion || event.pointerType === "touch") return;
    const rect = event.currentTarget.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    // Center reference toward the right 3D stage while covering the entire hero
    const nx = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    const ny = ((event.clientY - rect.top) / rect.height) * 2 - 1;
    heroPointerRef.current = { x: nx, y: -ny, active: true };
  };

  const handleHeroPointerLeave = () => {
    heroPointerRef.current = { x: 0, y: 0, active: false };
  };

  const handleCtaPointerMove = (event: React.PointerEvent<HTMLElement>) => {
    if (reducedMotion || event.pointerType === "touch") return;
    const rect = event.currentTarget.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const nx = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width));
    const ny = Math.min(1, Math.max(0, (event.clientY - rect.top) / rect.height));
    ctaPointerRef.current = { x: nx, y: ny, active: true };
  };

  const handleCtaPointerLeave = () => {
    ctaPointerRef.current = { x: 0.5, y: 0.5, active: false };
  };

  const activeMacroPhase =
    PIPELINE_STEPS.find((s) => s.step === hoveredStage)?.phase ?? null;

  useGSAP(
    () => {
      const mm = gsap.matchMedia();

      mm.add("(prefers-reduced-motion: no-preference)", () => {
        gsap.from(".hero-stagger", {
          y: 20,
          opacity: 0,
          duration: 0.72,
          stagger: 0.09,
          ease: "power3.out",
          clearProps: "transform,opacity",
        });

        // Continuous scroll-driven network progress bar in header
        gsap.fromTo(
          ".header-network-progress",
          { scaleX: 0 },
          {
            scaleX: 1,
            ease: "none",
            scrollTrigger: {
              trigger: pageRef.current,
              start: "top top",
              end: "bottom bottom",
              scrub: 0.25,
            },
          },
        );

        // Inter-section vertical silk strand & seam node activation
        gsap.utils.toArray<HTMLElement>(".network-seam-strand").forEach((strand) => {
          gsap.from(strand, {
            scaleY: 0,
            opacity: 0,
            duration: 0.5,
            ease: "power2.out",
            clearProps: "transform,opacity",
            scrollTrigger: {
              trigger: strand,
              start: "top 90%",
              once: true,
            },
          });
        });

        gsap.utils.toArray<HTMLElement>(".network-seam-node").forEach((node) => {
          gsap.from(node, {
            scale: 0.35,
            opacity: 0.15,
            duration: 0.5,
            ease: "back.out(1.8)",
            clearProps: "transform,opacity",
            scrollTrigger: {
              trigger: node,
              start: "top 89%",
              once: true,
            },
          });
        });

        // Section 2: Challenge — opposing horizontal entrance + sequential connected card choreography
        const challengeTl = gsap.timeline({
          scrollTrigger: {
            trigger: "#challenge",
            start: "top 80%",
            once: true,
          },
        });
        challengeTl
          .from(".challenge-intro", {
            x: -24,
            opacity: 0,
            duration: 0.6,
            ease: "power2.out",
            clearProps: "transform,opacity",
          })
          .from(
            ".challenge-web-trace",
            {
              scaleX: 0,
              opacity: 0,
              duration: 0.55,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.32",
          )
          .from(
            ".challenge-card",
            {
              x: 20,
              y: 12,
              opacity: 0,
              duration: 0.52,
              stagger: 0.1,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.38",
          );

        // Section 3: How ThreatWeave Works — header -> macro flow -> 6-stage web pipeline
        const workflowTl = gsap.timeline({
          scrollTrigger: {
            trigger: "#how-it-works",
            start: "top 80%",
            once: true,
          },
        });
        workflowTl
          .from(".workflow-intro", {
            y: 20,
            opacity: 0,
            duration: 0.55,
            ease: "power2.out",
            clearProps: "transform,opacity",
          })
          .from(
            ".workflow-macro-bar",
            {
              y: 16,
              opacity: 0,
              duration: 0.5,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.25",
          )
          .from(
            ".pipeline-web-thread",
            {
              scaleX: 0,
              opacity: 0,
              duration: 0.7,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.25",
          )
          .from(
            ".pipeline-node",
            {
              y: 20,
              scale: 0.98,
              opacity: 0,
              duration: 0.48,
              stagger: 0.08,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.48",
          );

        // Section 4: Multi-Agent Intelligence — right-to-left coordinated reveal
        const intelTl = gsap.timeline({
          scrollTrigger: {
            trigger: "#intelligence",
            start: "top 80%",
            once: true,
          },
        });
        intelTl
          .from(".intel-intro", {
            x: 24,
            opacity: 0,
            duration: 0.58,
            ease: "power2.out",
            clearProps: "transform,opacity",
          })
          .from(
            ".intel-stage",
            {
              y: 22,
              opacity: 0,
              duration: 0.62,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.3",
          );

        // Section 5: Platform Preview — left-to-right intro + workspace stage
        const platformTl = gsap.timeline({
          scrollTrigger: {
            trigger: "#platform",
            start: "top 80%",
            once: true,
          },
        });
        platformTl
          .from(".platform-intro", {
            x: -24,
            opacity: 0,
            duration: 0.58,
            ease: "power2.out",
            clearProps: "transform,opacity",
          })
          .from(
            ".platform-stage",
            {
              y: 22,
              opacity: 0,
              duration: 0.62,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.3",
          );

        // Section 6: Why ThreatWeave — progressive 1 -> 2 -> 3 connected card wave
        const whyTl = gsap.timeline({
          scrollTrigger: {
            trigger: "#why-threatweave",
            start: "top 80%",
            once: true,
          },
        });
        whyTl
          .from(".why-intro", {
            y: 18,
            opacity: 0,
            duration: 0.52,
            ease: "power2.out",
            clearProps: "transform,opacity",
          })
          .from(
            ".why-card",
            {
              y: 20,
              opacity: 0,
              duration: 0.5,
              stagger: 0.08,
              ease: "power2.out",
              clearProps: "transform,opacity",
            },
            "-=0.22",
          );

        // Section 7: Final CTA — coordinated focal entrance
        const ctaTl = gsap.timeline({
          scrollTrigger: {
            trigger: "#final-cta",
            start: "top 82%",
            once: true,
          },
        });
        ctaTl.from(".cta-stagger", {
          y: 18,
          opacity: 0,
          duration: 0.55,
          stagger: 0.08,
          ease: "power2.out",
          clearProps: "transform,opacity",
        });

        // Light pulse traveling along Detection -> Investigation -> Response workflow track
        gsap.fromTo(
          ".workflow-pulse",
          { left: "0%", opacity: 0.9 },
          {
            left: "100%",
            opacity: 0.25,
            duration: 3.4,
            repeat: -1,
            ease: "sine.inOut",
          },
        );
      });

      return () => mm.revert();
    },
    { scope: pageRef },
  );

  return (
    <div
      ref={pageRef}
      className="min-h-screen overflow-x-hidden bg-[#040812] text-ink"
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-accent focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-[#04222a]"
      >
        Skip to main content
      </a>

      {/* Sticky Navigation + Scroll-Driven Network Progress Rail */}
      <header className="sticky top-0 z-40 border-b border-line/70 bg-[#080E1B]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
          <Link
            to="/"
            className="flex items-center gap-2.5 rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            <ThreatWeaveLogo className="h-8 w-8" />
            <ThreatWeaveWordmark />
          </Link>

          <nav
            aria-label="Primary"
            className="hidden items-center gap-7 text-sm text-ink-muted md:flex"
          >
            <a
              href="#challenge"
              className="transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              Challenge
            </a>
            <a
              href="#how-it-works"
              className="transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              Workflow
            </a>
            <a
              href="#intelligence"
              className="transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              Multi-Agent
            </a>
            <a
              href="#platform"
              className="transition-colors hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              Platform
            </a>
          </nav>

          <div className="flex shrink-0 items-center gap-2">
            <Link
              to="/login"
              className="soc-button soc-button-ghost whitespace-nowrap px-3 py-1.5 text-xs sm:px-3.5 sm:py-2 sm:text-sm"
            >
              Sign in
            </Link>
            <Link
              to="/alerts"
              className="soc-button soc-button-primary whitespace-nowrap px-3 py-1.5 text-xs sm:px-3.5 sm:py-2 sm:text-sm"
            >
              <span className="sm:hidden">Dashboard</span>
              <span className="hidden sm:inline">Access Dashboard</span>
            </Link>
          </div>
        </div>

        {/* Network scroll progress thread */}
        <div
          aria-hidden="true"
          className="header-network-progress h-[1.5px] w-full origin-left bg-gradient-to-r from-accent via-blue-400 to-sev-critical/80"
        />
      </header>

      <main id="main-content">
        {/* Section 1 — Full-Screen Cinematic Hero */}
        <section
          aria-label="ThreatWeave overview"
          onPointerMove={handleHeroPointerMove}
          onPointerLeave={handleHeroPointerLeave}
          className="relative isolate flex min-h-[calc(100vh-4rem)] items-center overflow-hidden border-b border-line/60"
        >
          {/* Subtle atmospheric background glow (Cyan, Electric Blue, and restrained Threat Red) */}
          <div
            className="pointer-events-none absolute inset-0 -z-10"
            style={{
              background:
                "radial-gradient(circle at 72% 45%, rgba(32,201,232,0.12), rgba(52,120,246,0.06) 35%, rgba(8,14,27,1) 74%), radial-gradient(circle at 86% 24%, rgba(239,83,101,0.055), transparent 34%)",
            }}
          />

          {/* 3D Spider & Interconnected Web Stage */}
          <div className="absolute inset-0 z-0 lg:left-[26%]">
            <Suspense fallback={<SpiderWebFallback />}>
              <SpiderHeroScene
                reducedMotion={reducedMotion}
                pointerRef={heroPointerRef}
              />
            </Suspense>
          </div>

          {/* Readability protection scrim on the left where copy & CTAs live */}
          <div
            className="pointer-events-none absolute inset-0 z-10"
            style={{
              background:
                "linear-gradient(90deg, rgba(4,8,18,0.96) 0%, rgba(4,8,18,0.88) 38%, rgba(4,8,18,0.35) 66%, rgba(4,8,18,0.12) 100%)",
            }}
          />
          <div
            className="pointer-events-none absolute inset-x-0 bottom-0 z-10 h-28"
            style={{
              background: "linear-gradient(to top, #040812, transparent)",
            }}
          />

          <div className="relative z-20 mx-auto w-full max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
            <div className="max-w-xl">
              <div className="hero-stagger inline-flex items-center gap-2 rounded-full border border-accent/30 bg-[#080f1e]/85 px-3 py-1 text-xs font-medium text-accent backdrop-blur-sm">
                <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                <span translate="no">ThreatWeave</span>
                <span className="text-ink-muted">· Multi-Agent SOC Platform</span>
              </div>

              <h1
                className="hero-stagger mt-6 text-4xl font-semibold leading-[1.08] tracking-[-0.025em] text-white sm:text-5xl lg:text-[3.5rem]"
                style={{ textWrap: "balance" }}
              >
                Every Signal Connected. Every Threat Understood.
              </h1>

              <p className="hero-stagger mt-5 max-w-[54ch] text-base leading-relaxed text-ink-muted sm:text-lg">
                An intelligent multi-agent SOC platform that connects security signals,
                investigates threats, and turns complex events into actionable security
                intelligence.
              </p>

              <div className="hero-stagger mt-8 flex flex-wrap items-center gap-3.5">
                <a
                  href="#how-it-works"
                  className="soc-button soc-button-primary px-5 py-3 text-sm transition-[transform,background-color,box-shadow] duration-200 hover:-translate-y-0.5 hover:shadow-[0_0_24px_rgba(34,211,238,0.28)]"
                >
                  Explore Platform
                </a>
                <Link
                  to="/alerts"
                  className="soc-button soc-button-ghost bg-[#080f1e]/75 px-5 py-3 text-sm backdrop-blur-sm transition-[transform,border-color,color] duration-200 hover:-translate-y-0.5"
                >
                  Access Dashboard
                </Link>
              </div>

              <dl className="hero-stagger mt-10 grid max-w-lg grid-cols-3 gap-4 border-t border-line/80 pt-6 text-xs">
                <div>
                  <dt className="text-ink-muted">Telemetry</dt>
                  <dd className="mt-1 font-medium text-ink">Live SSE Stream</dd>
                </div>
                <div>
                  <dt className="text-ink-muted">Triage</dt>
                  <dd className="mt-1 font-medium text-ink">Multi-Agent Queue</dd>
                </div>
                <div>
                  <dt className="text-ink-muted">Containment</dt>
                  <dd className="mt-1 font-medium text-ink">Analyst-Approved</dd>
                </div>
              </dl>
            </div>
          </div>
        </section>

        {/* Section 2 — The Challenge */}
        <section
          id="challenge"
          className="relative scroll-mt-20 border-b border-line/60 py-20 sm:py-24"
        >
          <SectionNodeConnector accent="red" />
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="grid gap-10 lg:grid-cols-12 lg:items-start">
              <div className="challenge-intro lg:col-span-5">
                <p className="text-xs font-semibold tracking-wide text-sev-critical">
                  The Challenge
                </p>
                <h2
                  className="mt-2.5 text-3xl font-semibold tracking-tight text-white sm:text-4xl"
                  style={{ textWrap: "balance" }}
                >
                  Modern threats move across connected surfaces. Isolated alerts do not.
                </h2>
                <p className="mt-4 max-w-[52ch] text-sm leading-relaxed text-ink-muted sm:text-base">
                  Security teams rarely suffer from a lack of logs—they suffer from disconnected
                  detections. When every alert is triaged in isolation, analysts spend hours
                  reconstructing context that should already be linked.
                </p>
              </div>

              <div className="relative grid gap-4 sm:grid-cols-2 lg:col-span-7">
                <div
                  aria-hidden="true"
                  className="challenge-web-trace pointer-events-none absolute inset-x-10 top-1/2 hidden h-px origin-left -translate-y-1/2 bg-gradient-to-r from-sev-critical/35 via-accent/35 to-secondary/35 sm:block"
                />
                {CHALLENGES.map((item, idx) => (
                  <article
                    key={item.title}
                    data-web-card
                    data-web-tone={idx === 0 ? "threat" : idx === 2 ? "blue" : "cyan"}
                    className="challenge-card soc-card-interactive relative rounded-xl border border-line bg-[#080f1e]/92 p-5"
                  >
                    <span
                      className={`mb-3 inline-block h-2 w-2 rounded-full bg-current ${item.accent}`}
                      aria-hidden="true"
                    />
                    <h3 className="text-base font-semibold text-white">{item.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-ink-muted">
                      {item.detail}
                    </p>
                  </article>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Section 3 — How ThreatWeave Works */}
        <section
          id="how-it-works"
          className="relative scroll-mt-20 border-b border-line/60 bg-[#060b17] py-20 sm:py-24"
        >
          <SectionNodeConnector accent="cyan" />
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="workflow-intro max-w-2xl">
              <p className="text-xs font-semibold tracking-wide text-accent">
                How ThreatWeave Works
              </p>
              <h2
                className="mt-2.5 text-3xl font-semibold tracking-tight text-white sm:text-4xl"
                style={{ textWrap: "balance" }}
              >
                Six connected stages from raw telemetry to controlled response
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-ink-muted sm:text-base">
                Every incoming signal travels along a traceable pipeline—automatically
                deduplicated, correlated, investigated, and prepared for analyst decision.
              </p>
            </div>

            {/* Interactive Macro Flow: Detection -> Investigation -> Response */}
            <div className="workflow-macro-bar relative mt-10 rounded-xl border border-line bg-[#080f1e]/90 p-4 sm:px-6 sm:py-5">
              <div
                aria-hidden="true"
                className="pointer-events-none absolute left-10 right-10 top-1/2 hidden h-px -translate-y-1/2 bg-line-strong md:block"
              >
                <span className="workflow-pulse absolute top-1/2 h-2 w-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-accent shadow-[0_0_12px_rgba(34,211,238,0.85)]" />
              </div>

              <div className="relative z-10 grid grid-cols-1 gap-3 md:grid-cols-3">
                {MACRO_PHASES.map((phase) => {
                  const highlighted = activeMacroPhase === phase.id;
                  const accentBorder =
                    phase.id === "response"
                      ? highlighted
                        ? "border-sev-critical/75 bg-sev-critical/10 shadow-[0_0_20px_rgba(239,68,68,0.16)]"
                        : "border-line bg-[#0b1324]"
                      : highlighted
                        ? "border-accent/75 bg-accent/10 shadow-[0_0_20px_rgba(34,211,238,0.16)]"
                        : "border-line bg-[#0b1324]";
                  return (
                    <div
                      key={phase.id}
                      className={`flex items-center justify-between rounded-lg border px-4 py-2.5 transition-[border-color,background-color,box-shadow] duration-200 ${accentBorder}`}
                    >
                      <div>
                        <p className="text-xs font-semibold text-white">{phase.label}</p>
                        <p className="text-[11px] text-ink-muted">{phase.detail}</p>
                      </div>
                      <span
                        className={`h-2 w-2 rounded-full ${
                          phase.id === "response" ? "bg-sev-critical" : "bg-accent"
                        }`}
                        aria-hidden="true"
                      />
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="relative mt-6">
              {/* Subtle connecting web thread behind desktop pipeline grid */}
              <div
                className="pipeline-web-thread pointer-events-none absolute left-8 right-8 top-1/2 hidden h-px origin-left -translate-y-1/2 bg-gradient-to-r from-accent/15 via-accent/45 to-sev-critical/35 lg:block"
                aria-hidden="true"
              />

              <ol
                className="relative z-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3"
                onMouseLeave={() => setHoveredStage(null)}
              >
                {PIPELINE_STEPS.map((stage) => {
                  const isActive = hoveredStage === stage.step;
                  const isResponse = stage.phase === "response";
                  const cardHighlight = isActive
                    ? isResponse
                      ? "border-sev-critical/75 bg-[#0b1426] shadow-[0_0_26px_rgba(239,68,68,0.16)] -translate-y-0.5"
                      : "border-accent/75 bg-[#0b1426] shadow-[0_0_26px_rgba(34,211,238,0.16)] -translate-y-0.5"
                    : "border-line bg-[#080f1e]/95 hover:border-line-strong";

                  return (
                    <li
                      key={stage.step}
                      tabIndex={0}
                      data-web-card
                      data-web-tone={isResponse ? "threat" : "cyan"}
                      onMouseEnter={() => setHoveredStage(stage.step)}
                      onFocus={() => setHoveredStage(stage.step)}
                      onBlur={() => setHoveredStage(null)}
                      className={`pipeline-node soc-card-interactive flex flex-col justify-between rounded-xl border p-5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${cardHighlight}`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-semibold tabular-nums text-accent">
                            {stage.step}
                          </span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-medium transition-colors duration-200 ${
                              isActive
                                ? isResponse
                                  ? "border-sev-critical/50 bg-sev-critical/10 text-sev-critical"
                                  : "border-accent/50 bg-accent/10 text-accent"
                                : "border-line bg-surface text-ink-muted"
                            }`}
                          >
                            {stage.phaseLabel}
                          </span>
                        </div>
                        <h3 className="mt-3 text-base font-semibold text-white">
                          {stage.title}
                        </h3>
                        <p className="mt-2 text-sm leading-relaxed text-ink-muted">
                          {stage.description}
                        </p>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </div>
          </div>
        </section>

        {/* Section 4 — Multi-Agent Intelligence */}
        <section
          id="intelligence"
          className="relative scroll-mt-20 border-b border-line/60 py-20 sm:py-24"
        >
          <SectionNodeConnector accent="blue" />
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="intel-intro mb-10 max-w-2xl">
              <p className="text-xs font-semibold tracking-wide text-blue-400">
                Multi-Agent Intelligence
              </p>
              <h2
                className="mt-2.5 text-3xl font-semibold tracking-tight text-white sm:text-4xl"
                style={{ textWrap: "balance" }}
              >
                Specialized agents woven around a single orchestration core
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-ink-muted sm:text-base">
                Hover or select any node in the architecture web to inspect how domain
                agents collaborate during investigation and human-approved response.
              </p>
            </div>

            <div className="intel-stage">
              <MultiAgentWebDiagram reducedMotion={reducedMotion} />
            </div>
          </div>
        </section>

        {/* Section 5 — Platform Preview */}
        <section
          id="platform"
          className="relative scroll-mt-20 border-b border-line/60 bg-[#060b17] py-20 sm:py-24"
        >
          <SectionNodeConnector accent="cyan" />
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="platform-intro mb-10 max-w-2xl">
              <p className="text-xs font-semibold tracking-wide text-accent">
                Platform Preview
              </p>
              <h2
                className="mt-2.5 text-3xl font-semibold tracking-tight text-white sm:text-4xl"
                style={{ textWrap: "balance" }}
              >
                Built for operational clarity under pressure
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-ink-muted sm:text-base">
                Explore the live ThreatWeave interface components—from real-time alert queues
                and investigation reports to approval-gated incident response.
              </p>
            </div>

            <div className="platform-stage">
              <PlatformPreviewShowcase reducedMotion={reducedMotion} />
            </div>
          </div>
        </section>

        {/* Section 6 — Why ThreatWeave */}
        <section
          id="why-threatweave"
          className="relative border-b border-line/60 py-20 sm:py-24"
        >
          <SectionNodeConnector accent="blue" />
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="why-intro max-w-2xl">
              <p className="text-xs font-semibold tracking-wide text-accent">
                Why ThreatWeave
              </p>
              <h2
                className="mt-2.5 text-3xl font-semibold tracking-tight text-white sm:text-4xl"
                style={{ textWrap: "balance" }}
              >
                Clarity across every strand of your SOC workflow
              </h2>
            </div>

            <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {STRENGTHS.map((strength, idx) => (
                <article
                  key={strength.title}
                  data-web-card
                  data-web-tone={idx % 3 === 1 ? "blue" : "cyan"}
                  className="why-card soc-card-interactive rounded-xl border border-line bg-[#080f1e]/92 p-5"
                >
                  <h3 className="text-base font-semibold text-white">
                    {strength.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-ink-muted">
                    {strength.description}
                  </p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* Section 7 — Final CTA */}
        <section
          id="final-cta"
          onPointerMove={handleCtaPointerMove}
          onPointerLeave={handleCtaPointerLeave}
          className="relative isolate overflow-hidden py-24 sm:py-28"
        >
          <SectionNodeConnector accent="cyan" />
          <FinalCtaWebCanvas
            reducedMotion={reducedMotion}
            pointerRef={ctaPointerRef}
          />
          <div className="mx-auto max-w-3xl px-4 text-center sm:px-6 lg:px-8">
            <div className="cta-stagger inline-block" data-web-icon>
              <ThreatWeaveLogo className="mx-auto h-11 w-11" />
            </div>
            <h2
              className="cta-stagger mt-5 text-3xl font-semibold tracking-tight text-white sm:text-4xl lg:text-5xl"
              style={{ textWrap: "balance" }}
            >
              See the Bigger Picture. Secure What Matters.
            </h2>
            <p className="cta-stagger mx-auto mt-4 max-w-[50ch] text-sm leading-relaxed text-ink-muted sm:text-base">
              Enter your ThreatWeave workspace to monitor live alerts, inspect AI-assisted
              investigations, and govern incident response.
            </p>
            <div className="cta-stagger mt-8 flex flex-wrap items-center justify-center gap-3.5">
              <Link
                to="/login"
                className="soc-button soc-button-primary px-6 py-3 text-sm transition-[transform,background-color,box-shadow] duration-200 hover:-translate-y-0.5 hover:shadow-[0_0_26px_rgba(34,211,238,0.3)]"
              >
                Access ThreatWeave
              </Link>
              <Link
                to="/alerts"
                className="soc-button soc-button-ghost bg-[#080f1e]/75 px-6 py-3 text-sm backdrop-blur-sm transition-[transform,border-color,color] duration-200 hover:-translate-y-0.5"
              >
                Go to Alerts
              </Link>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-line/70 bg-[#040812] py-8">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 px-4 text-xs text-ink-muted sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <div className="flex items-center gap-2.5">
            <ThreatWeaveLogo className="h-6 w-6" />
            <ThreatWeaveWordmark className="text-xs font-medium text-ink" />
            <span>· AI-Powered Multi-Agent SOC Platform</span>
          </div>
          <div className="flex items-center gap-5">
            <Link to="/login" className="transition-colors hover:text-ink">
              Sign in
            </Link>
            <Link to="/alerts" className="transition-colors hover:text-ink">
              Dashboard
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
