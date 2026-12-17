import { useRef, useState } from "react";
import { useGSAP } from "@gsap/react";
import gsap from "gsap";

gsap.registerPlugin(useGSAP);

interface AgentNode {
  id: string;
  title: string;
  role: string;
  summary: string;
  signals: string[];
  accent: "cyan" | "blue" | "red";
  positionClass: string;
  lineCoords: { x1: number; y1: number; x2: number; y2: number };
}

const ORCHESTRATOR = {
  id: "orchestrator",
  title: "Orchestration & Correlation Core",
  role: "Central Dispatch & Synthesis",
  summary:
    "Coordinates queued investigations across domain agents, collapses duplicate alerts, synthesizes cross-signal incidents, and streams live status via SSE.",
  signals: [
    "Alert deduplication & queue dispatching",
    "Multi-agent task coordination",
    "Incident correlation & report persistence",
  ],
};

const AGENT_NODES: AgentNode[] = [
  {
    id: "network",
    title: "Network Agent",
    role: "Traffic & Perimeter Analysis",
    summary:
      "Inspects source/target IP telemetry, port scan activity, and network event patterns from indexed logs to build connection-level evidence.",
    signals: ["Source & target IP correlation", "Elasticsearch log queries", "Confidence scoring"],
    accent: "cyan",
    positionClass: "lg:col-start-1 lg:row-start-1",
    lineCoords: { x1: 50, y1: 50, x2: 20, y2: 24 },
  },
  {
    id: "web",
    title: "Web Agent",
    role: "HTTP & Application Triage",
    summary:
      "Evaluates web detection alerts such as SQL injection and SSRF by analyzing HTTP events, request patterns, and LLM-assisted evidence.",
    signals: ["HTTP event inspection", "Payload & endpoint context", "Structured findings"],
    accent: "blue",
    positionClass: "lg:col-start-3 lg:row-start-1",
    lineCoords: { x1: 50, y1: 50, x2: 80, y2: 24 },
  },
  {
    id: "os",
    title: "OS / Host Agent",
    role: "Endpoint & Privilege Context",
    summary:
      "Investigates host-level detections including authentication brute-force and privilege escalation across target assets and OS telemetry.",
    signals: ["Host & asset telemetry", "Auth & privilege trails", "Missing-evidence checks"],
    accent: "cyan",
    positionClass: "lg:col-start-1 lg:row-start-3",
    lineCoords: { x1: 50, y1: 50, x2: 20, y2: 76 },
  },
  {
    id: "response",
    title: "Response Agent",
    role: "Human-Approved Containment",
    summary:
      "Executes containment and remediation actions strictly after analyst approval, with full execution tracking and rollback support.",
    signals: ["Approval-gated dispatch", "Execution audit trail", "Controlled rollback"],
    accent: "red",
    positionClass: "lg:col-start-3 lg:row-start-3",
    lineCoords: { x1: 50, y1: 50, x2: 80, y2: 76 },
  },
];

export function MultiAgentWebDiagram({
  reducedMotion = false,
}: {
  reducedMotion?: boolean;
}) {
  const [selectedId, setSelectedId] = useState<string>("orchestrator");
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const diagramRef = useRef<HTMLDivElement>(null);

  const activeId = hoveredId ?? selectedId;
  const activeAgent = AGENT_NODES.find((node) => node.id === activeId);
  const activeDetail = activeAgent ?? ORCHESTRATOR;

  useGSAP(
    () => {
      if (reducedMotion) return;
      const mm = gsap.matchMedia();
      mm.add("(prefers-reduced-motion: no-preference)", () => {
        AGENT_NODES.forEach((node, idx) => {
          gsap.fromTo(
            `.agent-pulse-${node.id}`,
            {
              attr: { cx: node.lineCoords.x1, cy: node.lineCoords.y1 },
              opacity: 0.9,
            },
            {
              attr: { cx: node.lineCoords.x2, cy: node.lineCoords.y2 },
              opacity: 0.2,
              duration: 2.2,
              delay: idx * 0.45,
              repeat: -1,
              ease: "sine.inOut",
            },
          );
        });
      });
      return () => mm.revert();
    },
    { scope: diagramRef, dependencies: [reducedMotion], revertOnUpdate: true },
  );

  return (
    <div ref={diagramRef} className="grid gap-8 lg:grid-cols-12 lg:items-center">
      <div
        className="relative rounded-2xl border border-line bg-[#080f1e]/90 p-5 sm:p-7 lg:col-span-7"
        onMouseLeave={() => setHoveredId(null)}
      >
        {/* Desktop SVG web links + animated hub-to-agent connection pulses */}
        <svg
          viewBox="0 0 100 100"
          preserveAspectRatio="none"
          className="pointer-events-none absolute inset-0 hidden h-full w-full lg:block"
          aria-hidden="true"
        >
          <polygon
            points="20,24 80,24 80,76 20,76"
            fill="none"
            stroke="rgba(59,130,246,0.16)"
            strokeWidth="0.35"
            strokeDasharray="1.5 1.5"
          />
          {AGENT_NODES.map((node) => {
            const isHighlighted = activeId === node.id || activeId === "orchestrator";
            const isFocused = activeId === node.id;
            const strokeColor =
              node.accent === "red"
                ? isHighlighted
                  ? "rgba(239,83,101,0.78)"
                  : "rgba(239,83,101,0.18)"
                : node.accent === "blue"
                  ? isHighlighted
                    ? "rgba(52,120,246,0.82)"
                    : "rgba(52,120,246,0.18)"
                  : isHighlighted
                    ? "rgba(32,201,232,0.85)"
                    : "rgba(32,201,232,0.18)";
            const pulseColor =
              node.accent === "red"
                ? "#EF5365"
                : node.accent === "blue"
                  ? "#3478F6"
                  : "#20C9E8";

            return (
              <g key={node.id}>
                <line
                  x1={node.lineCoords.x1}
                  y1={node.lineCoords.y1}
                  x2={node.lineCoords.x2}
                  y2={node.lineCoords.y2}
                  stroke={strokeColor}
                  strokeWidth={isFocused ? "0.9" : "0.45"}
                  style={{ transition: "stroke 200ms ease, stroke-width 200ms ease" }}
                />
                <circle
                  className={`agent-pulse-${node.id}`}
                  cx={(node.lineCoords.x1 + node.lineCoords.x2) / 2}
                  cy={(node.lineCoords.y1 + node.lineCoords.y2) / 2}
                  r={isFocused ? "1.15" : "0.78"}
                  fill={pulseColor}
                  opacity={isHighlighted ? 0.9 : 0.35}
                />
              </g>
            );
          })}
        </svg>

        <div className="relative z-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 lg:grid-rows-3">
          {AGENT_NODES.map((node) => {
            const isSelected = selectedId === node.id;
            const isActive = activeId === node.id;
            const ringStyle =
              node.accent === "red"
                ? isActive
                  ? "border-sev-critical/80 bg-sev-critical/12 shadow-[0_0_26px_rgba(239,68,68,0.22)]"
                  : "border-line bg-[#0b1324] hover:border-sev-critical/50"
                : node.accent === "blue"
                  ? isActive
                    ? "border-blue-400/80 bg-blue-500/12 shadow-[0_0_26px_rgba(59,130,246,0.22)]"
                    : "border-line bg-[#0b1324] hover:border-blue-400/50"
                  : isActive
                    ? "border-accent/80 bg-accent/12 shadow-[0_0_26px_rgba(34,211,238,0.22)]"
                    : "border-line bg-[#0b1324] hover:border-accent/50";

            const dotColor =
              node.accent === "red"
                ? "bg-sev-critical"
                : node.accent === "blue"
                  ? "bg-blue-400"
                  : "bg-accent";

            return (
              <button
                key={node.id}
                type="button"
                onClick={() => setSelectedId(node.id)}
                onMouseEnter={() => setHoveredId(node.id)}
                onFocus={() => setHoveredId(node.id)}
                onBlur={() => setHoveredId(null)}
                aria-pressed={isSelected}
                className={`${node.positionClass} rounded-xl border p-4 text-left transition-[border-color,background-color,box-shadow,transform] duration-200 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${ringStyle}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-ink">{node.title}</span>
                  <span
                    className={`h-2.5 w-2.5 shrink-0 rounded-full transition-transform duration-200 ${
                      isActive ? "scale-125" : ""
                    } ${dotColor}`}
                    aria-hidden="true"
                  />
                </div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <p className="text-xs text-ink-muted">{node.role}</p>
                  {isSelected && (
                    <span className="rounded bg-white/5 px-1.5 py-0.5 text-[10px] font-medium text-ink">
                      Pinned
                    </span>
                  )}
                </div>
              </button>
            );
          })}

          <button
            type="button"
            onClick={() => setSelectedId("orchestrator")}
            onMouseEnter={() => setHoveredId("orchestrator")}
            onFocus={() => setHoveredId("orchestrator")}
            onBlur={() => setHoveredId(null)}
            aria-pressed={selectedId === "orchestrator"}
            className={`sm:col-span-2 lg:col-span-1 lg:col-start-2 lg:row-start-2 rounded-xl border p-4 text-left transition-[border-color,background-color,box-shadow,transform] duration-200 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
              activeId === "orchestrator"
                ? "border-accent bg-accent/15 shadow-[0_0_32px_rgba(34,211,238,0.24)]"
                : "border-accent/40 bg-[#0d192f] hover:border-accent"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-white">Orchestration Core</span>
              <span className="h-2.5 w-2.5 shrink-0 rounded-full bg-accent" aria-hidden="true" />
            </div>
            <div className="mt-1 flex items-center justify-between gap-2">
              <p className="text-xs text-ink-muted">Central Correlation &amp; Queue Hub</p>
              {selectedId === "orchestrator" && (
                <span className="rounded bg-accent/15 px-1.5 py-0.5 text-[10px] font-medium text-accent">
                  Pinned
                </span>
              )}
            </div>
          </button>
        </div>
      </div>

      <div
        className="rounded-2xl border border-line bg-[#080f1e]/95 p-6 transition-[border-color] duration-200 lg:col-span-5"
        aria-live="polite"
      >
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs font-medium text-accent">{activeDetail.role}</p>
          <span className="text-[11px] text-ink-muted">
            {hoveredId && hoveredId !== selectedId ? "Hover preview" : "Active node"}
          </span>
        </div>
        <h3 className="mt-1.5 text-xl font-semibold text-white">
          {activeDetail.title}
        </h3>
        <p className="mt-3 text-sm leading-relaxed text-ink-muted">
          {activeDetail.summary}
        </p>

        <div className="mt-5 border-t border-line pt-4">
          <p className="text-xs font-medium text-ink">Connected Capabilities</p>
          <ul className="mt-2.5 space-y-2">
            {activeDetail.signals.map((item) => (
              <li key={item} className="flex items-center gap-2.5 text-sm text-ink-muted">
                <span className="h-1.5 w-1.5 rounded-full bg-accent" aria-hidden="true" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
