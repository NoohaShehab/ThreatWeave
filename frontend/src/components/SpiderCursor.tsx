import { useEffect, useRef, useState } from "react";

type TargetKind = "button" | "icon" | "link" | "heading" | "card";
type TargetTone = "cyan" | "blue" | "threat";

interface DetectedTarget {
  el: HTMLElement | SVGElement;
  kind: TargetKind;
  tone: TargetTone;
}

const BUTTON_SELECTOR =
  'button, [role="button"], .soc-button, input[type="submit"], input[type="button"]';
const LINK_SELECTOR =
  'a, [role="tab"], summary, label[for], tr.cursor-pointer, input[type="checkbox"], input[type="radio"]';
const HEADING_SELECTOR = "h1, h2, h3, [data-web-text]";
const CARD_SELECTOR = "[data-web-card], .soc-card, .soc-card-interactive, article";
const TEXT_INPUT_SELECTOR =
  'input:not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]), textarea, select, [contenteditable="true"], [contenteditable=""]';

const TONE_PALETTE: Record<TargetTone, { stroke: string; node: string }> = {
  cyan: { stroke: "#20C9E8", node: "#67E8F9" },
  blue: { stroke: "#3478F6", node: "#93C5FD" },
  threat: { stroke: "#EF5365", node: "#FDA4AF" },
};

function lerp(start: number, end: number, factor: number): number {
  return start + (end - start) * factor;
}

function clamp(val: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, val));
}

function detectTargetTone(el: Element): TargetTone {
  if (
    el.matches(".soc-button-danger, [data-web-tone='threat']") ||
    el.closest("[data-web-tone='threat']")
  ) {
    return "threat";
  }
  if (el.matches("[data-web-tone='blue']") || el.closest("[data-web-tone='blue']")) {
    return "blue";
  }
  return "cyan";
}

function resolveInteractiveTarget(rawTarget: EventTarget | null): DetectedTarget | null {
  if (!(rawTarget instanceof Element)) return null;
  if (rawTarget.closest('[data-testid="global-spider-cursor"]')) return null;

  const buttonEl = rawTarget.closest<HTMLElement>(BUTTON_SELECTOR);
  if (buttonEl) {
    return { el: buttonEl, kind: "button", tone: detectTargetTone(buttonEl) };
  }

  const iconMarked = rawTarget.closest<HTMLElement>("[data-web-icon], .tw-web-icon");
  if (iconMarked) {
    return { el: iconMarked, kind: "icon", tone: detectTargetTone(iconMarked) };
  }

  const svgEl = rawTarget.closest("svg");
  if (svgEl) {
    const svgRect = svgEl.getBoundingClientRect();
    if (
      svgRect.width >= 10 &&
      svgRect.width <= 72 &&
      svgRect.height >= 10 &&
      svgRect.height <= 72
    ) {
      return { el: svgEl, kind: "icon", tone: detectTargetTone(svgEl) };
    }
  }

  const linkEl = rawTarget.closest<HTMLElement>(LINK_SELECTOR);
  if (linkEl) {
    return { el: linkEl, kind: "link", tone: detectTargetTone(linkEl) };
  }

  const headingEl = rawTarget.closest<HTMLElement>(HEADING_SELECTOR);
  if (headingEl) {
    const rect = headingEl.getBoundingClientRect();
    if (rect.width > 20 && rect.height > 8 && rect.height < 260) {
      return { el: headingEl, kind: "heading", tone: detectTargetTone(headingEl) };
    }
  }

  const cardEl = rawTarget.closest<HTMLElement>(CARD_SELECTOR);
  if (cardEl) {
    const rect = cardEl.getBoundingClientRect();
    if (rect.width >= 80 && rect.height >= 48 && rect.width <= 1100 && rect.height <= 820) {
      return { el: cardEl, kind: "card", tone: detectTargetTone(cardEl) };
    }
  }

  return null;
}

/**
 * Global ThreatWeave SpiderCursor:
 * - Mounted once at application root for consistent navigation across all routes.
 * - Extends pooled silk threads, anchor nodes, boundary highlights, and pulses
 *   toward hovered buttons, icons, headings, cards, and links using direct DOM writes.
 * - Retracts threads smoothly on leave without abrupt disappearance.
 * - Desktop fine-pointer only; hides cleanly over text inputs and respects reduced motion.
 */
export function SpiderCursor() {
  const [enabled, setEnabled] = useState(false);

  const cursorRef = useRef<HTMLDivElement>(null);
  const trailLineRef = useRef<SVGLineElement>(null);
  const silkLineRefs = useRef<Array<SVGLineElement | null>>([null, null, null, null]);
  const nodeDotRefs = useRef<Array<SVGCircleElement | null>>([null, null, null, null]);
  const traceRectRef = useRef<SVGRectElement>(null);
  const underlineRef = useRef<SVGLineElement>(null);
  const iconRingRef = useRef<SVGCircleElement>(null);
  const pulseDotRef = useRef<SVGCircleElement>(null);
  const buttonRingRef = useRef<SVGCircleElement>(null);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;

    const finePointerMq = window.matchMedia("(hover: hover) and (pointer: fine)");
    const reducedMotionMq = window.matchMedia("(prefers-reduced-motion: reduce)");

    const syncEnabled = () => {
      const active = finePointerMq.matches && !reducedMotionMq.matches;
      setEnabled(active);
      document.documentElement.classList.toggle("tw-spider-cursor-enabled", active);
    };

    syncEnabled();
    finePointerMq.addEventListener("change", syncEnabled);
    reducedMotionMq.addEventListener("change", syncEnabled);

    return () => {
      finePointerMq.removeEventListener("change", syncEnabled);
      reducedMotionMq.removeEventListener("change", syncEnabled);
      document.documentElement.classList.remove("tw-spider-cursor-enabled");
    };
  }, []);

  useEffect(() => {
    if (!enabled) return;

    let rafId = 0;
    let visible = false;
    let overInput = false;
    let pageHidden = document.hidden;

    let activeTarget: DetectedTarget | null = null;
    let lastKind: TargetKind | null = null;
    let lastTone: TargetTone = "cyan";
    let lastRect: DOMRect | null = null;
    let activeCardEl: HTMLElement | null = null;

    const pos = {
      x: -120,
      y: -120,
      tx: -120,
      ty: -120,
      hx: -120,
      hy: -120,
      px: -120,
      py: -120,
      scale: 1,
      angle: 0,
      reach: 0,
      pulsePhase: 0,
    };

    const setLineAttrs = (
      line: SVGLineElement | null,
      x1: number,
      y1: number,
      x2: number,
      y2: number,
      opacity: number,
      stroke: string,
      width = 1,
    ) => {
      if (!line) return;
      if (opacity <= 0.01) {
        line.setAttribute("stroke-opacity", "0");
        return;
      }
      line.setAttribute("x1", x1.toFixed(1));
      line.setAttribute("y1", y1.toFixed(1));
      line.setAttribute("x2", x2.toFixed(1));
      line.setAttribute("y2", y2.toFixed(1));
      line.setAttribute("stroke", stroke);
      line.setAttribute("stroke-width", width.toFixed(2));
      line.setAttribute("stroke-opacity", opacity.toFixed(3));
    };

    const setCircleAttrs = (
      circle: SVGCircleElement | null,
      cx: number,
      cy: number,
      r: number,
      opacity: number,
      color: string,
      isStrokeOnly = false,
    ) => {
      if (!circle) return;
      if (opacity <= 0.01) {
        circle.style.opacity = "0";
        return;
      }
      circle.setAttribute("cx", cx.toFixed(1));
      circle.setAttribute("cy", cy.toFixed(1));
      circle.setAttribute("r", r.toFixed(1));
      if (isStrokeOnly) {
        circle.setAttribute("stroke", color);
      } else {
        circle.setAttribute("fill", color);
      }
      circle.style.opacity = opacity.toFixed(3);
    };

    const clearWebVisuals = () => {
      for (let i = 0; i < 4; i++) {
        silkLineRefs.current[i]?.setAttribute("stroke-opacity", "0");
        const dot = nodeDotRefs.current[i];
        if (dot) dot.style.opacity = "0";
      }
      if (traceRectRef.current) traceRectRef.current.style.opacity = "0";
      if (underlineRef.current) underlineRef.current.setAttribute("stroke-opacity", "0");
      if (iconRingRef.current) iconRingRef.current.style.opacity = "0";
      if (pulseDotRef.current) pulseDotRef.current.style.opacity = "0";
      if (buttonRingRef.current) buttonRingRef.current.style.opacity = "0";
    };

    const applyVisibility = () => {
      const el = cursorRef.current;
      const trail = trailLineRef.current;
      const show = visible && !overInput && !pageHidden;
      if (el) el.style.opacity = show ? "1" : "0";
      if (trail) trail.style.opacity = show ? "0.42" : "0";
      if (!show) clearWebVisuals();
    };

    const setActiveCardDepth = (nextCard: HTMLElement | null) => {
      if (activeCardEl === nextCard) return;
      if (activeCardEl) activeCardEl.classList.remove("tw-web-target-active");
      activeCardEl = nextCard;
      if (activeCardEl) activeCardEl.classList.add("tw-web-target-active");
    };

    const updateTargetFromEventTarget = (rawTarget: EventTarget | null) => {
      const isInput =
        rawTarget instanceof Element && Boolean(rawTarget.closest(TEXT_INPUT_SELECTOR));
      if (isInput !== overInput) {
        overInput = isInput;
        applyVisibility();
      }
      if (isInput) {
        activeTarget = null;
        setActiveCardDepth(null);
        return;
      }

      const detected = resolveInteractiveTarget(rawTarget);
      activeTarget = detected;
      if (detected) {
        lastKind = detected.kind;
        lastTone = detected.tone;
        lastRect = detected.el.getBoundingClientRect();
        setActiveCardDepth(
          detected.kind === "card" && detected.el instanceof HTMLElement ? detected.el : null,
        );
      } else {
        setActiveCardDepth(null);
      }
    };

    const handlePointerMove = (event: MouseEvent) => {
      if (!visible) {
        visible = true;
        pos.x = event.clientX;
        pos.y = event.clientY;
        pos.tx = event.clientX;
        pos.ty = event.clientY;
        pos.hx = event.clientX;
        pos.hy = event.clientY;
        pos.px = event.clientX;
        pos.py = event.clientY;
        applyVisibility();
      }

      pos.tx = event.clientX;
      pos.ty = event.clientY;
      updateTargetFromEventTarget(event.target);
    };

    const handleMouseDown = (event: MouseEvent) => {
      if (!overInput && activeTarget) {
        pos.pulsePhase = 0.05;
      }
      updateTargetFromEventTarget(event.target);
    };

    const handleWindowLeave = (event: MouseEvent) => {
      if (!event.relatedTarget) {
        visible = false;
        activeTarget = null;
        setActiveCardDepth(null);
        applyVisibility();
      }
    };

    const handleScroll = () => {
      if (!visible || overInput) return;
      const el = document.elementFromPoint(pos.tx, pos.ty);
      updateTargetFromEventTarget(el);
    };

    let lastFrameTime = performance.now();

    const tick = (now: number) => {
      if (pageHidden) return;
      const dt = clamp((now - lastFrameTime) / 1000, 0.001, 0.05);
      lastFrameTime = now;

      // Smooth pointer following + silk trail lag
      pos.x = lerp(pos.x, pos.tx, 0.34);
      pos.y = lerp(pos.y, pos.ty, 0.34);
      pos.hx = lerp(pos.hx, pos.x, 0.22);
      pos.hy = lerp(pos.hy, pos.y, 0.22);

      // Update live rect if hovering a connected element (keeps lock accurate during scroll/resize)
      if (activeTarget && activeTarget.el.isConnected) {
        lastRect = activeTarget.el.getBoundingClientRect();
      } else if (activeTarget && !activeTarget.el.isConnected) {
        activeTarget = null;
        setActiveCardDepth(null);
      }

      const targetReach = activeTarget && !overInput && visible ? 1 : 0;
      const reachSpeed = targetReach > pos.reach ? 0.24 : 0.16;
      pos.reach = lerp(pos.reach, targetReach, reachSpeed);

      const targetScale =
        !activeTarget || overInput
          ? 1
          : activeTarget.kind === "button"
            ? 1.24
            : activeTarget.kind === "icon"
              ? 1.16
              : activeTarget.kind === "link"
                ? 1.12
                : activeTarget.kind === "heading"
                  ? 1.07
                  : 1.05;
      pos.scale = lerp(pos.scale, targetScale, 0.2);

      // Orientation: subtle velocity heading, gently steered toward hovered button/icon center
      const vx = pos.x - pos.px;
      const vy = pos.y - pos.py;
      pos.px = pos.x;
      pos.py = pos.y;
      if (
        activeTarget &&
        (activeTarget.kind === "button" || activeTarget.kind === "icon") &&
        lastRect
      ) {
        const cx = lastRect.left + lastRect.width / 2;
        const cy = lastRect.top + lastRect.height / 2;
        const toCx = cx - pos.x;
        const toCy = cy - pos.y;
        if (Math.hypot(toCx, toCy) > 6) {
          const desired = (Math.atan2(toCy, toCx) * 180) / Math.PI + 90;
          const delta = ((desired - pos.angle + 540) % 360) - 180;
          pos.angle += delta * 0.18;
        }
      } else if (Math.hypot(vx, vy) > 0.45) {
        const targetAngle = (Math.atan2(vy, vx) * 180) / Math.PI + 90;
        const delta = ((targetAngle - pos.angle + 540) % 360) - 180;
        pos.angle += delta * 0.22;
      }

      if (cursorRef.current) {
        cursorRef.current.style.transform = `translate3d(${pos.x.toFixed(2)}px, ${pos.y.toFixed(2)}px, 0) translate(-50%, -50%) rotate(${pos.angle.toFixed(1)}deg) scale(${pos.scale.toFixed(3)})`;
      }

      if (trailLineRef.current) {
        trailLineRef.current.setAttribute("x1", pos.hx.toFixed(1));
        trailLineRef.current.setAttribute("y1", pos.hy.toFixed(1));
        trailLineRef.current.setAttribute("x2", pos.x.toFixed(1));
        trailLineRef.current.setAttribute("y2", pos.y.toFixed(1));
      }

      // Render interactive spider-silk web geometry
      if (visible && !overInput && pos.reach > 0.015 && lastRect && lastKind) {
        const r = pos.reach;
        const palette = TONE_PALETTE[lastTone];
        const rect = lastRect;
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;

        // Reset optional mode-specific overlays before populating the active kind
        if (traceRectRef.current) traceRectRef.current.style.opacity = "0";
        if (underlineRef.current) underlineRef.current.setAttribute("stroke-opacity", "0");
        if (iconRingRef.current) iconRingRef.current.style.opacity = "0";
        if (pulseDotRef.current) pulseDotRef.current.style.opacity = "0";
        if (buttonRingRef.current) buttonRingRef.current.style.opacity = "0";

        if (lastKind === "card") {
          const pad = 2;
          const xL = rect.left - pad;
          const xR = rect.right + pad;
          const yT = rect.top - pad;
          const yB = rect.bottom + pad;
          const corners = [
            { x: xL + 10, y: yT },
            { x: xR - 10, y: yT },
            { x: xR - 10, y: yB },
            { x: xL + 10, y: yB },
          ];
          for (let i = 0; i < 4; i++) {
            const c = corners[i];
            const dist = Math.hypot(c.x - pos.x, c.y - pos.y);
            const distFade = clamp(1 - dist / 680, 0.25, 1);
            const tipX = lerp(pos.x, c.x, r);
            const tipY = lerp(pos.y, c.y, r);
            setLineAttrs(
              silkLineRefs.current[i],
              pos.x,
              pos.y,
              tipX,
              tipY,
              0.24 * r * distFade,
              palette.stroke,
              0.85,
            );
            setCircleAttrs(
              nodeDotRefs.current[i],
              tipX,
              tipY,
              1.9,
              0.68 * r * distFade,
              palette.node,
            );
          }
          if (traceRectRef.current) {
            const tr = traceRectRef.current;
            tr.setAttribute("x", xL.toFixed(1));
            tr.setAttribute("y", yT.toFixed(1));
            tr.setAttribute("width", Math.max(0, rect.width + pad * 2).toFixed(1));
            tr.setAttribute("height", Math.max(0, rect.height + pad * 2).toFixed(1));
            tr.setAttribute("stroke", palette.stroke);
            tr.style.opacity = (0.38 * r).toFixed(3);
          }
        } else if (lastKind === "button") {
          const nearX = clamp(pos.x, rect.left + 12, rect.right - 12);
          const anchors = [
            { x: rect.left + 8, y: cy },
            { x: rect.right - 8, y: cy },
            { x: nearX, y: rect.top + 3 },
            { x: nearX, y: rect.bottom - 3 },
          ];
          for (let i = 0; i < 4; i++) {
            const a = anchors[i];
            const tipX = lerp(pos.x, a.x, r);
            const tipY = lerp(pos.y, a.y, r);
            setLineAttrs(
              silkLineRefs.current[i],
              pos.x,
              pos.y,
              tipX,
              tipY,
              (i < 2 ? 0.34 : 0.24) * r,
              palette.stroke,
              i < 2 ? 1.05 : 0.85,
            );
            setCircleAttrs(nodeDotRefs.current[i], tipX, tipY, 2.0, 0.72 * r, palette.node);
          }
          // Traveling silk pulse toward button center
          pos.pulsePhase = (pos.pulsePhase + dt * 1.45) % 1;
          const p = pos.pulsePhase;
          setCircleAttrs(
            pulseDotRef.current,
            lerp(pos.x, cx, p),
            lerp(pos.y, cy, p),
            2.4,
            Math.sin(p * Math.PI) * 0.85 * r,
            palette.node,
          );
          setCircleAttrs(
            buttonRingRef.current,
            cx,
            cy,
            8 + p * Math.min(26, Math.max(rect.width, rect.height) * 0.28),
            (1 - p) * 0.42 * r,
            palette.stroke,
            true,
          );
        } else if (lastKind === "icon") {
          const radius = clamp(Math.max(rect.width, rect.height) * 0.56 + 6, 13, 36);
          const orbit = [
            { x: cx - radius, y: cy },
            { x: cx + radius, y: cy },
            { x: cx, y: cy - radius },
            { x: cx, y: cy + radius },
          ];
          for (let i = 0; i < 4; i++) {
            const o = orbit[i];
            const tipX = lerp(pos.x, o.x, r);
            const tipY = lerp(pos.y, o.y, r);
            setLineAttrs(
              silkLineRefs.current[i],
              pos.x,
              pos.y,
              tipX,
              tipY,
              0.3 * r,
              palette.stroke,
              0.85,
            );
            setCircleAttrs(nodeDotRefs.current[i], tipX, tipY, 1.85, 0.85 * r, palette.node);
          }
          setCircleAttrs(iconRingRef.current, cx, cy, radius * (0.85 + 0.15 * r), 0.52 * r, palette.stroke, true);
        } else if (lastKind === "heading") {
          const spanHalf = Math.min(rect.width * 0.48, 175);
          const midX = clamp(pos.x, rect.left + spanHalf * 0.35, rect.right - spanHalf * 0.35);
          const leftPt = { x: Math.max(rect.left, midX - spanHalf), y: rect.bottom + 4 };
          const rightPt = { x: Math.min(rect.right, midX + spanHalf), y: rect.bottom + 4 };
          const tipLx = lerp(pos.x, leftPt.x, r);
          const tipLy = lerp(pos.y, leftPt.y, r);
          const tipRx = lerp(pos.x, rightPt.x, r);
          const tipRy = lerp(pos.y, rightPt.y, r);

          setLineAttrs(silkLineRefs.current[0], pos.x, pos.y, tipLx, tipLy, 0.28 * r, palette.stroke, 0.85);
          setLineAttrs(silkLineRefs.current[1], pos.x, pos.y, tipRx, tipRy, 0.28 * r, palette.stroke, 0.85);
          silkLineRefs.current[2]?.setAttribute("stroke-opacity", "0");
          silkLineRefs.current[3]?.setAttribute("stroke-opacity", "0");

          setCircleAttrs(nodeDotRefs.current[0], tipLx, tipLy, 1.75, 0.72 * r, palette.node);
          setCircleAttrs(nodeDotRefs.current[1], tipRx, tipRy, 1.75, 0.72 * r, palette.node);
          if (nodeDotRefs.current[2]) nodeDotRefs.current[2].style.opacity = "0";
          if (nodeDotRefs.current[3]) nodeDotRefs.current[3].style.opacity = "0";

          setLineAttrs(
            underlineRef.current,
            tipLx,
            rect.bottom + 4,
            tipRx,
            rect.bottom + 4,
            0.34 * r,
            palette.stroke,
            1.1,
          );
        } else {
          // link / tab / clickable row
          const anchors = [
            { x: rect.left + 6, y: cy },
            { x: rect.right - 6, y: cy },
          ];
          for (let i = 0; i < 2; i++) {
            const a = anchors[i];
            const tipX = lerp(pos.x, a.x, r);
            const tipY = lerp(pos.y, a.y, r);
            setLineAttrs(silkLineRefs.current[i], pos.x, pos.y, tipX, tipY, 0.26 * r, palette.stroke, 0.9);
            setCircleAttrs(nodeDotRefs.current[i], tipX, tipY, 1.8, 0.7 * r, palette.node);
          }
          silkLineRefs.current[2]?.setAttribute("stroke-opacity", "0");
          silkLineRefs.current[3]?.setAttribute("stroke-opacity", "0");
          if (nodeDotRefs.current[2]) nodeDotRefs.current[2].style.opacity = "0";
          if (nodeDotRefs.current[3]) nodeDotRefs.current[3].style.opacity = "0";
        }
      } else {
        clearWebVisuals();
      }

      rafId = window.requestAnimationFrame(tick);
    };

    const handleVisibilityChange = () => {
      pageHidden = document.hidden;
      applyVisibility();
      if (pageHidden) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
      } else if (!rafId) {
        lastFrameTime = performance.now();
        rafId = window.requestAnimationFrame(tick);
      }
    };

    window.addEventListener("mousemove", handlePointerMove, { passive: true });
    window.addEventListener("mousedown", handleMouseDown, { passive: true });
    window.addEventListener("mouseout", handleWindowLeave, { passive: true });
    window.addEventListener("scroll", handleScroll, { passive: true, capture: true });
    document.addEventListener("visibilitychange", handleVisibilityChange);

    if (!pageHidden) {
      rafId = window.requestAnimationFrame(tick);
    }

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      setActiveCardDepth(null);
      window.removeEventListener("mousemove", handlePointerMove);
      window.removeEventListener("mousedown", handleMouseDown);
      window.removeEventListener("mouseout", handleWindowLeave);
      window.removeEventListener("scroll", handleScroll, true);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [enabled]);

  if (!enabled) return null;

  return (
    <div
      data-testid="global-spider-cursor"
      className="pointer-events-none fixed inset-0 z-[70] overflow-hidden"
      aria-hidden="true"
    >
      {/* Pooled SVG Web & Silk Thread Overlay */}
      <svg className="h-full w-full">
        {/* Card boundary trace */}
        <rect
          ref={traceRectRef}
          x="0"
          y="0"
          width="0"
          height="0"
          rx="12"
          fill="none"
          stroke="#20C9E8"
          strokeWidth="1.15"
          strokeDasharray="6 4"
          style={{ opacity: 0 }}
        />

        {/* Heading silk underline */}
        <line
          ref={underlineRef}
          x1="0"
          y1="0"
          x2="0"
          y2="0"
          stroke="#20C9E8"
          strokeWidth="1.1"
          strokeOpacity="0"
          strokeLinecap="round"
        />

        {/* Icon orbital ring */}
        <circle
          ref={iconRingRef}
          cx="0"
          cy="0"
          r="14"
          fill="none"
          stroke="#20C9E8"
          strokeWidth="1"
          strokeDasharray="3 3"
          style={{ opacity: 0 }}
        />

        {/* Button arrival wave ring */}
        <circle
          ref={buttonRingRef}
          cx="0"
          cy="0"
          r="10"
          fill="none"
          stroke="#20C9E8"
          strokeWidth="1.1"
          style={{ opacity: 0 }}
        />

        {/* Pooled interactive silk threads */}
        {[0, 1, 2, 3].map((idx) => (
          <line
            key={`silk-${idx}`}
            ref={(el) => {
              silkLineRefs.current[idx] = el;
            }}
            x1="-120"
            y1="-120"
            x2="-120"
            y2="-120"
            stroke="#20C9E8"
            strokeWidth="1"
            strokeOpacity="0"
            strokeLinecap="round"
          />
        ))}

        {/* Pooled anchor nodes */}
        {[0, 1, 2, 3].map((idx) => (
          <circle
            key={`node-${idx}`}
            ref={(el) => {
              nodeDotRefs.current[idx] = el;
            }}
            cx="-120"
            cy="-120"
            r="1.9"
            fill="#67E8F9"
            style={{ opacity: 0 }}
          />
        ))}

        {/* Traveling silk signal pulse for buttons */}
        <circle
          ref={pulseDotRef}
          cx="-120"
          cy="-120"
          r="2.4"
          fill="#67E8F9"
          style={{ opacity: 0 }}
        />

        {/* Trailing silk tether */}
        <line
          ref={trailLineRef}
          x1="-120"
          y1="-120"
          x2="-120"
          y2="-120"
          stroke="#20C9E8"
          strokeWidth="1.05"
          strokeLinecap="round"
          style={{ opacity: 0 }}
        />
      </svg>

      {/* Precision Cyber-Spider Cursor */}
      <div
        ref={cursorRef}
        className="fixed left-0 top-0 will-change-transform"
        style={{
          width: "26px",
          height: "26px",
          opacity: 0,
          transform: "translate3d(-120px, -120px, 0)",
        }}
      >
        <svg viewBox="0 0 32 32" className="h-full w-full overflow-visible">
          <circle
            cx="16"
            cy="15"
            r="12"
            fill="rgba(32, 201, 232, 0.14)"
          />
          <circle
            cx="16"
            cy="16"
            r="2.3"
            fill="#20C9E8"
            stroke="#080E1B"
            strokeWidth="0.9"
          />
          <ellipse
            cx="16"
            cy="21.2"
            rx="3.1"
            ry="4"
            fill="#0A1426"
            stroke="#3478F6"
            strokeWidth="1.15"
          />
          <circle cx="16" cy="21" r="1.15" fill="#EF5365" />
          <g
            stroke="#20C9E8"
            strokeWidth="1.25"
            strokeLinecap="round"
            strokeLinejoin="round"
            fill="none"
          >
            <path d="M14 14.5 L9.5 11 L6.5 6.5" />
            <path d="M13.5 16 L8 15 L4.5 12" />
            <path d="M13.5 17.5 L8.5 19.5 L5.5 23.5" />
            <path d="M14 19 L10.5 23.5 L8.5 28" />
            <path d="M18 14.5 L22.5 11 L25.5 6.5" />
            <path d="M18.5 16 L24 15 L27.5 12" />
            <path d="M18.5 17.5 L23.5 19.5 L26.5 23.5" />
            <path d="M18 19 L21.5 23.5 L23.5 28" />
          </g>
        </svg>
      </div>
    </div>
  );
}
