import { useEffect, useRef, useState } from "react";

const INTERACTIVE_SELECTOR =
  'a, button, [role="button"], [role="tab"], summary, label[for], tr.cursor-pointer, .soc-card-interactive, input[type="checkbox"], input[type="radio"], input[type="submit"]';
const TEXT_INPUT_SELECTOR =
  'input:not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]), textarea, select, [contenteditable="true"], [contenteditable=""]';

export function SpiderCursor() {
  const [finePointer, setFinePointer] = useState<boolean>(() => {
    if (typeof window === "undefined" || !window.matchMedia) return false;
    return window.matchMedia("(pointer: fine) and (hover: hover)").matches;
  });
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    if (typeof window === "undefined" || !window.matchMedia) return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  });

  const cursorRef = useRef<HTMLDivElement>(null);
  const threadLineRef = useRef<SVGLineElement>(null);
  const glowRingRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const pointerMq = window.matchMedia("(pointer: fine) and (hover: hover)");
    const motionMq = window.matchMedia("(prefers-reduced-motion: reduce)");

    const updatePointer = () => setFinePointer(pointerMq.matches);
    const updateMotion = () => setReducedMotion(motionMq.matches);

    updatePointer();
    updateMotion();
    pointerMq.addEventListener("change", updatePointer);
    motionMq.addEventListener("change", updateMotion);

    return () => {
      pointerMq.removeEventListener("change", updatePointer);
      motionMq.removeEventListener("change", updateMotion);
    };
  }, []);

  const enabled = finePointer && !reducedMotion;

  useEffect(() => {
    const root = document.documentElement;
    if (enabled) {
      root.classList.add("tw-spider-cursor-enabled");
    } else {
      root.classList.remove("tw-spider-cursor-enabled");
    }
    return () => {
      root.classList.remove("tw-spider-cursor-enabled");
    };
  }, [enabled]);

  useEffect(() => {
    if (!enabled) return;

    let targetX = -100;
    let targetY = -100;
    let currX = -100;
    let currY = -100;
    let tailX = -100;
    let tailY = -100;
    let angleDeg = 0;
    let visible = false;
    let overInput = false;
    let overInteractive = false;
    let rafId = 0;

    const applyVisibility = () => {
      const el = cursorRef.current;
      const line = threadLineRef.current;
      const show = visible && !overInput;
      if (el) {
        el.style.opacity = show ? "1" : "0";
      }
      if (line) {
        line.style.opacity = show ? "0.48" : "0";
      }
    };

    const handlePointerMove = (event: PointerEvent) => {
      if (event.pointerType === "touch") return;
      targetX = event.clientX;
      targetY = event.clientY;
      if (!visible) {
        currX = targetX;
        currY = targetY;
        tailX = targetX;
        tailY = targetY;
        visible = true;
      }

      const targetEl = event.target as HTMLElement | null;
      overInput = Boolean(targetEl?.closest(TEXT_INPUT_SELECTOR));
      overInteractive = !overInput && Boolean(targetEl?.closest(INTERACTIVE_SELECTOR));
      applyVisibility();
    };

    const handlePointerLeave = () => {
      visible = false;
      overInput = false;
      overInteractive = false;
      applyVisibility();
    };

    const tick = () => {
      if (!document.hidden) {
        const prevX = currX;
        const prevY = currY;
        currX += (targetX - currX) * 0.42;
        currY += (targetY - currY) * 0.42;
        tailX += (currX - tailX) * 0.14;
        tailY += (currY - tailY) * 0.14;

        const vx = currX - prevX;
        const vy = currY - prevY;
        const speed = Math.hypot(vx, vy);
        if (speed > 0.35) {
          const targetAngle = (Math.atan2(vy, vx) * 180) / Math.PI + 90;
          const diff = ((targetAngle - angleDeg + 540) % 360) - 180;
          angleDeg += diff * 0.2;
        }

        const el = cursorRef.current;
        if (el) {
          const scale = overInteractive ? 1.24 : 1;
          el.style.transform = `translate3d(${currX}px, ${currY}px, 0) translate(-50%, -50%) rotate(${angleDeg.toFixed(1)}deg) scale(${scale})`;
        }

        const ring = glowRingRef.current;
        if (ring) {
          ring.style.opacity = overInteractive ? "1" : "0.4";
          ring.style.transform = overInteractive ? "scale(1.18)" : "scale(0.92)";
        }

        const line = threadLineRef.current;
        if (line) {
          line.setAttribute("x1", tailX.toFixed(1));
          line.setAttribute("y1", tailY.toFixed(1));
          line.setAttribute("x2", currX.toFixed(1));
          line.setAttribute("y2", currY.toFixed(1));
        }
      }

      rafId = window.requestAnimationFrame(tick);
    };

    window.addEventListener("pointermove", handlePointerMove, { passive: true });
    document.addEventListener("mouseleave", handlePointerLeave);
    window.addEventListener("blur", handlePointerLeave);
    rafId = window.requestAnimationFrame(tick);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener("pointermove", handlePointerMove);
      document.removeEventListener("mouseleave", handlePointerLeave);
      window.removeEventListener("blur", handlePointerLeave);
    };
  }, [enabled]);

  if (!enabled) {
    return null;
  }

  return (
    <div
      data-testid="global-spider-cursor"
      className="pointer-events-none fixed inset-0 z-[70] overflow-hidden"
      aria-hidden="true"
    >
      {/* Subtle trailing silk web thread */}
      <svg className="h-full w-full">
        <line
          ref={threadLineRef}
          x1="-100"
          y1="-100"
          x2="-100"
          y2="-100"
          stroke="rgba(32, 201, 232, 0.55)"
          strokeWidth="1.2"
          strokeLinecap="round"
          style={{ opacity: 0, transition: "opacity 150ms ease" }}
        />
      </svg>

      {/* Cyber-spider cursor centered cleanly on pointer hotspot */}
      <div
        ref={cursorRef}
        data-testid="global-spider-cursor-head"
        className="fixed left-0 top-0 flex h-8 w-8 items-center justify-center will-change-transform"
        style={{ opacity: 0, transition: "opacity 150ms ease" }}
      >
        <div
          ref={glowRingRef}
          className="absolute inset-0 rounded-full bg-accent/20 blur-[5px] transition-[opacity,transform] duration-150"
        />
        <svg
          viewBox="0 0 28 28"
          fill="none"
          className="relative h-6 w-6 drop-shadow-[0_0_6px_rgba(32,201,232,0.55)]"
        >
          {/* Left legs */}
          <path
            d="M11.5 11L6.5 6.5L4.5 9.5M11 13L5.2 12L3.5 14.8M11 15L5.5 16.8L4.2 19.5M11.8 17L7.5 21.2L6.5 24"
            stroke="#3478F6"
            strokeWidth="1.25"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          {/* Right legs */}
          <path
            d="M16.5 11L21.5 6.5L23.5 9.5M17 13L22.8 12L24.5 14.8M17 15L22.5 16.8L23.8 19.5M16.2 17L20.5 21.2L21.5 24"
            stroke="#3478F6"
            strokeWidth="1.25"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          {/* Abdomen */}
          <ellipse
            cx="14"
            cy="17.5"
            rx="3.2"
            ry="4.2"
            fill="#080E1B"
            stroke="#20C9E8"
            strokeWidth="1.2"
          />
          {/* Cephalothorax */}
          <circle
            cx="14"
            cy="11.5"
            r="2.4"
            fill="#080E1B"
            stroke="#20C9E8"
            strokeWidth="1.2"
          />
          {/* Core node + subtle cyber eyes */}
          <circle cx="14" cy="17.5" r="1.1" fill="#20C9E8" />
          <circle cx="13.1" cy="10.2" r="0.65" fill="#EF5365" />
          <circle cx="14.9" cy="10.2" r="0.65" fill="#EF5365" />
        </svg>
      </div>
    </div>
  );
}
