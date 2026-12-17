import { useEffect, useRef } from "react";

interface FinalCtaWebCanvasProps {
  reducedMotion: boolean;
  pointerRef: React.RefObject<{ x: number; y: number; active: boolean }>;
}

interface WebNode {
  x: number;
  y: number;
  r: number;
  kind: "cyan" | "blue" | "red";
  phase: number;
  accent: boolean;
}

interface WebPulse {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  speed: number;
  offset: number;
  kind: "cyan" | "blue" | "red";
  size: number;
}

const VIEW_W = 900;
const VIEW_H = 420;
const CX = 450;
const CY = 210;
const RINGS = [95, 165, 240, 320];
const SPOKES = 12;
const Y_RATIO = 0.62;

export function FinalCtaWebCanvas({
  reducedMotion,
  pointerRef,
}: FinalCtaWebCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    // Precompute exact radial web geometry matching FinalCtaWebBackdrop
    const ringPolygons: Array<Array<{ x: number; y: number }>> = RINGS.map((radius) =>
      Array.from({ length: SPOKES }, (_, idx) => {
        const angle = (idx / SPOKES) * Math.PI * 2;
        return {
          x: CX + Math.cos(angle) * radius,
          y: CY + Math.sin(angle) * (radius * Y_RATIO),
        };
      }),
    );

    const spokesEnd: Array<{ x: number; y: number }> = Array.from(
      { length: SPOKES },
      (_, idx) => {
        const angle = (idx / SPOKES) * Math.PI * 2;
        return {
          x: CX + Math.cos(angle) * 360,
          y: CY + Math.sin(angle) * 225,
        };
      },
    );

    // Exact 6 signature accent nodes + subtle intersection nodes on the web
    const nodes: WebNode[] = [
      { x: 285, y: 210, r: 3.1, kind: "cyan", phase: 0.2, accent: true },
      { x: 615, y: 210, r: 3.1, kind: "cyan", phase: 1.4, accent: true },
      { x: 345, y: 118, r: 3.1, kind: "blue", phase: 2.3, accent: true },
      { x: 560, y: 302, r: 3.1, kind: "blue", phase: 3.1, accent: true },
      { x: 245, y: 286, r: 3.5, kind: "red", phase: 0.8, accent: true },
      { x: 645, y: 132, r: 3.5, kind: "red", phase: 2.9, accent: true },
    ];

    ringPolygons.forEach((poly, rIdx) => {
      if (rIdx === 0 || rIdx === 3) return;
      poly.forEach((pt, sIdx) => {
        if ((rIdx + sIdx) % 3 === 0) {
          nodes.push({
            x: pt.x,
            y: pt.y,
            r: 1.9,
            kind: sIdx % 2 === 0 ? "cyan" : "blue",
            phase: rIdx * 1.1 + sIdx * 0.45,
            accent: false,
          });
        }
      });
    });

    // Continuous pulses & small data particles along selected spokes & ring threads
    const pulses: WebPulse[] = [];
    spokesEnd.forEach((end, sIdx) => {
      if (sIdx % 2 === 0) {
        const isThreat = sIdx === 4 || sIdx === 10;
        pulses.push({
          x1: end.x,
          y1: end.y,
          x2: CX,
          y2: CY,
          speed: 0.14 + (sIdx % 3) * 0.04,
          offset: (sIdx * 0.19) % 1,
          kind: isThreat ? "red" : sIdx % 4 === 0 ? "cyan" : "blue",
          size: 1.7,
        });
      }
      // Subtle small data particle traveling outward/inward along selected threads
      if (sIdx % 3 === 1) {
        pulses.push({
          x1: CX,
          y1: CY,
          x2: end.x,
          y2: end.y,
          speed: 0.11 + (sIdx % 2) * 0.03,
          offset: (sIdx * 0.27) % 1,
          kind: "cyan",
          size: 1.25,
        });
      }
    });

    ringPolygons.forEach((poly, rIdx) => {
      if (rIdx === 1 || rIdx === 2) {
        for (let sIdx = 0; sIdx < SPOKES; sIdx += 3) {
          const a = poly[sIdx];
          const b = poly[(sIdx + 1) % SPOKES];
          pulses.push({
            x1: a.x,
            y1: a.y,
            x2: b.x,
            y2: b.y,
            speed: 0.24 + rIdx * 0.04,
            offset: (sIdx * 0.21 + rIdx * 0.35) % 1,
            kind: rIdx === 2 && sIdx === 6 ? "red" : "blue",
            size: 1.5,
          });
        }
      }
    });

    let width = 0;
    let height = 0;
    let dpr = 1;
    let rafId = 0;
    let inView = true;
    let smoothPx = 0.5;
    let smoothPy = 0.5;
    let smoothActive = 0;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    const io = new IntersectionObserver(
      (entries) => {
        inView = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0.02 },
    );
    io.observe(canvas);

    const startTime = performance.now();

    const draw = (now: number) => {
      if ((document.hidden || !inView) && !reducedMotion) {
        rafId = window.requestAnimationFrame(draw);
        return;
      }

      const t = reducedMotion ? 0 : (now - startTime) / 1000;
      const pointer = pointerRef.current;
      const targetActive = pointer?.active && !reducedMotion ? 1 : 0;

      if (pointer?.active && !reducedMotion) {
        smoothPx += (pointer.x - smoothPx) * 0.08;
        smoothPy += (pointer.y - smoothPy) * 0.08;
      }
      smoothActive += (targetActive - smoothActive) * 0.07;

      // Emulate SVG preserveAspectRatio="xMidYMid slice"
      const scale = Math.max(width / VIEW_W, height / VIEW_H);
      const parallaxX = (smoothPx - 0.5) * -14 * smoothActive;
      const parallaxY = (smoothPy - 0.5) * -10 * smoothActive;
      const offsetX = width * 0.5 - CX * scale + parallaxX;
      const offsetY = height * 0.5 - CY * scale + parallaxY;

      const pointerViewX = (smoothPx * width - offsetX) / scale;
      const pointerViewY = (smoothPy * height - offsetY) / scale;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      ctx.save();
      ctx.translate(offsetX, offsetY);
      ctx.scale(scale, scale);

      // Radial background glow (matching #ctaWebFade + subtle threat ambient)
      const bgGrad = ctx.createRadialGradient(CX, CY, 0, CX, CY, 280);
      bgGrad.addColorStop(0, "rgba(32, 201, 232, 0.14)");
      bgGrad.addColorStop(0.55, "rgba(52, 120, 246, 0.065)");
      bgGrad.addColorStop(1, "rgba(8, 14, 27, 0)");
      ctx.fillStyle = bgGrad;
      ctx.beginPath();
      ctx.arc(CX, CY, 280, 0, Math.PI * 2);
      ctx.fill();

      // Radial energy wave expanding from center
      const waveRadius = reducedMotion ? -100 : (t * 78) % 390;

      // Draw concentric web rings with radial wave & mouse proximity illumination
      ringPolygons.forEach((poly, rIdx) => {
        const ringRadius = RINGS[rIdx];
        const waveBoost =
          waveRadius > 0
            ? Math.max(0, 1 - Math.abs(waveRadius - ringRadius) / 48) * 0.14
            : 0;

        for (let sIdx = 0; sIdx < SPOKES; sIdx++) {
          const a = poly[sIdx];
          const b = poly[(sIdx + 1) % SPOKES];
          const mx = (a.x + b.x) * 0.5;
          const my = (a.y + b.y) * 0.5;
          const dist = Math.hypot(mx - pointerViewX, my - pointerViewY);
          const prox = smoothActive * Math.max(0, 1 - dist / 145);

          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.strokeStyle =
            prox > 0.25
              ? `rgba(103, 232, 249, ${0.14 + waveBoost + prox * 0.38})`
              : `rgba(32, 201, 232, ${0.11 + waveBoost + prox * 0.35})`;
          ctx.lineWidth = 0.9 + prox * 0.6;
          ctx.stroke();
        }
      });

      // Draw radial web threads
      spokesEnd.forEach((end) => {
        const mx = (CX + end.x) * 0.5;
        const my = (CY + end.y) * 0.5;
        const dist = Math.hypot(mx - pointerViewX, my - pointerViewY);
        const prox = smoothActive * Math.max(0, 1 - dist / 180);

        ctx.beginPath();
        ctx.moveTo(CX, CY);
        ctx.lineTo(end.x, end.y);
        ctx.strokeStyle =
          prox > 0.25
            ? `rgba(103, 232, 249, ${0.13 + prox * 0.34})`
            : `rgba(52, 120, 246, ${0.12 + prox * 0.28})`;
        ctx.lineWidth = 0.9 + prox * 0.5;
        ctx.stroke();
      });

      // Draw subtle expanding radial wave ring
      if (!reducedMotion && waveRadius > 10) {
        const waveAlpha = Math.max(0, 1 - waveRadius / 390) * 0.14;
        ctx.beginPath();
        ctx.ellipse(CX, CY, waveRadius, waveRadius * Y_RATIO, 0, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(32, 201, 232, ${waveAlpha})`;
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }

      // Draw traveling pulses & small data particles
      if (!reducedMotion) {
        pulses.forEach((pulse) => {
          const p = (t * pulse.speed + pulse.offset) % 1;
          const px = pulse.x1 + (pulse.x2 - pulse.x1) * p;
          const py = pulse.y1 + (pulse.y2 - pulse.y1) * p;
          const alpha = Math.sin(p * Math.PI) * 0.72;

          ctx.beginPath();
          ctx.arc(px, py, pulse.size, 0, Math.PI * 2);
          ctx.fillStyle =
            pulse.kind === "red"
              ? `rgba(239, 83, 101, ${alpha})`
              : pulse.kind === "blue"
                ? `rgba(52, 120, 246, ${alpha})`
                : `rgba(32, 201, 232, ${alpha})`;
          ctx.fill();
        });
      }

      // Draw glowing network nodes + occasional restrained red threat pulses
      nodes.forEach((node) => {
        const dist = Math.hypot(node.x - pointerViewX, node.y - pointerViewY);
        const prox = smoothActive * Math.max(0, 1 - dist / 140);
        const breathe = reducedMotion ? 1 : 0.9 + Math.sin(t * 2.1 + node.phase) * 0.18;
        const r = node.r * breathe + prox * 1.4;

        // Occasional restrained red threat pulse ring
        if (node.kind === "red" && !reducedMotion) {
          const threatCycle = ((t * 0.38 + node.phase) % 2.4) / 2.4;
          if (threatCycle < 0.65) {
            const p = threatCycle / 0.65;
            const ringR = r + p * 14;
            const ringAlpha = (1 - p) * 0.35;
            ctx.beginPath();
            ctx.arc(node.x, node.y, ringR, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(239, 83, 101, ${ringAlpha})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }

        // Soft glow halo
        const haloR = r * (3.2 + prox * 1.5);
        const halo = ctx.createRadialGradient(node.x, node.y, 0, node.x, node.y, haloR);
        if (node.kind === "red") {
          halo.addColorStop(0, `rgba(239, 83, 101, ${0.42 + prox * 0.3})`);
          halo.addColorStop(1, "rgba(239, 83, 101, 0)");
        } else if (node.kind === "blue") {
          halo.addColorStop(0, `rgba(52, 120, 246, ${0.38 + prox * 0.35})`);
          halo.addColorStop(1, "rgba(52, 120, 246, 0)");
        } else {
          halo.addColorStop(0, `rgba(32, 201, 232, ${0.42 + prox * 0.38})`);
          halo.addColorStop(1, "rgba(32, 201, 232, 0)");
        }
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(node.x, node.y, haloR, 0, Math.PI * 2);
        ctx.fill();

        // Core node dot
        ctx.beginPath();
        ctx.arc(node.x, node.y, r, 0, Math.PI * 2);
        ctx.fillStyle =
          node.kind === "red"
            ? "#EF5365"
            : prox > 0.4
              ? "#cffafe"
              : node.kind === "blue"
                ? "#3478F6"
                : "#20C9E8";
        ctx.globalAlpha = node.accent ? 0.8 + prox * 0.2 : 0.45 + prox * 0.45;
        ctx.fill();
        ctx.globalAlpha = 1;
      });

      ctx.restore();

      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(draw);
      }
    };

    if (reducedMotion) {
      draw(performance.now());
    } else {
      rafId = window.requestAnimationFrame(draw);
    }

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      ro.disconnect();
      io.disconnect();
    };
  }, [reducedMotion, pointerRef]);

  return (
    <canvas
      ref={canvasRef}
      className="pointer-events-none absolute inset-0 -z-10 h-full w-full opacity-75"
      aria-hidden="true"
    />
  );
}
