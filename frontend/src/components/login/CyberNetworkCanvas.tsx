import { useEffect, useRef } from "react";

interface NetworkNode {
  bx: number;
  by: number;
  x: number;
  y: number;
  radius: number;
  phase: number;
  speed: number;
  driftX: number;
  driftY: number;
  kind: "cyan" | "blue" | "threat";
}

interface NetworkEdge {
  a: number;
  b: number;
  baseAlpha: number;
  hasPulse: boolean;
  pulseOffset: number;
  pulseSpeed: number;
  isThreat: boolean;
}

interface CyberNetworkCanvasProps {
  reducedMotion?: boolean;
  pointerRef: React.RefObject<{ x: number; y: number; active: boolean }>;
}

export function CyberNetworkCanvas({
  reducedMotion = false,
  pointerRef,
}: CyberNetworkCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    // Deterministic, balanced network layout across the canvas
    const nodeSeeds: Array<[number, number, "cyan" | "blue" | "threat"]> = [
      [0.14, 0.16, "cyan"],
      [0.34, 0.12, "blue"],
      [0.58, 0.15, "cyan"],
      [0.82, 0.18, "blue"],
      [0.22, 0.34, "blue"],
      [0.44, 0.31, "cyan"],
      [0.68, 0.29, "threat"],
      [0.88, 0.38, "cyan"],
      [0.11, 0.54, "threat"],
      [0.31, 0.52, "cyan"],
      [0.52, 0.49, "cyan"],
      [0.74, 0.53, "blue"],
      [0.21, 0.72, "blue"],
      [0.42, 0.70, "cyan"],
      [0.63, 0.74, "threat"],
      [0.85, 0.71, "blue"],
      [0.15, 0.88, "cyan"],
      [0.37, 0.89, "blue"],
      [0.58, 0.88, "cyan"],
      [0.79, 0.89, "cyan"],
      [0.48, 0.20, "blue"],
      [0.26, 0.44, "cyan"],
      [0.64, 0.41, "blue"],
      [0.78, 0.62, "cyan"],
      [0.34, 0.62, "blue"],
    ];

    const nodes: NetworkNode[] = nodeSeeds.map(([bx, by, kind], i) => ({
      bx,
      by,
      x: 0,
      y: 0,
      radius: kind === "threat" ? 3.4 : i % 3 === 0 ? 3.0 : 2.3,
      phase: i * 0.67,
      speed: 0.7 + (i % 5) * 0.16,
      driftX: 8 + (i % 4) * 3,
      driftY: 6 + ((i + 2) % 4) * 3,
      kind,
    }));

    const edges: NetworkEdge[] = [];
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[i].bx - nodes[j].bx;
        const dy = nodes[i].by - nodes[j].by;
        const d = Math.hypot(dx, dy);
        if (d < 0.27) {
          const isThreat = nodes[i].kind === "threat" || nodes[j].kind === "threat";
          edges.push({
            a: i,
            b: j,
            baseAlpha: 0.12 + (1 - d / 0.27) * 0.14,
            hasPulse: (i + j) % 3 === 0,
            pulseOffset: ((i * 7 + j * 13) % 100) / 100,
            pulseSpeed: 0.16 + ((i + j) % 4) * 0.045,
            isThreat,
          });
        }
      }
    }

    let width = 0;
    let height = 0;
    let dpr = 1;
    let rafId = 0;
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

    const startTime = performance.now();

    const draw = (now: number) => {
      if (document.hidden && !reducedMotion) {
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

      const parallaxX = (smoothPx - 0.5) * -18 * smoothActive;
      const parallaxY = (smoothPy - 0.5) * -14 * smoothActive;
      const pointerWorldX = smoothPx * width;
      const pointerWorldY = smoothPy * height;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      // Update node positions
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const ox = reducedMotion ? 0 : Math.sin(t * n.speed + n.phase) * n.driftX;
        const oy = reducedMotion ? 0 : Math.cos(t * n.speed * 0.85 + n.phase) * n.driftY;
        const depthFactor = 0.6 + (i % 3) * 0.28;
        n.x = n.bx * width + ox + parallaxX * depthFactor;
        n.y = n.by * height + oy + parallaxY * depthFactor;
      }

      // Draw edges & proximity illumination
      for (let i = 0; i < edges.length; i++) {
        const edge = edges[i];
        const na = nodes[edge.a];
        const nb = nodes[edge.b];

        const mx = (na.x + nb.x) * 0.5;
        const my = (na.y + nb.y) * 0.5;
        const dist = Math.hypot(mx - pointerWorldX, my - pointerWorldY);
        const prox = smoothActive * Math.max(0, 1 - dist / 210);

        const shimmer = reducedMotion
          ? 0
          : Math.sin(t * 1.4 + edge.pulseOffset * 6.28) * 0.04;
        const alpha = Math.min(0.8, edge.baseAlpha + shimmer + prox * 0.42);

        ctx.beginPath();
        ctx.moveTo(na.x, na.y);
        ctx.lineTo(nb.x, nb.y);
        if (edge.isThreat) {
          ctx.strokeStyle = `rgba(239, 83, 101, ${alpha * 0.85})`;
        } else if (prox > 0.25) {
          ctx.strokeStyle = `rgba(103, 232, 249, ${alpha})`;
        } else {
          ctx.strokeStyle = `rgba(32, 201, 232, ${alpha})`;
        }
        ctx.lineWidth = 1 + prox * 0.8;
        ctx.stroke();

        // Travelling data pulse along selected connections
        if (edge.hasPulse && !reducedMotion) {
          const p = (t * edge.pulseSpeed + edge.pulseOffset) % 1;
          const px = na.x + (nb.x - na.x) * p;
          const py = na.y + (nb.y - na.y) * p;
          const pAlpha = Math.sin(p * Math.PI) * 0.9;

          ctx.beginPath();
          ctx.arc(px, py, edge.isThreat ? 2.1 : 1.8, 0, Math.PI * 2);
          ctx.fillStyle = edge.isThreat
            ? `rgba(239, 83, 101, ${pAlpha})`
            : `rgba(32, 201, 232, ${pAlpha})`;
          ctx.fill();
        }
      }

      // Draw nodes with gentle pulse, subtle red threat pulse rings & proximity glow
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const dist = Math.hypot(n.x - pointerWorldX, n.y - pointerWorldY);
        const prox = smoothActive * Math.max(0, 1 - dist / 190);
        const pulse = reducedMotion ? 1 : 0.9 + Math.sin(t * 2.2 + n.phase) * 0.14;
        const r = n.radius * pulse + prox * 1.8;

        // Occasional restrained red threat pulse ring
        if (n.kind === "threat" && !reducedMotion) {
          const threatCycle = ((t * 0.36 + n.phase) % 2.5) / 2.5;
          if (threatCycle < 0.6) {
            const tp = threatCycle / 0.6;
            const ringR = r + tp * 14;
            const ringAlpha = (1 - tp) * 0.38;
            ctx.beginPath();
            ctx.arc(n.x, n.y, ringR, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(239, 83, 101, ${ringAlpha})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }

        // Soft halo
        const haloRadius = r * (3.0 + prox * 1.6);
        const grad = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, haloRadius);
        if (n.kind === "threat") {
          grad.addColorStop(0, `rgba(239, 83, 101, ${0.44 + prox * 0.3})`);
          grad.addColorStop(1, "rgba(239, 83, 101, 0)");
        } else if (n.kind === "blue") {
          grad.addColorStop(0, `rgba(52, 120, 246, ${0.38 + prox * 0.35})`);
          grad.addColorStop(1, "rgba(52, 120, 246, 0)");
        } else {
          grad.addColorStop(0, `rgba(32, 201, 232, ${0.4 + prox * 0.38})`);
          grad.addColorStop(1, "rgba(32, 201, 232, 0)");
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, haloRadius, 0, Math.PI * 2);
        ctx.fillStyle = grad;
        ctx.fill();

        // Core node
        ctx.beginPath();
        ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
        ctx.fillStyle =
          n.kind === "threat"
            ? "#EF5365"
            : prox > 0.4
              ? "#cffafe"
              : n.kind === "blue"
                ? "#3478F6"
                : "#20C9E8";
        ctx.fill();
      }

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
    };
  }, [reducedMotion, pointerRef]);

  return (
    <canvas
      ref={canvasRef}
      className="pointer-events-none h-full w-full"
      aria-hidden="true"
    />
  );
}
