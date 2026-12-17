import { Component, Suspense, useEffect, useRef, useState, type ReactNode } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Environment, Lightformer, useProgress } from "@react-three/drei";
import * as THREE from "three";

import { CyberWeb3D } from "./CyberWeb3D";
import { SpiderModel, type HeroPointerState } from "./SpiderModel";
import { SpiderWebFallback } from "./SpiderWebFallback";

interface WebGLErrorBoundaryProps {
  children: ReactNode;
  fallback: ReactNode;
}

class WebGLErrorBoundary extends Component<
  WebGLErrorBoundaryProps,
  { hasError: boolean }
> {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }
    return this.props.children;
  }
}

function detectWebGLSupport(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const canvas = document.createElement("canvas");
    const gl =
      canvas.getContext("webgl2", { failIfMajorPerformanceCaveat: false }) ||
      canvas.getContext("webgl", { failIfMajorPerformanceCaveat: false });
    return Boolean(gl);
  } catch {
    return false;
  }
}

function shouldPreferLightweightFallback(): boolean {
  if (typeof navigator === "undefined") return false;
  const conn = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection;
  if (conn?.saveData) return true;
  if (typeof navigator.hardwareConcurrency === "number" && navigator.hardwareConcurrency <= 2) {
    return true;
  }
  return false;
}

function CameraAndLightRig({
  pointerRef,
  reducedMotion,
}: {
  pointerRef: React.RefObject<HeroPointerState>;
  reducedMotion: boolean;
}) {
  const basePos = useRef(new THREE.Vector3(2.25, 1.55, 2.95));
  const lookAtTarget = useRef(new THREE.Vector3(-0.08, 0.04, 0));
  const rimLightRef = useRef<THREE.PointLight>(null);

  useFrame((state, delta) => {
    const dt = Math.min(delta, 0.05);
    if (reducedMotion) {
      state.camera.position.copy(basePos.current);
      state.camera.lookAt(lookAtTarget.current);
      return;
    }

    const pointer = pointerRef.current;
    const active = Boolean(pointer?.active);
    const px = active ? THREE.MathUtils.clamp(pointer?.x ?? 0, -1, 1) : 0;
    const py = active ? THREE.MathUtils.clamp(pointer?.y ?? 0, -1, 1) : 0;
    const t = state.clock.elapsedTime;

    const targetX = basePos.current.x + px * 0.24 + Math.sin(t * 0.35) * 0.055;
    const targetY = basePos.current.y + py * 0.12 + Math.cos(t * 0.3) * 0.035;
    const targetZ = basePos.current.z - py * 0.05;

    const camLambda = active ? 3.6 : 2.6;
    state.camera.position.x = THREE.MathUtils.damp(state.camera.position.x, targetX, camLambda, dt);
    state.camera.position.y = THREE.MathUtils.damp(state.camera.position.y, targetY, camLambda, dt);
    state.camera.position.z = THREE.MathUtils.damp(state.camera.position.z, targetZ, camLambda, dt);
    state.camera.lookAt(lookAtTarget.current);

    if (rimLightRef.current) {
      rimLightRef.current.position.x = THREE.MathUtils.damp(
        rimLightRef.current.position.x,
        2.4 + px * 0.9,
        4,
        dt,
      );
      rimLightRef.current.position.y = THREE.MathUtils.damp(
        rimLightRef.current.position.y,
        0.95 + py * 0.5,
        4,
        dt,
      );
    }
  });

  return (
    <pointLight
      ref={rimLightRef}
      position={[2.4, 0.95, -1.8]}
      intensity={16}
      distance={9}
      color="#3478f6"
    />
  );
}

function LoadingOverlay() {
  const { active, progress } = useProgress();
  if (!active && progress >= 100) return null;
  if (!active && progress === 0) return null;

  return (
    <div
      className="pointer-events-none absolute inset-0 flex items-center justify-center"
      aria-live="polite"
    >
      <div className="rounded-xl border border-accent/25 bg-[#080f1e]/85 px-4 py-2.5 text-xs text-ink-muted backdrop-blur-md">
        <span>Loading 3D threat mesh… </span>
        <span className="font-mono tabular-nums text-accent">
          {Math.round(progress)}%
        </span>
      </div>
    </div>
  );
}

export default function SpiderHeroScene({
  reducedMotion,
  pointerRef,
}: {
  reducedMotion: boolean;
  pointerRef?: React.RefObject<HeroPointerState>;
}) {
  const [webglAvailable, setWebglAvailable] = useState<boolean>(() =>
    detectWebGLSupport(),
  );
  const [lightweightMode, setLightweightMode] = useState<boolean>(() =>
    shouldPreferLightweightFallback(),
  );
  const fallbackPointerRef = useRef<HeroPointerState>({ x: 0, y: 0, active: false });
  const activePointerRef = pointerRef ?? fallbackPointerRef;

  useEffect(() => {
    setWebglAvailable(detectWebGLSupport());
  }, []);

  if (!webglAvailable || lightweightMode) {
    return (
      <div className="relative h-full w-full">
        <SpiderWebFallback
          reason={
            !webglAvailable
              ? "WebGL unavailable; displaying lightweight cyber-web visual"
              : "Low-power static cyber-web visual"
          }
        />
        {webglAvailable && (
          <button
            type="button"
            onClick={() => setLightweightMode(false)}
            className="absolute bottom-4 right-4 z-10 rounded-lg border border-line-strong bg-[#080f1e]/85 px-3 py-1.5 text-xs font-medium text-ink-muted backdrop-blur-sm transition-colors hover:border-accent hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            Enable 3D view
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="relative h-full w-full">
      <WebGLErrorBoundary
        fallback={
          <SpiderWebFallback reason="3D renderer unavailable; showing static cyber-web" />
        }
      >
        <Canvas
          shadows="percentage"
          dpr={[1, 1.75]}
          camera={{ position: [2.25, 1.55, 2.95], fov: 40, near: 0.1, far: 40 }}
          gl={{
            antialias: true,
            alpha: true,
            powerPreference: "high-performance",
          }}
          onCreated={({ gl }) => {
            gl.domElement.addEventListener("webglcontextlost", (e) => {
              e.preventDefault();
              setWebglAvailable(false);
            });
          }}
        >
          <fog attach="fog" args={["#040812", 4.5, 12.5]} />

          <ambientLight intensity={0.34} color="#94a3b8" />
          <directionalLight
            position={[3.5, 4.8, 2.8]}
            intensity={2.6}
            color="#e2e8f0"
            castShadow
            shadow-mapSize={[1024, 1024]}
          />
          <spotLight
            position={[-3.2, 2.8, -2.6]}
            intensity={32}
            distance={12}
            angle={0.75}
            penumbra={0.85}
            color="#20c9e8"
          />
          <pointLight
            position={[-1.9, 0.2, 2.1]}
            intensity={3.2}
            distance={5}
            color="#ef5365"
          />

          <Suspense fallback={null}>
            <Environment resolution={256}>
              <Lightformer
                form="rect"
                intensity={2.6}
                color="#20c9e8"
                position={[-3, 3, -2]}
                scale={[6, 2, 1]}
                target={[0, 0, 0]}
              />
              <Lightformer
                form="rect"
                intensity={1.8}
                color="#3478f6"
                position={[3, 4, 3]}
                scale={[5, 2.5, 1]}
                target={[0, 0, 0]}
              />
              <Lightformer
                form="circle"
                intensity={1.2}
                color="#ef5365"
                position={[0, -2, 2]}
                scale={2.5}
              />
            </Environment>
            <CyberWeb3D
              reducedMotion={reducedMotion}
              pointerRef={activePointerRef}
            />
            <SpiderModel
              preset="cyber-obsidian"
              reducedMotion={reducedMotion}
              pointerRef={activePointerRef}
              position={[0, -0.02, 0]}
              rotation={[0.06, -0.58, 0]}
            />
          </Suspense>

          <CameraAndLightRig
            pointerRef={activePointerRef}
            reducedMotion={reducedMotion}
          />
        </Canvas>
        <LoadingOverlay />
      </WebGLErrorBoundary>
    </div>
  );
}
