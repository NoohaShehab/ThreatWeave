import { useEffect, useMemo, useRef } from "react";
import { useFrame } from "@react-three/fiber";
import * as THREE from "three";

import type { HeroPointerState } from "./SpiderModel";

interface CyberWeb3DProps {
  reducedMotion?: boolean;
  pointerRef?: React.RefObject<HeroPointerState>;
}

interface NodeDatum {
  position: THREE.Vector3;
  isThreat: boolean;
  baseScale: number;
  phase: number;
}

interface PulsePath {
  from: THREE.Vector3;
  to: THREE.Vector3;
  speed: number;
  offset: number;
  isThreat: boolean;
  isRing?: boolean;
}

const WEB_VERTEX_SHADER = /* glsl */ `
  varying vec3 vWorldPos;
  void main() {
    vec4 worldPosition = modelMatrix * vec4(position, 1.0);
    vWorldPos = worldPosition.xyz;
    gl_Position = projectionMatrix * viewMatrix * worldPosition;
  }
`;

const WEB_FRAGMENT_SHADER = /* glsl */ `
  uniform vec3 uBaseColor;
  uniform vec3 uHighlightColor;
  uniform float uBaseOpacity;
  uniform float uTime;
  uniform vec3 uPointerPos;
  uniform float uPointerStrength;
  uniform float uReducedMotion;
  varying vec3 vWorldPos;

  void main() {
    float dist = distance(vWorldPos.xz, uPointerPos.xz);
    float prox = (1.0 - smoothstep(0.0, 1.85, dist)) * uPointerStrength;
    float radialDist = length(vWorldPos.xz);
    float ripple = uReducedMotion > 0.5 ? 0.0 : sin(radialDist * 3.0 - uTime * 2.0) * 0.5 + 0.5;
    float edgeFade = 1.0 - smoothstep(3.2, 4.75, radialDist);

    vec3 color = mix(uBaseColor, uHighlightColor, clamp(prox * 0.88 + ripple * 0.12, 0.0, 1.0));
    float alpha = clamp((uBaseOpacity + prox * 0.52 + ripple * 0.06) * edgeFade, 0.0, 0.92);
    gl_FragColor = vec4(color, alpha);
  }
`;

export function CyberWeb3D({ reducedMotion = false, pointerRef }: CyberWeb3DProps) {
  const pulseMeshRef = useRef<THREE.InstancedMesh>(null);
  const ambientPointsRef = useRef<THREE.Points>(null);
  const normalMeshRef = useRef<THREE.InstancedMesh>(null);
  const threatMeshRef = useRef<THREE.InstancedMesh>(null);

  const {
    primaryWebGeo,
    secondaryWebGeo,
    normalNodes,
    threatNodes,
    pulsePaths,
    particlesGeo,
  } = useMemo(() => {
    const spokes = 12;
    const rings = 5;
    const maxRadius = 4.6;
    const yPlane = -0.36;

    const primaryPositions: number[] = [];
    const secondaryPositions: number[] = [];
    const nodes: NodeDatum[] = [];
    const paths: PulsePath[] = [];

    const ringPoints: THREE.Vector3[][] = [];

    for (let r = 1; r <= rings; r++) {
      const t = r / rings;
      const radius = 0.65 + t * (maxRadius - 0.65);
      const pts: THREE.Vector3[] = [];
      for (let s = 0; s < spokes; s++) {
        const angle = (s / spokes) * Math.PI * 2 + (r % 2 === 0 ? 0.04 : -0.02);
        const sag = -0.08 * Math.sin(t * Math.PI) + (s % 2 === 0 ? 0.03 : -0.02);
        const pt = new THREE.Vector3(
          Math.cos(angle) * radius,
          yPlane + sag,
          Math.sin(angle) * radius,
        );
        pts.push(pt);

        if (r >= 2) {
          const isThreat =
            (r === 3 && (s === 2 || s === 9)) ||
            (r === 4 && (s === 6 || s === 11));
          nodes.push({
            position: pt,
            isThreat,
            baseScale: isThreat ? 0.048 : r === 2 ? 0.038 : 0.031,
            phase: r * 1.1 + s * 0.55,
          });
        }
      }
      ringPoints.push(pts);
    }

    const center = new THREE.Vector3(0, yPlane + 0.02, 0);

    // Radial spokes + inward signal pulses
    for (let s = 0; s < spokes; s++) {
      const outerPt = ringPoints[rings - 1][s];
      primaryPositions.push(center.x, center.y, center.z, outerPt.x, outerPt.y, outerPt.z);

      paths.push({
        from: outerPt,
        to: center,
        speed: 0.16 + (s % 4) * 0.045,
        offset: (s * 0.23) % 1,
        isThreat: s === 2 || s === 6 || s === 9,
      });
    }

    // Concentric web threads, correlation diagonals, and selected ring pulses
    for (let r = 0; r < rings; r++) {
      const currentRing = ringPoints[r];
      for (let s = 0; s < spokes; s++) {
        const a = currentRing[s];
        const b = currentRing[(s + 1) % spokes];
        const targetArr = r >= 1 && r <= 3 ? primaryPositions : secondaryPositions;
        targetArr.push(a.x, a.y, a.z, b.x, b.y, b.z);

        if (r < rings - 1 && (s + r) % 3 === 0) {
          const diag = ringPoints[r + 1][(s + 2) % spokes];
          secondaryPositions.push(a.x, a.y, a.z, diag.x, diag.y, diag.z);
        }

        // Subtle pulses traversing selected ring connections
        if ((r === 1 || r === 2) && s % 4 === 0) {
          paths.push({
            from: a,
            to: b,
            speed: 0.26 + r * 0.04,
            offset: (s * 0.17 + r * 0.3) % 1,
            isThreat: r === 2 && s === 8,
            isRing: true,
          });
        }
      }
    }

    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute("position", new THREE.Float32BufferAttribute(primaryPositions, 3));

    const sGeo = new THREE.BufferGeometry();
    sGeo.setAttribute("position", new THREE.Float32BufferAttribute(secondaryPositions, 3));

    // Sparse ambient telemetry particles
    const dustCount = 72;
    const dustPos = new Float32Array(dustCount * 3);
    for (let i = 0; i < dustCount; i++) {
      const angle = (i / dustCount) * Math.PI * 2 * 3.7;
      const dist = 0.85 + ((i * 19) % 100) / 100 * 3.6;
      dustPos[i * 3] = Math.cos(angle) * dist;
      dustPos[i * 3 + 1] = -0.24 + ((i * 31) % 100) / 100 * 1.9;
      dustPos[i * 3 + 2] = Math.sin(angle) * dist;
    }
    const ptsGeo = new THREE.BufferGeometry();
    ptsGeo.setAttribute("position", new THREE.BufferAttribute(dustPos, 3));

    return {
      primaryWebGeo: pGeo,
      secondaryWebGeo: sGeo,
      normalNodes: nodes.filter((n) => !n.isThreat),
      threatNodes: nodes.filter((n) => n.isThreat),
      pulsePaths: paths,
      particlesGeo: ptsGeo,
    };
  }, []);

  const primaryLineMat = useMemo(
    () =>
      new THREE.ShaderMaterial({
        uniforms: {
          uBaseColor: { value: new THREE.Color("#20c9e8") },
          uHighlightColor: { value: new THREE.Color("#a5f3fc") },
          uBaseOpacity: { value: 0.3 },
          uTime: { value: 0 },
          uPointerPos: { value: new THREE.Vector3(0, -0.36, 0) },
          uPointerStrength: { value: 0 },
          uReducedMotion: { value: 0 },
        },
        vertexShader: WEB_VERTEX_SHADER,
        fragmentShader: WEB_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );

  const secondaryLineMat = useMemo(
    () =>
      new THREE.ShaderMaterial({
        uniforms: {
          uBaseColor: { value: new THREE.Color("#3478f6") },
          uHighlightColor: { value: new THREE.Color("#67e8f9") },
          uBaseOpacity: { value: 0.16 },
          uTime: { value: 0 },
          uPointerPos: { value: new THREE.Vector3(0, -0.36, 0) },
          uPointerStrength: { value: 0 },
          uReducedMotion: { value: 0 },
        },
        vertexShader: WEB_VERTEX_SHADER,
        fragmentShader: WEB_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
      }),
    [],
  );

  const normalNodeGeo = useMemo(() => new THREE.SphereGeometry(1, 10, 10), []);
  const normalNodeMat = useMemo(
    () =>
      new THREE.MeshBasicMaterial({
        color: "#ffffff",
        transparent: true,
        opacity: 0.9,
      }),
    [],
  );
  const threatNodeMat = useMemo(
    () =>
      new THREE.MeshBasicMaterial({
        color: "#ffffff",
        transparent: true,
        opacity: 0.95,
      }),
    [],
  );
  const pulseGeo = useMemo(() => new THREE.SphereGeometry(0.025, 8, 8), []);
  const pulseMat = useMemo(
    () =>
      new THREE.MeshBasicMaterial({
        color: "#ffffff",
        transparent: true,
        opacity: 0.92,
      }),
    [],
  );

  // Initialize instance matrices & colors
  useEffect(() => {
    const dummy = new THREE.Object3D();
    const cyan = new THREE.Color("#20c9e8");
    const blue = new THREE.Color("#3478f6");
    const red = new THREE.Color("#ef5365");

    if (normalMeshRef.current) {
      normalNodes.forEach((node, idx) => {
        dummy.position.copy(node.position);
        dummy.scale.setScalar(node.baseScale);
        dummy.updateMatrix();
        normalMeshRef.current?.setMatrixAt(idx, dummy.matrix);
        normalMeshRef.current?.setColorAt(idx, idx % 3 === 0 ? blue : cyan);
      });
      normalMeshRef.current.instanceMatrix.needsUpdate = true;
      if (normalMeshRef.current.instanceColor) {
        normalMeshRef.current.instanceColor.needsUpdate = true;
      }
    }
    if (threatMeshRef.current) {
      threatNodes.forEach((node, idx) => {
        dummy.position.copy(node.position);
        dummy.scale.setScalar(node.baseScale);
        dummy.updateMatrix();
        threatMeshRef.current?.setMatrixAt(idx, dummy.matrix);
        threatMeshRef.current?.setColorAt(idx, red);
      });
      threatMeshRef.current.instanceMatrix.needsUpdate = true;
      if (threatMeshRef.current.instanceColor) {
        threatMeshRef.current.instanceColor.needsUpdate = true;
      }
    }
  }, [normalNodes, threatNodes]);

  useEffect(() => {
    const mesh = pulseMeshRef.current;
    if (!mesh) return;
    const cyan = new THREE.Color("#20c9e8");
    const blue = new THREE.Color("#3478f6");
    const red = new THREE.Color("#ef5365");
    pulsePaths.forEach((path, idx) => {
      mesh.setColorAt(idx, path.isThreat ? red : idx % 2 === 0 ? cyan : blue);
    });
    if (mesh.instanceColor) mesh.instanceColor.needsUpdate = true;
  }, [pulsePaths]);

  useEffect(() => {
    return () => {
      primaryWebGeo.dispose();
      secondaryWebGeo.dispose();
      particlesGeo.dispose();
      primaryLineMat.dispose();
      secondaryLineMat.dispose();
      normalNodeGeo.dispose();
      normalNodeMat.dispose();
      threatNodeMat.dispose();
      pulseGeo.dispose();
      pulseMat.dispose();
    };
  }, [
    primaryWebGeo,
    secondaryWebGeo,
    particlesGeo,
    primaryLineMat,
    secondaryLineMat,
    normalNodeGeo,
    normalNodeMat,
    threatNodeMat,
    pulseGeo,
    pulseMat,
  ]);

  // Pre-allocated scratch objects for zero-GC useFrame loop
  const pulseDummy = useMemo(() => new THREE.Object3D(), []);
  const nodeDummy = useMemo(() => new THREE.Object3D(), []);
  const tempVec = useMemo(() => new THREE.Vector3(), []);
  const tempColor = useMemo(() => new THREE.Color(), []);
  const baseCyan = useMemo(() => new THREE.Color("#20c9e8"), []);
  const baseBlue = useMemo(() => new THREE.Color("#3478f6"), []);
  const brightCyan = useMemo(() => new THREE.Color("#cffafe"), []);
  const baseRed = useMemo(() => new THREE.Color("#ef5365"), []);
  const brightRed = useMemo(() => new THREE.Color("#fca5a5"), []);
  const raycaster = useMemo(() => new THREE.Raycaster(), []);
  const ndcPointer = useMemo(() => new THREE.Vector2(), []);
  const webPlane = useMemo(() => new THREE.Plane(new THREE.Vector3(0, 1, 0), 0.36), []);
  const hitPoint = useMemo(() => new THREE.Vector3(), []);
  const smoothedPointer = useMemo(() => new THREE.Vector3(0, -0.36, 0), []);
  const pointerStrengthRef = useRef(0);

  useFrame((state, delta) => {
    const dt = Math.min(delta, 0.05);
    const t = state.clock.elapsedTime;
    const pointer = pointerRef?.current;
    const pointerActive = Boolean(pointer?.active) && !reducedMotion;

    // Smoothly project pointer onto web plane for proximity glow
    if (pointerActive && pointer) {
      ndcPointer.set(pointer.x, pointer.y);
      raycaster.setFromCamera(ndcPointer, state.camera);
      if (raycaster.ray.intersectPlane(webPlane, hitPoint)) {
        smoothedPointer.x = THREE.MathUtils.damp(smoothedPointer.x, hitPoint.x, 7, dt);
        smoothedPointer.z = THREE.MathUtils.damp(smoothedPointer.z, hitPoint.z, 7, dt);
      }
    }
    pointerStrengthRef.current = THREE.MathUtils.damp(
      pointerStrengthRef.current,
      pointerActive ? 1 : 0,
      pointerActive ? 6 : 3.5,
      dt,
    );
    const pStrength = pointerStrengthRef.current;

    // Update shader uniforms (zero geometry rebuilds)
    primaryLineMat.uniforms.uTime.value = t;
    primaryLineMat.uniforms.uPointerPos.value.copy(smoothedPointer);
    primaryLineMat.uniforms.uPointerStrength.value = pStrength;
    primaryLineMat.uniforms.uReducedMotion.value = reducedMotion ? 1 : 0;

    secondaryLineMat.uniforms.uTime.value = t;
    secondaryLineMat.uniforms.uPointerPos.value.copy(smoothedPointer);
    secondaryLineMat.uniforms.uPointerStrength.value = pStrength;
    secondaryLineMat.uniforms.uReducedMotion.value = reducedMotion ? 1 : 0;

    // Animate cyan/blue nodes + mouse proximity brightening
    const normalMesh = normalMeshRef.current;
    if (normalMesh) {
      for (let idx = 0; idx < normalNodes.length; idx++) {
        const node = normalNodes[idx];
        const pulse = reducedMotion ? 1 : 0.92 + Math.sin(t * 2.1 + node.phase) * 0.14;
        let prox = 0;
        if (pStrength > 0.01) {
          const d = Math.hypot(
            node.position.x - smoothedPointer.x,
            node.position.z - smoothedPointer.z,
          );
          prox = Math.max(0, 1 - d / 1.7) * pStrength;
        }
        nodeDummy.position.copy(node.position);
        nodeDummy.scale.setScalar(node.baseScale * (pulse + prox * 0.72));
        nodeDummy.updateMatrix();
        normalMesh.setMatrixAt(idx, nodeDummy.matrix);

        tempColor.copy(idx % 3 === 0 ? baseBlue : baseCyan).lerp(brightCyan, prox * 0.85);
        normalMesh.setColorAt(idx, tempColor);
      }
      normalMesh.instanceMatrix.needsUpdate = true;
      if (normalMesh.instanceColor) normalMesh.instanceColor.needsUpdate = true;
    }

    // Animate red threat nodes
    const threatMesh = threatMeshRef.current;
    if (threatMesh) {
      for (let idx = 0; idx < threatNodes.length; idx++) {
        const node = threatNodes[idx];
        const pulse = reducedMotion ? 1 : 0.94 + Math.sin(t * 3.0 + node.phase) * 0.22;
        let prox = 0;
        if (pStrength > 0.01) {
          const d = Math.hypot(
            node.position.x - smoothedPointer.x,
            node.position.z - smoothedPointer.z,
          );
          prox = Math.max(0, 1 - d / 1.7) * pStrength;
        }
        nodeDummy.position.copy(node.position);
        nodeDummy.scale.setScalar(node.baseScale * (pulse + prox * 0.75));
        nodeDummy.updateMatrix();
        threatMesh.setMatrixAt(idx, nodeDummy.matrix);

        tempColor.copy(baseRed).lerp(brightRed, prox * 0.75);
        threatMesh.setColorAt(idx, tempColor);
      }
      threatMesh.instanceMatrix.needsUpdate = true;
      if (threatMesh.instanceColor) threatMesh.instanceColor.needsUpdate = true;
    }

    // Animate travelling light pulses along spokes & ring segments
    const pulses = pulseMeshRef.current;
    if (pulses) {
      for (let idx = 0; idx < pulsePaths.length; idx++) {
        const path = pulsePaths[idx];
        const progress = reducedMotion ? 0.45 : (t * path.speed + path.offset) % 1;
        tempVec.lerpVectors(path.from, path.to, progress);
        pulseDummy.position.copy(tempVec);
        const s = reducedMotion
          ? 0.8
          : (path.isRing ? 0.52 : 0.65) + Math.sin(progress * Math.PI) * 0.58;
        pulseDummy.scale.setScalar(s);
        pulseDummy.updateMatrix();
        pulses.setMatrixAt(idx, pulseDummy.matrix);
      }
      pulses.instanceMatrix.needsUpdate = true;
    }

    if (ambientPointsRef.current && !reducedMotion) {
      ambientPointsRef.current.rotation.y += dt * 0.018;
    }
  });

  return (
    <group>
      <lineSegments geometry={primaryWebGeo} material={primaryLineMat} />
      <lineSegments geometry={secondaryWebGeo} material={secondaryLineMat} />

      <instancedMesh
        ref={normalMeshRef}
        args={[normalNodeGeo, normalNodeMat, normalNodes.length]}
      />

      <instancedMesh
        ref={threatMeshRef}
        args={[normalNodeGeo, threatNodeMat, threatNodes.length]}
      />

      <instancedMesh
        ref={pulseMeshRef}
        args={[pulseGeo, pulseMat, pulsePaths.length]}
      />

      <points ref={ambientPointsRef} geometry={particlesGeo}>
        <pointsMaterial
          color="#38bdf8"
          size={0.024}
          transparent
          opacity={0.4}
          sizeAttenuation
        />
      </points>
    </group>
  );
}
