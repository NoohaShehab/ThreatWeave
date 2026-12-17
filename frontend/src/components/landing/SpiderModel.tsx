import { useEffect, useMemo, useRef } from "react";
import { useGLTF } from "@react-three/drei";
import { useFrame } from "@react-three/fiber";
import * as THREE from "three";

export type SpiderMaterialPreset = "cyber-obsidian" | "original-rim" | "armored-chitin";

export interface SpiderModelInfo {
  dimensions: [number, number, number];
  vertices: number;
  triangles: number;
  meshCount: number;
  materialName: string;
  hasBaseMap: boolean;
  hasNormalMap: boolean;
  hasRoughnessMap: boolean;
}

export interface HeroPointerState {
  x: number;
  y: number;
  active: boolean;
}

interface SpiderModelProps {
  preset?: SpiderMaterialPreset;
  reducedMotion?: boolean;
  pointerRef?: React.RefObject<HeroPointerState>;
  onInfo?: (info: SpiderModelInfo) => void;
  scale?: number;
  position?: [number, number, number];
  rotation?: [number, number, number];
}

const MODEL_URL = "/models/giant-forest-spider.glb";

export function SpiderModel({
  preset = "cyber-obsidian",
  reducedMotion = false,
  pointerRef,
  onInfo,
  scale = 1,
  position = [0, 0, 0],
  rotation = [0, 0, 0],
}: SpiderModelProps) {
  const gltf = useGLTF(MODEL_URL);
  const groupRef = useRef<THREE.Group>(null);
  const baseRotationRef = useRef(new THREE.Euler(...rotation));
  baseRotationRef.current.set(...rotation);
  const basePositionRef = useRef(new THREE.Vector3(...position));
  basePositionRef.current.set(...position);

  // Clone scene graph per mount and build tuned physical material preserving original maps.
  const { clonedScene, tunedMaterial, info } = useMemo(() => {
    const root = gltf.scene.clone(true);
    let sourceMat: THREE.MeshStandardMaterial | null = null;
    let vertices = 0;
    let triangles = 0;
    let meshCount = 0;

    root.traverse((child) => {
      if ((child as THREE.Mesh).isMesh) {
        const mesh = child as THREE.Mesh;
        meshCount += 1;
        mesh.castShadow = true;
        mesh.receiveShadow = true;
        const posAttr = mesh.geometry.attributes.position;
        if (posAttr) vertices += posAttr.count;
        const indexAttr = mesh.geometry.index;
        if (indexAttr) triangles += Math.floor(indexAttr.count / 3);
        if (!sourceMat && mesh.material instanceof THREE.MeshStandardMaterial) {
          sourceMat = mesh.material;
        }
      }
    });

    const box = new THREE.Box3().setFromObject(root);
    const size = new THREE.Vector3();
    const center = new THREE.Vector3();
    box.getSize(size);
    box.getCenter(center);

    // Center horizontally on X/Z and place bottom near Y=0 for predictable framing.
    root.position.set(-center.x, -box.min.y - size.y * 0.5, -center.z);

    const std = sourceMat as THREE.MeshStandardMaterial | null;
    const mat = new THREE.MeshPhysicalMaterial({
      name: `${std?.name ?? "spider"}_${preset}`,
      map: std?.map ?? null,
      normalMap: std?.normalMap ?? null,
      roughnessMap: std?.roughnessMap ?? null,
      metalnessMap: std?.metalnessMap ?? null,
      side: THREE.DoubleSide,
    });

    if (preset === "cyber-obsidian") {
      mat.color = new THREE.Color("#d0dae8");
      mat.metalness = 0.62;
      mat.roughness = 0.44;
      mat.normalScale = new THREE.Vector2(1.2, 1.2);
      mat.clearcoat = 0.45;
      mat.clearcoatRoughness = 0.24;
      mat.sheen = 0.42;
      mat.sheenRoughness = 0.52;
      mat.sheenColor = new THREE.Color("#20c9e8");
      mat.envMapIntensity = 1.55;
      mat.onBeforeCompile = (shader) => {
        shader.fragmentShader = shader.fragmentShader.replace(
          "#include <map_fragment>",
          `#include <map_fragment>
          float lum = dot(diffuseColor.rgb, vec3(0.299, 0.587, 0.114));
          vec3 obsidian = mix(vec3(0.055, 0.072, 0.098), vec3(0.30, 0.38, 0.48), smoothstep(0.04, 0.58, lum));
          diffuseColor.rgb = mix(diffuseColor.rgb, obsidian, 0.88);
          `,
        );
      };
      mat.customProgramCacheKey = () => "spider-cyber-obsidian-v1";
    } else if (preset === "armored-chitin") {
      mat.color = new THREE.Color("#2c3545");
      mat.metalness = 0.72;
      mat.roughness = 0.36;
      mat.normalScale = new THREE.Vector2(1.25, 1.25);
      mat.clearcoat = 0.6;
      mat.clearcoatRoughness = 0.2;
      mat.sheen = 0.35;
      mat.sheenRoughness = 0.45;
      mat.sheenColor = new THREE.Color("#38bdf8");
      mat.envMapIntensity = 1.65;
    } else {
      mat.color = new THREE.Color("#b8c2d1");
      mat.metalness = 0.25;
      mat.roughness = 0.65;
      mat.normalScale = new THREE.Vector2(1.0, 1.0);
      mat.clearcoat = 0.15;
      mat.clearcoatRoughness = 0.4;
      mat.envMapIntensity = 1.15;
    }

    root.traverse((child) => {
      if ((child as THREE.Mesh).isMesh) {
        (child as THREE.Mesh).material = mat;
      }
    });

    const modelInfo: SpiderModelInfo = {
      dimensions: [
        Number(size.x.toFixed(3)),
        Number(size.y.toFixed(3)),
        Number(size.z.toFixed(3)),
      ],
      vertices,
      triangles,
      meshCount,
      materialName: std?.name ?? "Unknown",
      hasBaseMap: Boolean(std?.map),
      hasNormalMap: Boolean(std?.normalMap),
      hasRoughnessMap: Boolean(std?.roughnessMap),
    };

    return { clonedScene: root, tunedMaterial: mat, info: modelInfo };
  }, [gltf.scene, preset]);

  useEffect(() => {
    onInfo?.(info);
  }, [info, onInfo]);

  useEffect(() => {
    return () => {
      tunedMaterial.dispose();
    };
  }, [tunedMaterial]);

  useFrame((state, delta) => {
    const group = groupRef.current;
    if (!group) return;

    const baseRot = baseRotationRef.current;
    const basePos = basePositionRef.current;

    if (reducedMotion) {
      group.position.copy(basePos);
      group.rotation.copy(baseRot);
      return;
    }

    const dt = Math.min(delta, 0.05);
    const t = state.clock.elapsedTime;

    // Preserved subtle whole-body hover/breathing idle motion (unrigged mesh)
    const floatY = Math.sin(t * 1.15) * 0.042;
    const swayZ = Math.sin(t * 0.7) * 0.018;
    const swayX = Math.cos(t * 0.85) * 0.014;

    const pointer = pointerRef?.current;
    const active = Boolean(pointer?.active);
    const px = active ? THREE.MathUtils.clamp(pointer?.x ?? 0, -1, 1) : 0;
    const py = active ? THREE.MathUtils.clamp(pointer?.y ?? 0, -1, 1) : 0;

    // Clamped, frame-rate-independent damped rotation and subtle depth parallax
    const targetRotY = baseRot.y + px * 0.34;
    const targetRotX = baseRot.x + swayX - py * 0.14;
    const targetRotZ = baseRot.z + swayZ - px * 0.04;

    const targetPosX = basePos.x + px * 0.12;
    const targetPosY = basePos.y + floatY + py * 0.045;
    const targetPosZ = basePos.z - Math.abs(px) * 0.04;

    const rotLambda = active ? 4.8 : 3.2;
    const posLambda = active ? 4.4 : 3.0;

    group.rotation.y = THREE.MathUtils.damp(group.rotation.y, targetRotY, rotLambda, dt);
    group.rotation.x = THREE.MathUtils.damp(group.rotation.x, targetRotX, rotLambda, dt);
    group.rotation.z = THREE.MathUtils.damp(group.rotation.z, targetRotZ, rotLambda, dt);

    group.position.x = THREE.MathUtils.damp(group.position.x, targetPosX, posLambda, dt);
    group.position.y = THREE.MathUtils.damp(group.position.y, targetPosY, posLambda, dt);
    group.position.z = THREE.MathUtils.damp(group.position.z, targetPosZ, posLambda, dt);
  });

  return (
    <group ref={groupRef} position={position} rotation={rotation} scale={scale}>
      <primitive object={clonedScene} />
    </group>
  );
}

useGLTF.preload(MODEL_URL);
