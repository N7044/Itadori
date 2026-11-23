/* ITADORI hero — interactive 3D botanical root network.
   Techniques adapted from ThreeUI components:
   - "Sylva Living World": recursive branch growth with angle jitter & tapering.
   - "Constellation Field": free particles linked by proximity lines.
   Original additions: scan pulses travelling the root paths, branch-tip
   "asset nodes", and a scroll-driven morph from root system (botanical green)
   to attack-surface network (vermilion). */

import * as THREE from 'three';

const LEAF = new THREE.Color('#7fa05c');
const LEAF_DIM = new THREE.Color('#42522f');
const VERMILION = new THREE.Color('#e2432e');
const IVORY = new THREE.Color('#f2ede1');

function buildRootSystem() {
  // Recursive branching: each branch is a polyline; children split off with
  // jittered angles, shrinking length/width — the knotweed rhizome.
  const segments = [];   // flat [x1,y1,z1, x2,y2,z2]
  const paths = [];      // full polylines for pulse travel
  const tips = [];       // branch endpoints -> asset nodes

  function grow(origin, dir, length, depth, path) {
    if (depth <= 0 || length < 0.15) {
      tips.push(path[path.length - 1].clone());
      paths.push(path);
      return;
    }
    const steps = 3 + Math.floor(Math.random() * 3);
    let p = origin.clone();
    let d = dir.clone();
    for (let i = 0; i < steps; i++) {
      const stepLen = (length / steps) * (0.75 + Math.random() * 0.5);
      // organic wander
      d.x += (Math.random() - 0.5) * 0.5;
      d.y += (Math.random() - 0.5) * 0.35;
      d.z += (Math.random() - 0.5) * 0.5;
      d.normalize();
      const np = p.clone().addScaledVector(d, stepLen);
      segments.push(p.x, p.y, p.z, np.x, np.y, np.z);
      path.push(np.clone());
      p = np;
    }
    const children = depth > 2 ? 2 + (Math.random() < 0.5 ? 1 : 0) : 1;
    for (let c = 0; c < children; c++) {
      const nd = d.clone();
      nd.x += (Math.random() - 0.5) * 1.4;
      nd.y += (Math.random() - 0.5) * 0.9 - 0.15; // bias downward = roots
      nd.z += (Math.random() - 0.5) * 1.4;
      nd.normalize();
      grow(p, nd, length * (0.62 + Math.random() * 0.18), depth - 1, path.slice());
    }
    if (depth <= 1) {
      tips.push(p.clone());
      paths.push(path);
    }
  }

  // Five taproots fanning out from beneath the surface line
  for (let i = 0; i < 5; i++) {
    const origin = new THREE.Vector3((i - 2) * 1.6, 2.2, (Math.random() - 0.5) * 2);
    const dir = new THREE.Vector3((Math.random() - 0.5) * 0.6, -1, (Math.random() - 0.5) * 0.6).normalize();
    grow(origin, dir, 2.6 + Math.random() * 1.4, 4, [origin.clone()]);
  }
  return { segments, paths, tips };
}

export function createRootScene(canvas) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x0b0d0a, 0.055);
  const camera = new THREE.PerspectiveCamera(55, 1, 0.1, 100);
  camera.position.set(0, 0.4, 11);

  const { segments, paths, tips } = buildRootSystem();

  // --- root lines (per-vertex colour, morphed on scroll) ---
  const rootGeo = new THREE.BufferGeometry();
  const posArr = new Float32Array(segments);
  const colArr = new Float32Array((segments.length / 3) * 3);
  rootGeo.setAttribute('position', new THREE.BufferAttribute(posArr, 3));
  rootGeo.setAttribute('color', new THREE.BufferAttribute(colArr, 3));
  const rootMat = new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.85 });
  const roots = new THREE.LineSegments(rootGeo, rootMat);
  scene.add(roots);

  // --- asset nodes at branch tips (the "attack surface") ---
  const nodeGeo = new THREE.BufferGeometry();
  const nodePos = new Float32Array(tips.length * 3);
  tips.forEach((t, i) => { nodePos.set([t.x, t.y, t.z], i * 3); });
  nodeGeo.setAttribute('position', new THREE.BufferAttribute(nodePos, 3));
  const nodeMat = new THREE.PointsMaterial({ color: IVORY, size: 0.09, transparent: true, opacity: 0.0, sizeAttenuation: true });
  const nodes = new THREE.Points(nodeGeo, nodeMat);
  scene.add(nodes);

  // links between close tips — Constellation Field proximity rule
  const linkSegs = [];
  for (let i = 0; i < tips.length; i++) {
    for (let j = i + 1; j < tips.length; j++) {
      if (tips[i].distanceTo(tips[j]) < 1.15 && linkSegs.length < 360) {
        linkSegs.push(tips[i].x, tips[i].y, tips[i].z, tips[j].x, tips[j].y, tips[j].z);
      }
    }
  }
  const linkGeo = new THREE.BufferGeometry();
  linkGeo.setAttribute('position', new THREE.BufferAttribute(new Float32Array(linkSegs), 3));
  const linkMat = new THREE.LineBasicMaterial({ color: VERMILION, transparent: true, opacity: 0.0 });
  const links = new THREE.LineSegments(linkGeo, linkMat);
  scene.add(links);

  // --- ambient particles (Constellation Field drift) ---
  const P = 420;
  const pGeo = new THREE.BufferGeometry();
  const pPos = new Float32Array(P * 3);
  const pSeed = new Float32Array(P);
  for (let i = 0; i < P; i++) {
    pPos.set([(Math.random() - 0.5) * 22, (Math.random() - 0.5) * 12, (Math.random() - 0.5) * 14], i * 3);
    pSeed[i] = Math.random() * Math.PI * 2;
  }
  pGeo.setAttribute('position', new THREE.BufferAttribute(pPos, 3));
  const pMat = new THREE.PointsMaterial({ color: 0x9aa78a, size: 0.035, transparent: true, opacity: 0.55 });
  const particles = new THREE.Points(pGeo, pMat);
  scene.add(particles);

  // --- scan pulses travelling down the root paths ---
  const PULSES = 26;
  const pulseGeo = new THREE.BufferGeometry();
  const pulsePos = new Float32Array(PULSES * 3);
  pulseGeo.setAttribute('position', new THREE.BufferAttribute(pulsePos, 3));
  const pulseMat = new THREE.PointsMaterial({ color: VERMILION, size: 0.16, transparent: true, opacity: 0.95 });
  const pulses = new THREE.Points(pulseGeo, pulseMat);
  scene.add(pulses);
  const pulseState = Array.from({ length: PULSES }, () => ({
    path: paths[Math.floor(Math.random() * paths.length)],
    t: Math.random(),
    speed: 0.0018 + Math.random() * 0.003,
  }));

  // interactivity + scroll morph state
  const state = { morph: 0, mx: 0, my: 0, reduced: window.matchMedia('(prefers-reduced-motion: reduce)').matches };

  function lerpRootColors(m) {
    const c = new THREE.Color();
    for (let i = 0; i < colArr.length; i += 3) {
      // deeper (lower y) vertices go crimson first, like infection spreading up
      const y = posArr[i + 1];
      const depthT = THREE.MathUtils.clamp((2.2 - y) / 7, 0, 1);
      const local = THREE.MathUtils.clamp(m * 1.4 - depthT * 0.4, 0, 1);
      c.copy(LEAF_DIM).lerp(LEAF, depthT).lerp(VERMILION, local * 0.85);
      colArr[i] = c.r; colArr[i + 1] = c.g; colArr[i + 2] = c.b;
    }
    rootGeo.attributes.color.needsUpdate = true;
    nodeMat.opacity = m * 0.95;
    linkMat.opacity = m * 0.35;
  }
  lerpRootColors(0);

  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
  }
  resize();
  window.addEventListener('resize', resize);

  window.addEventListener('pointermove', (e) => {
    state.mx = (e.clientX / window.innerWidth) * 2 - 1;
    state.my = (e.clientY / window.innerHeight) * 2 - 1;
  });

  let raf = 0;
  const clock = new THREE.Clock();
  function tick() {
    raf = requestAnimationFrame(tick);
    if (canvas.clientWidth === 0) return; // hidden — skip draw
    const t = clock.getElapsedTime();

    // particle drift
    const pp = pGeo.attributes.position.array;
    for (let i = 0; i < P; i++) {
      pp[i * 3 + 1] += Math.sin(t * 0.4 + pSeed[i]) * 0.0012;
      pp[i * 3] += Math.cos(t * 0.3 + pSeed[i]) * 0.0009;
    }
    pGeo.attributes.position.needsUpdate = true;

    // pulses
    const xp = pulseGeo.attributes.position.array;
    pulseState.forEach((s, i) => {
      s.t += s.speed;
      if (s.t >= 1) {
        s.t = 0;
        s.path = paths[Math.floor(Math.random() * paths.length)];
      }
      const idx = Math.min(s.path.length - 1, Math.floor(s.t * s.path.length));
      const p = s.path[idx];
      xp[i * 3] = p.x; xp[i * 3 + 1] = p.y; xp[i * 3 + 2] = p.z;
    });
    pulseGeo.attributes.position.needsUpdate = true;

    // cursor parallax + gentle sway; camera pushes into the network on scroll
    const m = state.morph;
    camera.position.x += ((state.mx * 1.1) - camera.position.x) * 0.04;
    camera.position.y += ((0.4 - state.my * 0.6 - m * 2.2) - camera.position.y) * 0.04;
    camera.position.z = 11 - m * 4.5;
    camera.lookAt(0, -1.2 - m * 1.5, 0);
    roots.rotation.y = Math.sin(t * 0.05) * 0.08 + state.mx * 0.06;
    nodes.rotation.y = links.rotation.y = roots.rotation.y;

    renderer.render(scene, camera);
  }

  return {
    setMorph(m) { state.morph = m; lerpRootColors(m); },
    burst() { // user "scan probe": pulses flare and race through the roots
      pulseMat.size = 0.3;
      pulseState.forEach((s) => (s.speed *= 4));
      setTimeout(() => { pulseMat.size = 0.16; pulseState.forEach((s) => (s.speed /= 4)); }, 1600);
    },
    start() { if (!raf && !state.reduced) tick(); else if (state.reduced) renderer.render(scene, camera); },
    stop() { cancelAnimationFrame(raf); raf = 0; },
  };
}
