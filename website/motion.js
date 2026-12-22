// 3D scenes and scroll motion. Purely decorative: the page is complete without this file,
// and it is skipped for visitors who ask for reduced motion or data saving, or have no WebGL.
import * as THREE from './vendor/three.module.min.js';

const { gsap, ScrollTrigger } = window;
gsap.registerPlugin(ScrollTrigger);

const YELLOW = 0xf2c94c;
const $ = (s) => document.querySelector(s);
const clamp = THREE.MathUtils.clamp;

// A renderer that draws only while its section is on screen.
function createStage(canvas, host, draw) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  let visible = false;
  let failed = false;
  const tick = (time, delta) => { if (visible && !failed) draw(time, Math.min(delta, 50) / 1000); };
  gsap.ticker.add(tick);
  const seen = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; });
  seen.observe(host);
  canvas.addEventListener('webglcontextlost', () => { failed = true; host.classList.remove('is-3d'); ScrollTrigger.refresh(); });
  return renderer;
}

/* Hero: the real screenshot, cut into its interface panels and stacked in depth */

// Panels in pixels of the 1440 x 894 screenshot: x, y, width, height, lift, corner radius.
const SHOT = { w: 1440, h: 894 };
const PANELS = [
  [0, 0, 231, 894, 34, 0],
  [232, 0, 1208, 55, 22, 0],
  [232, 56, 1208, 47, 12, 0],
  [232, 104, 944, 768, 4, 0],
  [232, 873, 944, 21, 16, 0],
  [1177, 104, 263, 404, 30, 0],
  [1193, 513, 231, 52, 70, 8],
  [1193, 574, 231, 52, 88, 8],
  [1193, 635, 231, 52, 106, 8],
  [1193, 696, 231, 52, 124, 8],
];

function roundedRect(w, h, r) {
  const s = new THREE.Shape();
  if (!r) return s.moveTo(0, 0).lineTo(w, 0).lineTo(w, -h).lineTo(0, -h).closePath();
  return s.moveTo(r, 0).lineTo(w - r, 0).quadraticCurveTo(w, 0, w, -r).lineTo(w, r - h).quadraticCurveTo(w, -h, w - r, -h)
    .lineTo(r, -h).quadraticCurveTo(0, -h, 0, r - h).lineTo(0, -r).quadraticCurveTo(0, 0, r, 0);
}

function shadowTexture() {
  const c = document.createElement('canvas');
  c.width = c.height = 128;
  const g = c.getContext('2d');
  const fill = g.createRadialGradient(64, 64, 8, 64, 64, 64);
  fill.addColorStop(0, 'rgba(74,52,0,.62)');
  fill.addColorStop(1, 'rgba(74,52,0,0)');
  g.fillStyle = fill;
  g.fillRect(0, 0, 128, 128);
  return new THREE.CanvasTexture(c);
}

// The app mark from img/icon.svg as a solid block, 28 units wide.
function createMark() {
  const body = new THREE.Shape().moveTo(8, 0).lineTo(22, 0).lineTo(28, -6).lineTo(28, -20)
    .absarc(20, -20, 8, 0, -Math.PI / 2, true).lineTo(8, -28)
    .absarc(8, -20, 8, -Math.PI / 2, -Math.PI, true).lineTo(0, -8)
    .absarc(8, -8, 8, Math.PI, Math.PI / 2, true);
  const letter = new THREE.Shape().moveTo(7, -8).lineTo(21, -8).lineTo(21, -11.5).lineTo(15.75, -11.5)
    .lineTo(15.75, -20).lineTo(12.25, -20).lineTo(12.25, -11.5).lineTo(7, -11.5).closePath();
  const dot = new THREE.Shape().moveTo(17.5, -16.5).lineTo(21, -16.5).lineTo(21, -20).lineTo(17.5, -20).closePath();
  const bevel = { bevelEnabled: true, bevelThickness: 0.7, bevelSize: 0.5, bevelOffset: -0.5, bevelSegments: 4, curveSegments: 20 };
  const yellow = new THREE.MeshStandardMaterial({ color: YELLOW, roughness: 0.42 });
  const black = new THREE.MeshStandardMaterial({ color: 0x0b0b0c, roughness: 0.35 });
  const block = new THREE.Mesh(new THREE.ExtrudeGeometry(body, { depth: 7, ...bevel }), yellow);
  const face = new THREE.Mesh(new THREE.ExtrudeGeometry([letter, dot], { depth: 1.6, ...bevel, bevelSize: 0.2, bevelOffset: -0.2, bevelThickness: 0.25 }), black);
  face.position.z = 7.6;
  const mark = new THREE.Group();
  for (const m of [block, face]) { m.position.x -= 14; m.position.y += 14; mark.add(m); }
  return mark;
}

async function hero() {
  const host = $('.hero');
  const slot = $('.screen');
  const canvas = $('#hero-3d');
  const texture = await new THREE.TextureLoader().loadAsync('img/terminal.webp');
  texture.colorSpace = THREE.SRGBColorSpace;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(28, 1, 10, 9000);
  const renderer = createStage(canvas, host, draw);
  texture.anisotropy = renderer.capabilities.getMaxAnisotropy();

  scene.add(new THREE.HemisphereLight(0xffffff, 0xc99612, 1.9));
  const key = new THREE.DirectionalLight(0xffffff, 2.6);
  key.position.set(-500, 900, 1100);
  scene.add(key);

  // `rig` follows the layout, `app` carries the tilt.
  const rig = new THREE.Group();
  const app = new THREE.Group();
  rig.add(app);
  scene.add(rig);

  const place = (mesh, x, y, z) => { mesh.position.set(x - SHOT.w / 2, SHOT.h / 2 - y, z); app.add(mesh); return mesh; };
  const back = new THREE.Mesh(
    new THREE.ExtrudeGeometry(roundedRect(SHOT.w + 16, SHOT.h + 16, 20), { depth: 26, bevelEnabled: false }),
    [new THREE.MeshBasicMaterial({ color: 0x111113 }), new THREE.MeshStandardMaterial({ color: 0x1c1c20, roughness: 0.5 })],
  );
  place(back, -8, -8, -28);

  const front = new THREE.MeshBasicMaterial({ map: texture });
  const side = new THREE.MeshBasicMaterial({ color: 0x3a3a40 });
  const panels = PANELS.map(([x, y, w, h, lift, r]) => {
    const geometry = new THREE.ExtrudeGeometry(roundedRect(w, h, r), { depth: 3, bevelEnabled: false });
    const pos = geometry.attributes.position;
    const uv = geometry.attributes.uv;
    for (let i = 0; i < pos.count; i += 1) uv.setXY(i, (x + pos.getX(i)) / SHOT.w, 1 - (y - pos.getY(i)) / SHOT.h);
    const mesh = place(new THREE.Mesh(geometry, [front, side]), x, y, 0);
    mesh.userData.lift = lift;
    return mesh;
  });
  // Covers the cursor in the screenshot on and off, so the prompt blinks.
  const cursor = place(new THREE.Mesh(new THREE.PlaneGeometry(10, 22), new THREE.MeshBasicMaterial({ color: 0x0b0b0c })), 432, 720, 8);

  const shadow = new THREE.Mesh(new THREE.PlaneGeometry(SHOT.w * 1.35, SHOT.h * 1.4), new THREE.MeshBasicMaterial({ map: shadowTexture(), transparent: true, depthWrite: false }));
  shadow.position.set(40, -110, -200);
  app.add(shadow);

  const mark = createMark();
  mark.scale.setScalar(9);
  app.add(mark);

  const view = { w: 1, h: 1 };
  function layout() {
    const h = host.getBoundingClientRect();
    const s = slot.getBoundingClientRect();
    view.w = h.width;
    view.h = h.height;
    renderer.setSize(view.w, view.h, false);
    camera.aspect = view.w / view.h;
    // At this distance one unit at z = 0 is one CSS pixel, so the model lands where the image was.
    camera.position.z = view.h / 2 / Math.tan(THREE.MathUtils.degToRad(camera.fov / 2));
    camera.updateProjectionMatrix();
    // Beside the text the whole window is shown; under it, on narrow screens, it may run off the edge.
    const width = view.w > 900 ? (view.w - (s.left - h.left)) * 0.9 : s.width;
    rig.position.set(s.left - h.left + width / 2 - view.w / 2, view.h / 2 - (s.top + s.height / 2 - h.top), 0);
    rig.scale.setScalar(width / SHOT.w);
  }
  layout();
  const resized = new ResizeObserver(layout);
  resized.observe(host);

  const pose = { open: 4.5, turn: -0.95, tilt: 0.3, rise: -260, mark: 0, scroll: 0 };
  const aim = { x: 0, y: 0 };
  const aimX = gsap.quickTo(aim, 'x', { duration: 0.9, ease: 'power3' });
  const aimY = gsap.quickTo(aim, 'y', { duration: 0.9, ease: 'power3' });
  if (matchMedia('(hover: hover)').matches) {
    host.addEventListener('pointermove', (e) => {
      const r = host.getBoundingClientRect();
      aimX((e.clientX - r.left) / r.width - 0.5);
      aimY((e.clientY - r.top) / r.height - 0.5);
    });
    host.addEventListener('pointerleave', () => { aimX(0); aimY(0); });
  }

  gsap.timeline({ defaults: { ease: 'expo.out' } })
    .to(pose, { turn: -0.34, tilt: 0.1, rise: 0, duration: 1.9 }, 0)
    .to(pose, { open: 1, duration: 2.1 }, 0.1)
    .to(pose, { mark: 1, duration: 1.5, ease: 'back.out(1.6)' }, 0.55);
  // Scrolling away pulls the interface apart again.
  gsap.to(pose, { scroll: 1, ease: 'none', scrollTrigger: { trigger: host, start: 'top top', end: 'bottom top', scrub: 0.6 } });

  function draw(time) {
    const open = pose.open + pose.scroll * 3.2;
    for (const p of panels) p.position.z = p.userData.lift * open;
    cursor.position.z = panels[3].position.z + 4;
    cursor.visible = time % 1.1 > 0.6;
    app.rotation.set(pose.tilt + aim.y * 0.16 + pose.scroll * 0.24, pose.turn + aim.x * 0.3 - pose.scroll * 0.3, 0.02);
    app.position.y = pose.rise + Math.sin(time * 0.8) * 7;
    mark.position.set(-SHOT.w / 2 + 40, -SHOT.h / 2 + 30 + Math.sin(time * 1.1) * 12, 130 + pose.scroll * 160);
    mark.rotation.set(-0.12 + Math.sin(time * 0.7) * 0.06, 0.42 + Math.sin(time * 0.5) * 0.16 + (1 - pose.mark) * 3 + pose.scroll * 1.4, 0.08);
    mark.scale.setScalar(Math.max(0.001, 9 * pose.mark));
    renderer.render(scene, camera);
  }
  draw(0);
  host.classList.add('is-3d');
}

/* Route: scrolling moves the connection from the visitor's device, through jump hosts, to the server */

const STOPS = [[0, 0], [9, -2.2], [18, 1.6], [27, -0.6]];

function route() {
  const host = $('#route');
  const steps = [...host.querySelectorAll('li')];
  const pin = host.querySelector('.pin');
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x0b0b0c);
  scene.fog = new THREE.Fog(0x0b0b0c, 15, 38);
  const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 80);
  const renderer = createStage($('#route-3d'), pin, draw);
  renderer.shadowMap.enabled = true;

  scene.add(new THREE.HemisphereLight(0xffffff, 0x3a3a42, 1.7));
  const key = new THREE.DirectionalLight(0xffffff, 3.4);
  key.castShadow = true;
  key.shadow.mapSize.set(1024, 1024);
  Object.assign(key.shadow.camera, { left: -9, right: 9, top: 9, bottom: -9, near: 1, far: 40 });
  key.shadow.bias = -0.0008;
  key.shadow.normalBias = 0.03;
  scene.add(key, key.target);

  const box = (w, h, d, material, x, y, z, parent) => {
    const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), material);
    m.position.set(x, y, z);
    m.castShadow = m.receiveShadow = true;
    parent.add(m);
    return m;
  };
  const steel = new THREE.MeshStandardMaterial({ color: 0x5a5a64, roughness: 0.5, metalness: 0.15 });
  const dark = new THREE.MeshStandardMaterial({ color: 0x141416, roughness: 0.6 });
  const trim = new THREE.MeshStandardMaterial({ color: YELLOW, roughness: 0.5 });
  const floor = new THREE.Mesh(new THREE.PlaneGeometry(140, 80), new THREE.MeshStandardMaterial({ color: 0x0e0e10, roughness: 0.95 }));
  floor.rotation.x = -Math.PI / 2;
  floor.receiveShadow = true;
  scene.add(floor);

  const lamps = [];
  const lamp = (x, y, z, parent, stop, w = 0.12, h = 0.12) => {
    const material = new THREE.MeshBasicMaterial({ color: 0x2b2b30 });
    const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, 0.05), material);
    m.position.set(x, y, z);
    parent.add(m);
    lamps.push({ material, stop, phase: lamps.length * 1.7 });
  };

  function laptop(parent) {
    box(3, 0.16, 2, steel, 0, 0.1, 0.3, parent);
    box(2.6, 0.03, 1, dark, 0, 0.19, 0.1, parent);
    const lid = new THREE.Group();
    lid.position.set(0, 0.16, -0.7);
    lid.rotation.x = -0.22;
    parent.add(lid);
    box(3, 1.95, 0.12, steel, 0, 0.98, 0, lid);
    box(2.8, 1.75, 0.02, dark, 0, 0.98, 0.07, lid);
    // Prompt lines on the screen
    [[-0.95, 1.5, 0.5], [-0.55, 1.22, 1.3], [-0.75, 0.94, 0.9]].forEach(([x, y, w]) => box(w, 0.09, 0.02, trim, x, y, 0.09, lid));
  }

  function rack(parent, stop, units, tall) {
    const h = units * 0.62 + 0.3;
    box(2.4, h, 1.9, steel, 0, h / 2, -0.4, parent);
    for (let i = 0; i < units; i += 1) {
      const y = 0.46 + i * 0.62;
      box(2.16, 0.48, 0.1, dark, 0, y, 0.56, parent);
      for (let k = 0; k < 4; k += 1) box(0.26, 0.05, 0.04, steel, -0.86 + k * 0.34, y, 0.62, parent);
      lamp(0.6, y, 0.63, parent, stop);
      lamp(0.84, y, 0.63, parent, stop);
    }
    if (tall) box(2.4, 0.12, 1.9, trim, 0, h + 0.06, -0.4, parent);
  }

  const gates = [];
  STOPS.forEach(([x, z], i) => {
    const group = new THREE.Group();
    group.position.set(x, 0, z - 2.1);
    scene.add(group);
    if (i === 0) laptop(group); else rack(group, i, i === 3 ? 6 : 3, i === 3);
    if (i === 0) return;
    // The cable passes through a ring in front of each machine: that is the host key check.
    const material = new THREE.MeshStandardMaterial({ color: 0x55555e, roughness: 0.4, emissive: 0x000000 });
    const ring = new THREE.Mesh(new THREE.TorusGeometry(0.62, 0.09, 14, 48), material);
    ring.position.set(x, 0.72, z);
    ring.rotation.y = Math.PI / 2;
    ring.castShadow = true;
    scene.add(ring);
    gates.push({ ring, material, stop: i, done: 0 });
  });

  const path = new THREE.CatmullRomCurve3(STOPS.map(([x, z]) => new THREE.Vector3(x, 0.72, z)), false, 'catmullrom', 0.6);
  const cable = new THREE.Mesh(new THREE.TubeGeometry(path, 260, 0.075, 8), new THREE.MeshStandardMaterial({ color: 0x3a3a40, roughness: 0.7 }));
  cable.castShadow = true;
  const live = new THREE.Mesh(new THREE.TubeGeometry(path, 260, 0.1, 10), new THREE.MeshBasicMaterial({ color: YELLOW }));
  const liveCount = live.geometry.index.count;
  scene.add(cable, live);
  const head = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.42, 0.42), new THREE.MeshBasicMaterial({ color: 0xfff3cf }));
  const glow = new THREE.PointLight(YELLOW, 14, 7, 1.8);
  scene.add(head, glow);
  const packets = Array.from({ length: 9 }, () => {
    const m = new THREE.Mesh(new THREE.BoxGeometry(0.24, 0.24, 0.24), new THREE.MeshBasicMaterial({ color: 0xffe9a8 }));
    scene.add(m);
    return m;
  });

  const size = new ResizeObserver(() => {
    const w = pin.clientWidth;
    const h = pin.clientHeight;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // Keep the scene clear of the text: right of it on wide screens, above it on narrow ones.
    if (w > 900) camera.setViewOffset(w, h, -w * 0.2, 0, w, h);
    else camera.setViewOffset(w, h, 0, h * 0.2, w, h);
    camera.updateProjectionMatrix();
  });
  size.observe(pin);

  const trip = { t: 0 };
  host.classList.add('is-3d');
  gsap.to(trip, { t: 1, ease: 'none', scrollTrigger: { trigger: host, start: 'top top', end: 'bottom bottom', scrub: 0.7 } });

  const at = new THREE.Vector3();
  const color = new THREE.Color();
  let active = -1;
  function draw(time) {
    // Dwell a little at each stop so its text can be read.
    const raw = clamp(trip.t * 1.12, 0, 1) * 3;
    const leg = Math.min(2, Math.floor(raw));
    const f = clamp((raw - leg - 0.18) / 0.82, 0, 1);
    const p = clamp((leg + f * f * (3 - 2 * f)) / 3, 0, 1);

    path.getPoint(p, at);
    head.position.copy(at);
    head.rotation.set(time * 1.3, time * 1.7, 0);
    glow.position.set(at.x, at.y + 0.5, at.z + 0.6);
    // Tube segments are spaced by length, the head by curve parameter.
    live.geometry.setDrawRange(0, Math.ceil(arcAt(p) * 260) * (liveCount / 260));
    packets.forEach((m, i) => {
      const q = (time * 0.09 + i / packets.length) % 1;
      m.visible = p > 0.02 && q < p;
      if (m.visible) path.getPoint(q, m.position);
    });

    for (const g of gates) {
      const open = p >= g.stop / 3 - 0.012 ? 1 : 0;
      g.done += (open - g.done) * 0.12;
      g.material.color.setHex(0x55555e).lerp(color.setHex(0x22c55e), g.done);
      g.material.emissive.setHex(0x000000).lerp(color.setHex(0x16a34a), g.done * 0.7);
      g.ring.scale.setScalar(1 + Math.sin(g.done * Math.PI) * 0.35);
    }
    for (const l of lamps) {
      const on = p >= l.stop / 3 - 0.012;
      l.material.color.setHex(on ? (Math.sin(time * 6 + l.phase) > -0.6 ? 0x22c55e : 0x14532d) : 0x2b2b30);
    }

    const narrow = camera.aspect < 0.9 ? 1.5 : 1;
    const sway = Math.sin(p * Math.PI * 2) * 1.6;
    camera.position.set(at.x + 3.6 + sway, 4.4 * narrow, at.z + 9.4 * narrow);
    camera.lookAt(at.x + 0.7, 1.15, at.z - 1.2);
    key.position.set(at.x - 5, 12, at.z + 8);
    key.target.position.set(at.x, 0, at.z);

    const now = Math.min(3, Math.floor(p * 3 + 0.04));
    if (now !== active) {
      active = now;
      steps.forEach((li, i) => { li.classList.toggle('now', i === now); li.classList.toggle('past', i < now); });
    }
    renderer.render(scene, camera);
  }

  const lengths = path.getLengths(260);
  function arcAt(p) {
    const i = Math.min(259, Math.floor(p * 260));
    return (lengths[i] + (lengths[i + 1] - lengths[i]) * (p * 260 - i)) / lengths[260];
  }
}

/* Everything else on the page tips upright as it scrolls in. Nothing is ever hidden. */
function pageMotion() {
  document.querySelectorAll('.features img').forEach((img) => {
    gsap.fromTo(img, { rotationX: 16, y: 36, scale: 0.97, transformPerspective: 1100, transformOrigin: '50% 100%' }, {
      rotationX: 0, y: 0, scale: 1, ease: 'none',
      scrollTrigger: { trigger: img, start: 'top bottom', end: 'top 45%', scrub: 0.5 },
    });
  });
  const button = $('#get');
  if (matchMedia('(hover: hover)').matches) {
    gsap.set(button, { transformPerspective: 600 });
    const rx = gsap.quickTo(button, 'rotationX', { duration: 0.4, ease: 'power2' });
    const ry = gsap.quickTo(button, 'rotationY', { duration: 0.4, ease: 'power2' });
    button.addEventListener('pointermove', (e) => {
      const r = button.getBoundingClientRect();
      ry(((e.clientX - r.left) / r.width - 0.5) * 16);
      rx((0.5 - (e.clientY - r.top) / r.height) * 16);
    });
    button.addEventListener('pointerleave', () => { rx(0); ry(0); });
  }
}

pageMotion();
try { route(); } catch (e) { $('#route').classList.remove('is-3d'); console.warn('3D route is off:', e.message); }
hero().catch((e) => console.warn('3D hero is off:', e.message));
// Changing language or tab changes the page height, which moves every scroll position below.
let wait;
const page = new ResizeObserver(() => { clearTimeout(wait); wait = setTimeout(() => ScrollTrigger.refresh(), 150); });
page.observe(document.body);
