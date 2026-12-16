import * as THREE from "three";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { buildVan } from "./van.js";
import fallbackUrl from "./fallback.webp";
import grotesk from "@fontsource-variable/space-grotesk/files/space-grotesk-latin-wght-normal.woff2";
import inter from "@fontsource-variable/inter/files/inter-latin-wght-normal.woff2";
import jet from "@fontsource/jetbrains-mono/files/jetbrains-mono-latin-500-normal.woff2";

// fontes embutidas: a cena não faz nenhuma requisição externa
const fonts = Promise.all([["Space Grotesk", grotesk, "300 700"], ["Inter", inter, "100 900"], ["JetBrains Mono", jet, "500"]].map(([n, u, weight]) => {
  const f = new FontFace(n, `url(${u})`, { weight }); document.fonts.add(f); return f.load(); })).catch(() => {});

const $ = s => document.querySelector(s), clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const seg = (p, a, b) => { const t = clamp((p - a) / (b - a)); return t * t * (3 - 2 * t); };
const mix = (a, b, t) => a + (b - a) * t;
const HASH = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e";
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

// A cena vive num iframe preso (sticky) dentro de .st-key-stage; quem rola é a página do Streamlit.
let host = null, stage = null, pwin = window;
try { host = window.frameElement; stage = host && host.closest(".st-key-stage"); if (stage) pwin = window.parent; } catch { /* sem acesso ao pai */ }
if (!stage) stage = document.querySelector(".st-key-stage"); // página avulsa, sem Streamlit
function progress() {
  if (window.__p !== undefined) return window.__p;
  if (!stage) return 0;
  const r = stage.getBoundingClientRect(), span = r.height - innerHeight;
  return span > 10 ? clamp(-r.top / span) : 0;
}
const onscreen = () => { if (!stage || window.__p !== undefined) return true; const r = stage.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; };

const labs = [...document.querySelectorAll(".lab")], word = $("#word"), flood = $("#flood"), b1 = $("#b1"), b2 = $("#b2");

async function start() {
  await fonts;
  const renderer = new THREE.WebGLRenderer({ canvas: $("#gl"), antialias: true, alpha: true, powerPreference: "high-performance" });
  renderer.toneMapping = THREE.NeutralToneMapping; renderer.toneMappingExposure = 1.1;
  const scene = new THREE.Scene(), cam = new THREE.PerspectiveCamera(26, 1, .1, 120);
  const pm = new THREE.PMREMGenerator(renderer); scene.environment = pm.fromScene(new RoomEnvironment(), .04).texture; scene.environmentIntensity = .62;
  const key = new THREE.DirectionalLight("#fff8e6", 2.1); key.position.set(-5, 9, 8); scene.add(key);
  const rim = new THREE.DirectionalLight("#b9c4ff", .9); rim.position.set(7, 4, -6); scene.add(rim);

  const { slices, wheels, edges } = await buildVan();
  const rig = new THREE.Group(), van = new THREE.Group(); rig.add(van); scene.add(rig); slices.forEach(s => van.add(s));

  // sombras de contato
  const blob = (() => { const c = document.createElement("canvas"); c.width = c.height = 256; const g = c.getContext("2d"), r = g.createRadialGradient(128, 128, 8, 128, 128, 128);
    r.addColorStop(0, "rgba(20,22,50,.62)"); r.addColorStop(.5, "rgba(20,22,50,.28)"); r.addColorStop(1, "rgba(20,22,50,0)"); g.fillStyle = r; g.fillRect(0, 0, 256, 256); return new THREE.CanvasTexture(c); })();
  const shade = (w, d) => { const m = new THREE.Mesh(new THREE.PlaneGeometry(w, d), new THREE.MeshBasicMaterial({ map: blob, transparent: true, depthWrite: false, toneMapped: false })); m.rotation.x = -Math.PI / 2; m.renderOrder = -1; return m; };
  slices.forEach((s, i) => { const len = [2.16, .95, .95, 1, 1][i], m = shade(len * 2.1, 3.7); m.position.y = .015; s.add(m); s.userData.shade = m; });

  // encomendas suspeitas flutuando em volta da van
  const tag = (a, b) => { const c = document.createElement("canvas"); c.width = c.height = 256; const g = c.getContext("2d");
    g.fillStyle = "#C99A62"; g.fillRect(0, 0, 256, 256); g.fillStyle = "#FFE600"; g.fillRect(104, 0, 48, 256); g.fillStyle = "#FBFAF6"; g.fillRect(22, 92, 212, 104);
    g.fillStyle = "#2D3277"; g.font = "700 34px 'Space Grotesk',sans-serif"; g.fillText(a, 36, 134); g.font = "500 25px 'JetBrains Mono',monospace"; g.fillText(b, 36, 174);
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 4; return t; };
  const boxes = [["SHA-256", "7a8fc48c…", -3.3, 3.5, -1.6, .62], ["Domínio", "kys[.]li", 3.5, 3.5, -1.8, .74], ["MD5", "44d88612…", 3.9, 1.1, 1.2, .52], ["URL", "hxxps://…", -3.5, .5, 2.2, .6], ["IPv4", "185[.]…", .9, 4.1, -2.4, .46]].map(([a, b, x, y, z, s], i) => {
    const m = new THREE.Mesh(new RoundedBoxGeometry(s, s, s, 3, s * .05), new THREE.MeshStandardMaterial({ map: tag(a, b), roughness: .8 })); m.userData = { x, y, z, i }; rig.add(m); return m; });

  // anel com o SHA-256 da amostra Phexia
  const ringTex = (() => { const c = document.createElement("canvas"); c.width = 4096; c.height = 128; const g = c.getContext("2d"); g.fillStyle = "#FFE600"; g.font = "700 104px 'Space Grotesk',sans-serif"; g.textAlign = "center"; g.textBaseline = "middle";
    [...HASH].forEach((h, i) => g.fillText(h, (i + .5) * 64, 70)); const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8; return t; })();
  const halo = new THREE.Group(); scene.add(halo);
  const ringGeo = new THREE.CylinderGeometry(4.5, 4.5, .86, 128, 1, true);
  const ringFront = new THREE.Mesh(ringGeo, new THREE.MeshBasicMaterial({ map: ringTex, transparent: true, side: THREE.FrontSide, depthWrite: false, toneMapped: false }));
  const ringBack = new THREE.Mesh(ringGeo, new THREE.MeshBasicMaterial({ map: ringTex, transparent: true, side: THREE.BackSide, depthWrite: false, toneMapped: false, color: "#7f7a35" }));
  const ringSpin = new THREE.Group(); ringSpin.add(ringBack, ringFront); halo.add(ringSpin);

  // dossiê: três folhas saindo da van
  const sheet = (name, lines) => { const c = document.createElement("canvas"); c.width = 720; c.height = 960; const g = c.getContext("2d");
    g.fillStyle = "#FCFCF9"; g.fillRect(0, 0, 720, 960); g.fillStyle = "#2D3277"; g.fillRect(0, 0, 720, 190); g.fillStyle = "#FFE600"; g.font = "700 118px 'Space Grotesk',sans-serif"; g.fillText(name, 44, 136);
    g.font = "500 31px 'JetBrains Mono',monospace"; lines.forEach((l, i) => { g.fillStyle = /^\s*(rule|index|\{|\}|\|)/.test(l) ? "#2968C8" : "#1D2433"; g.fillText(l, 44, 268 + i * 58); });
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
    const m = new THREE.Mesh(new RoundedBoxGeometry(1.8, 2.4, .04, 3, .02), [0, 1, 2, 3, 4, 5].map(k => new THREE.MeshBasicMaterial(k === 4 ? { map: t, toneMapped: false } : { color: "#D9D7CE" }))); scene.add(m); return m; };
  const sheets = [
    sheet(".yar", ["rule phexia_macos {", "  meta:", "    tlp = \"CLEAR\"", "  strings:", "    $a = \"osascript\"", "    $b = \"kys[.]li\"", "    $c = \"LaunchAgents\"", "  condition:", "    2 of them", "}"]),
    sheet(".spl", ["index=main", "  sourcetype IN (", "   \"macos:edr:process\",", "   \"network:proxy:http\")", "| eval risk_points=", "   case(...)", "| where risk_points>0", "| stats sum(", "   risk_points)", "| sort - risk_score"]),
    sheet(".json", ["{", "  \"ioc\": {", "   \"type\": \"SHA-256\",", "   \"value\": \"7a8fc…\"", "  },", "  \"consensus\": {", "   \"status\": \"VALIDADO\"", "  },", "  \"mitre\": [\"T1059\"]", "}"]),
  ];

  let p = progress();
  let W = 0, H = 0, tall = false, heroEnd = 0, outroEnd = 0, outro = null;
  // onde termina cada bloco de texto: no formato empilhado a van ocupa só o espaço que sobra abaixo dele
  function measure() {
    if (!stage) { heroEnd = outroEnd = H * .45; return; }
    const end = (panel, copy) => { const a = stage.querySelector(panel), b = stage.querySelector(copy); return a && b ? b.getBoundingClientRect().bottom - a.getBoundingClientRect().top : H * .45; };
    heroEnd = end(".st-key-hero_panel, .hero", ".st-key-hero_copy, .hero .copy"); outroEnd = end(".st-key-outro_panel, .outro", ".st-key-outro_copy, .outro .copy");
    const el = stage.querySelector(".st-key-outro_panel, .outro");
    if (el && el !== outro) { outro = el; el.addEventListener("focusin", () => { if (p < .95) (pwin.document.querySelector('[data-testid="stMain"]') || pwin.document.scrollingElement).scrollTop = 1e6; }); }
  }
  function resize() { W = innerWidth; H = innerHeight; tall = W / H < 1.15; document.documentElement.classList.toggle("tall", tall); measure(); renderer.setPixelRatio(Math.min(devicePixelRatio || 1, tall ? 1.75 : 2)); renderer.setSize(W, H, false); cam.aspect = W / H; cam.updateProjectionMatrix(); }
  addEventListener("resize", resize); resize();

  const ptr = { x: 0, y: 0, sx: 0, sy: 0 };
  const move = e => { if (reduced || e.pointerType === "touch") return; ptr.x = e.clientX / W * 2 - 1; ptr.y = e.clientY / H * 2 - 1; };
  addEventListener("pointermove", move);
  if (stage) { pwin.addEventListener("pointermove", move); addEventListener("pagehide", () => { pwin.removeEventListener("pointermove", move);
    const main = pwin.document.querySelector('[data-testid="stMain"]'); if (main) main.scrollTop = 0; }); } // ao abrir a plataforma, começa do topo

  const v3 = new THREE.Vector3();
  let last = 0, frame = 0;
  function draw(t) {
    if (frame++ % 30 === 0) measure();
    const target = progress(), dt = clamp((t - last) / 1000 || .016, 0, .05); last = t;
    p = reduced || window.__p !== undefined ? target : mix(p, target, 1 - Math.exp(-dt * 9));
    ptr.sx = mix(ptr.sx, ptr.x, .07); ptr.sy = mix(ptr.sy, ptr.y, .07);
    const time = reduced || window.__p !== undefined ? 0 : t / 1000;

    const a = seg(p, .02, .24), e = seg(p, .13, .31) * (1 - seg(p, .49, .58)), navy = seg(p, .55, .64) * (1 - seg(p, .8, .87)), c = seg(p, .54, .66), f = seg(p, .82, .93);
    const halfW = Math.tan(13 * Math.PI / 180) * 20 * W / H; // meia largura visível na distância 20

    // câmera
    cam.position.set(0, mix(mix(5.4, 4.2, a), 4.6, c), 19.4); cam.lookAt(0, 1.45, 0);

    // van: herói (direita) -> aberta no centro -> volta inteira -> finale à direita
    const room = end => (1 - end / H) * 9.2; // unidades livres abaixo do texto
    const fit = tall ? Math.max(.2, Math.min(halfW / 3.7, .85, room(heroEnd) / 4.6)) : clamp(halfW / 7.4, .55, 1.12);
    const heroX = tall ? 0 : halfW * .4, heroY = tall ? -3.15 + .85 * fit : -.35;
    const endX = tall ? 0 : halfW * .4, endFit = tall ? Math.max(.18, Math.min(halfW / 4.1, .72, room(outroEnd) / 7.6)) : fit * .84, endY = tall ? -3.15 + .85 * endFit : -.5;
    rig.position.set(mix(mix(mix(heroX, 0, a), tall ? 0 : halfW * .3, c), endX, f), mix(mix(heroY, tall ? 0 : .75, a), 0, c) * (1 - f) + endY * f, 0);
    const openFit = tall ? clamp(halfW / 4.6, .3, .5) : clamp(halfW / 7.6, .5, 1.1);
    rig.scale.setScalar(mix(mix(fit, openFit, e), mix(tall ? clamp(halfW / 3.7, .35, .9) : fit * .9, endFit, f), c));
    const turn = c * Math.PI * 2 * (reduced ? 0 : 1);
    rig.rotation.set(ptr.sy * .05 * (1 - e * .6), mix(mix(.66, .1, e), .6, c) + turn + ptr.sx * .16 * (1 - e * .6), 0);

    slices.forEach((s, i) => {
      const k = i - 2, cx = s.userData.cx;
      const ox = mix(cx, tall ? -1.9 : k * 2.72 + (i ? .12 : -.1), e);
      s.position.set(ox, tall ? (2 - i) * 3.15 * e : Math.sin(time * 1.1 + i) * .04 * e, 0);
      s.rotation.y = (tall ? .5 : .78) * e;
      s.userData.shade.material.opacity = tall ? 1 - e : 1 - navy * .35;
    });
    if (tall) rig.position.y = mix(rig.position.y, 1.45 - 1.35 * openFit - .75, e);
    edges.forEach(m => { m.visible = e > .02; });
    wheels.forEach(w => { w.rotation.z = p * 26; });

    boxes.forEach(m => { const u = m.userData, o = 1 + a * 2.4; m.visible = a < .98 && !(tall && u.i > 2 && u.i !== 4);
      const q = tall ? .78 : 1; m.position.set(u.x * (u.x < 0 ? (tall ? 1 + seg(p, 0, .07) * 1.6 : 1) : o) * q, u.y * (1 + (u.x < 0 ? (tall ? 0 : seg(p, 0, .09) * 2.2) : a * .8)) * (u.i === 3 ? 1 - a * 9 : 1) + Math.sin(time * .9 + u.i * 1.7) * .12, u.z * o);
      m.rotation.set(.25 + u.i * .4 + a * 2, -.5 + u.i * .7 + time * .08 + a * 2, .12 * u.i); });

    halo.visible = navy > .01; halo.position.set(rig.position.x, rig.position.y + 1.25 * rig.scale.x, 0); halo.scale.setScalar(rig.scale.x * mix(1.5, 1, seg(p, .57, .68)) * (tall ? .84 : 1));
    halo.rotation.set(.2, 0, -.16); ringSpin.rotation.y = -p * 9 - time * .12; ringFront.material.opacity = navy; ringBack.material.opacity = navy * .9;

    sheets.forEach((m, i) => { const q = seg(p, .85 + i * .022, .94 + i * .022); m.visible = q > .01;
      const k = rig.scale.x; // saem do teto da van e abrem em leque
      m.position.set(rig.position.x + mix(0, (i - 1) * 2.28, q) * k, rig.position.y + (mix(1.2, 4.5 - Math.abs(i - 1) * .2, q) + Math.sin(time + i) * .04 * q) * k, mix(-.4, -1.6, q));
      m.rotation.set(-.1, ptr.sx * .16, (1 - i) * .09 * q + (1 - q) * .6); m.scale.setScalar(mix(.3, 1.12, q) * k); });

    renderer.render(scene, cam);

    // camada HTML
    word.style.transform = `translate3d(${(-ptr.sx * 10).toFixed(1)}px,${(-a * H * .12).toFixed(1)}px,0)`; word.style.opacity = 1 - seg(p, 0, .05); if (tall) word.style.top = (heroEnd + H * .015).toFixed(0) + "px"; else word.style.top = "";
    flood.style.clipPath = `circle(${(navy * 125).toFixed(2)}% at 50% 56%)`;
    const t1 = seg(p, .2, .28) * (1 - seg(p, .47, .52)); b1.style.opacity = t1; b1.style.transform = `translateY(${((1 - t1) * 18).toFixed(1)}px)`;
    const t2 = seg(p, .62, .68) * (1 - seg(p, .77, .81)); b2.style.opacity = t2; b2.style.transform = `translateY(${((1 - t2) * 18).toFixed(1)}px)`;
    // o texto final aparece parado no lugar, em vez de subir por cima da van
    if (outro) { const o = seg(p, .87, .94); outro.style.transform = `translate3d(0,${(-(1 - target) * (stage.offsetHeight - H)).toFixed(1)}px,0)`; outro.style.opacity = o; outro.style.pointerEvents = o > .5 ? "" : "none"; outro.classList.toggle("off", o <= .5); }
    const colW = Math.min(W * .154, 212);
    labs.forEach((el, i) => {
      const q = seg(p, .26 + i * .016, .31 + i * .016) * (1 - seg(p, .47, .51));
      slices[i].updateWorldMatrix(true, false); v3.set(0, tall ? 1.5 : .1, tall ? 0 : 1).applyMatrix4(slices[i].matrixWorld).project(cam);
      const sx = (v3.x * .5 + .5) * W, sy = (-v3.y * .5 + .5) * H;
      const x = tall ? W * .5 : clamp(sx - colW * .42, W * .02, W - colW - W * .015), y = tall ? sy - 26 : H * .7;
      el.style.transform = `translate3d(${x.toFixed(1)}px,${y.toFixed(1)}px,0)`; el.style.opacity = q;
      el.style.setProperty("--grow", q); el.style.setProperty("--line", Math.max(0, y - sy - 14).toFixed(0) + "px");
      const n = el.querySelector(".n"), cnt = seg(p, .26 + i * .012, .33 + i * .012); n.textContent = Math.round(+n.dataset.n * cnt) + (n.dataset.s || "");
    });
  }
  window.__draw = draw; window.__ready = true;
  const loop = t => { if (!window.__hold) { requestAnimationFrame(loop); if (onscreen()) draw(t); } };
  requestAnimationFrame(loop);
}

start().catch(err => { console.warn("Cena 3D indisponível:", err); document.documentElement.classList.add("nogl"); $("#fb").src = fallbackUrl; });
