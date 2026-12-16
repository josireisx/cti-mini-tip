// Van procedural: casco em "loft" (seções ao longo de x), já fatiado em cinco partes com tampas próprias.
import * as THREE from "three";
import logoUrl from "./logo.png";

export const CUTS = [-3.06, -0.9, 0.05, 1.0, 2.0, 3.0];
const YEL = "#FFE000", SEAM = "#C79E00", DARK = "#252A3A", NAVY = "#2D3277";
const ARCHES = [-2.02, 1.5], AR = 0.49, YB = 0.4;

const PROFILE = [[-3.2,.98],[-3.06,1.08],[-2.96,1.2],[-2.16,1.56],[-1.36,2.42],[-1.02,2.62],[-.4,2.72],[2.78,2.72],[2.94,2.62],[3.2,2.4]];
const WIDTH = [[-3.2,.66],[-3.06,.78],[-2.96,.88],[-2.7,.96],[-2.2,1],[2.86,1],[3,.95],[3.2,.8]];
function lin(t, x) {
  for (let i = 1; i < t.length; i++) if (x <= t[i][0]) {
    const [a, b] = [t[i - 1], t[i]];
    return a[1] + (b[1] - a[1]) * (x - a[0]) / (b[0] - a[0]);
  }
  return t[t.length - 1][1];
}
const soft = (t, x, s) => { let v = 0, w = 0; for (let i = -4; i <= 4; i++) { const k = Math.exp(-i * i / 6); v += k * lin(t, x + i * s / 4); w += k; } return v / w; };
const top = x => soft(PROFILE, x, .13);
const half = x => soft(WIDTH, x, .07);
function floor(x) { for (const a of ARCHES) { const d = Math.abs(x - a); if (d < AR) return YB + Math.sqrt(AR * AR - d * d); } return YB; }

const SIDE = 12, ARC = 7, TOP = 12;
function ring(x) {
  const yt = top(x), yb = floor(x), w = half(x), r = Math.min(.2, (yt - yb) * .3), pts = [];
  const tum = y => { const s = Math.max(0, (y - 1.35) / 1.4); return 1 - .1 * s * s; };
  const right = [];
  for (let i = 0; i <= SIDE; i++) right.push([w, yb + (yt - r - yb) * i / SIDE]);
  for (let i = 1; i <= ARC; i++) { const a = i / ARC * Math.PI / 2; right.push([w - r + r * Math.cos(a), yt - r + r * Math.sin(a)]); }
  for (const [z, y] of right) pts.push([z * tum(y), y]);
  const zt = pts[pts.length - 1][0];
  for (let i = 1; i < TOP; i++) { const u = 1 - 2 * i / TOP; pts.push([zt * u, yt + .035 * (1 - u * u)]); }
  for (let i = right.length - 1; i >= 0; i--) pts.push([-pts[i][0], pts[i][1]]);
  return pts;
}

function canvas(w, h, draw) {
  const c = document.createElement("canvas"); c.width = w; c.height = h;
  draw(c.getContext("2d"), w, h);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  return t;
}
const poly = (g, pts, fill, stroke, lw) => {
  g.beginPath(); pts.forEach((p, i) => g[i ? "lineTo" : "moveTo"](...p)); g.closePath();
  if (fill) { g.fillStyle = fill; g.fill(); } if (stroke) { g.strokeStyle = stroke; g.lineWidth = lw; g.stroke(); }
};
function glass(g, x0, y0, x1, y1) {
  const l = g.createLinearGradient(x0, y0, x1, y1);
  l.addColorStop(0, "#5C6B80"); l.addColorStop(.35, "#2E384A"); l.addColorStop(1, "#1C2331"); return l;
}

// --- texturas do casco (coordenadas em unidades do modelo) ---
const S = 480;
function sideTex(logo, mirror) {
  return canvas(Math.round(6.2 * S), Math.round(2.6 * S), (g, W, H) => {
    const X = x => (x + 3.1) * S, Y = y => H - (y - .3) * S, P = a => a.map(([x, y]) => [X(x), Y(y)]);
    g.fillStyle = YEL; g.fillRect(0, 0, W, H);
    g.lineJoin = "round";
    const seam = (a, w = 3) => { g.beginPath(); a.forEach(([x, y], i) => g[i ? "lineTo" : "moveTo"](X(x), Y(y))); g.strokeStyle = SEAM; g.lineWidth = w; g.stroke();
      g.strokeStyle = "rgba(255,247,170,.75)"; g.lineWidth = w * .6; g.translate(2.5, 2.5); g.stroke(); g.translate(-2.5, -2.5); };
    // vincos longitudinais
    seam([[-1, 2.36], [2.95, 2.36]], 2.5); seam([[-2.6, 1.28], [2.95, 1.28]], 2.5);
    // porta dianteira, porta de correr, painel traseiro
    seam([[-1.98, .98], [-1.94, 1.5], [-1.3, 2.36], [-.96, 2.4], [-.96, .46]]);
    seam([[-.84, .5], [-.84, 2.42], [.62, 2.42], [.62, .5]]);
    seam([[2.86, .6], [2.86, 2.5]]);
    g.strokeStyle = SEAM; g.lineWidth = 2.5; g.beginPath(); g.roundRect(X(-.66), Y(2.26), 1.14 * S, .86 * S, 34); g.stroke();
    g.beginPath(); g.roundRect(X(.76), Y(2.26), 1.94 * S, .86 * S, 34); g.stroke();
    // vidro lateral
    poly(g, P([[-1.82, 1.56], [-1.24, 2.28], [-1.02, 2.3], [-1.02, 1.5], [-1.74, 1.47]]), glass(g, X(-1.8), Y(2.3), X(-1), Y(1.5)), "#171B27", 11);
    g.strokeStyle = "#171B27"; g.lineWidth = 9; g.beginPath(); g.moveTo(X(-1.6), Y(1.49)); g.lineTo(X(-1.6), Y(1.83)); g.stroke();
    // maçanetas
    g.fillStyle = DARK; for (const x of [-1.2, -.76]) { g.beginPath(); g.roundRect(X(x), Y(1.2), .2 * S, .05 * S, 10); g.fill(); }
    // friso escuro, para-choques
    g.fillRect(X(-2.5), Y(.92), 5.6 * S, .17 * S);
    g.fillStyle = "#3A4056"; g.fillRect(X(-2.5), Y(.92), 5.6 * S, 4);
    poly(g, P([[-3.1, .3], [-3.1, .86], [-2.62, .9], [-2.5, .72], [-2.5, .3]]), DARK);
    poly(g, P([[2.08, .3], [2.08, .62], [2.66, .72], [3.1, .76], [3.1, .3]]), DARK);
    // caixas de roda
    for (const a of ARCHES) {
      g.strokeStyle = SEAM; g.lineWidth = 4; g.beginPath(); g.arc(X(a), Y(YB), (AR + .12) * S, Math.PI, 0); g.stroke();
      g.strokeStyle = YEL; g.lineWidth = .1 * S; g.beginPath(); g.arc(X(a), Y(YB), (AR + .055) * S, Math.PI, 0); g.stroke();
      g.strokeStyle = "#14171F"; g.lineWidth = 14; g.beginPath(); g.arc(X(a), Y(YB), AR * S + 4, Math.PI, 0); g.stroke();
    }
    // farol e lanterna
    poly(g, P([[-3.1, .95], [-3.1, 1.16], [-2.62, 1.3], [-2.72, 1.06]]), "#E8EDF2", "#555C6C", 5);
    g.fillStyle = "#C8202B"; g.beginPath(); g.roundRect(X(2.9), Y(1.75), .2 * S, .75 * S, 10); g.fill();
    g.fillStyle = "#F4E9E4"; g.fillRect(X(2.9), Y(1.42), .2 * S, .14 * S);
    // logo
    const lw = 2.62 * S, lh = lw * .4, lx = X(-.62), ly = Y(2.25);
    g.save(); if (mirror) { g.translate(lx * 2 + lw, 0); g.scale(-1, 1); } g.drawImage(logo, lx, ly, lw, lh); g.restore();
  });
}
const topTex = () => canvas(Math.round(6.2 * 330), Math.round(2.2 * 330), (g, W, H) => {
  const s = 330, X = x => (x + 3.1) * s, Z = z => (z + 1.1) * s, P = a => a.map(([x, z]) => [X(x), Z(z)]);
  g.fillStyle = YEL; g.fillRect(0, 0, W, H); g.lineCap = "round";
  for (let i = -3; i <= 3; i++) for (const [c, o] of [[SEAM, 0], ["#FFF08A", 4]]) {
    g.strokeStyle = c; g.globalAlpha = .55; g.lineWidth = 4; g.beginPath(); g.moveTo(X(-.55), Z(i * .2) + o); g.lineTo(X(2.65), Z(i * .2) + o); g.stroke();
  }
  g.globalAlpha = 1;
  poly(g, P([[-2.08, -.86], [-2.14, -.4], [-2.16, 0], [-2.14, .4], [-2.08, .86], [-1.42, .74], [-1.38, 0], [-1.42, -.74]]), glass(g, X(-1.4), 0, X(-2.1), 0), "#171B27", 12);
  g.globalAlpha = .13; poly(g, P([[-2.1, .05], [-2.1, .4], [-1.42, .62], [-1.42, .4]]), "#fff"); g.globalAlpha = 1;
  g.strokeStyle = "#10131B"; g.lineWidth = 8; for (const z of [-.62, .08]) { g.beginPath(); g.moveTo(X(-2.12), Z(z + .6)); g.lineTo(X(-2.0), Z(z)); g.stroke(); }
  g.fillStyle = DARK; for (const z of [-.68, .34]) { g.beginPath(); g.roundRect(X(-2.5), Z(z), .16 * s, .34 * s, 8); g.fill(); }
  g.strokeStyle = SEAM; g.lineWidth = 4; g.beginPath(); g.moveTo(X(-2.9), Z(-.66)); g.lineTo(X(-2.3), Z(-.9)); g.moveTo(X(-2.9), Z(.66)); g.lineTo(X(-2.3), Z(.9)); g.stroke();
});
const frontTex = () => canvas(1056, 528, (g, W, H) => {
  const s = 480, X = z => (z + 1.1) * s, Y = y => H - (y - .3) * s;
  g.fillStyle = YEL; g.fillRect(0, 0, W, H);
  g.fillStyle = DARK; g.fillRect(0, Y(.82), W, H);
  poly(g, [[X(-.56), Y(1.1)], [X(.56), Y(1.1)], [X(.46), Y(.86)], [X(-.46), Y(.86)]], "#1B1F2B", "#3A4056", 8);
  g.strokeStyle = "#4A5168"; g.lineWidth = 9; for (const y of [.92, .98, 1.04]) { g.beginPath(); g.moveTo(X(-.48), Y(y)); g.lineTo(X(.48), Y(y)); g.stroke(); }
  for (const m of [-1, 1]) poly(g, [[X(m * .6), Y(1.07)], [X(m * 1), Y(1.2)], [X(m * 1), Y(.92)], [X(m * .62), Y(.88)]], "#F1F5F8", "#555C6C", 6);
  g.fillStyle = "#11141C"; g.fillRect(X(-.4), Y(.62), .8 * s, .1 * s);
  g.fillStyle = "#DDE3EA"; for (const m of [-.72, .72]) { g.beginPath(); g.arc(X(m), Y(.58), 22, 0, 7); g.fill(); }
});
const rearTex = () => canvas(1056, 1200, (g, W, H) => {
  const s = 480, X = z => (1.1 - z) * s, Y = y => H - (y - .3) * s;
  g.fillStyle = YEL; g.fillRect(0, 0, W, H);
  g.strokeStyle = SEAM; g.lineWidth = 5; g.beginPath(); g.moveTo(X(0), Y(2.6)); g.lineTo(X(0), Y(.72)); g.stroke();
  g.fillStyle = DARK; g.fillRect(0, Y(.72), W, H);
  for (const m of [-1, 1]) { g.fillStyle = glass(g, 0, Y(2.35), 0, Y(1.6)); g.beginPath(); g.roundRect(X(m * .4) - .28 * s, Y(2.35), .56 * s, .6 * s, 24); g.fill();
    g.fillStyle = "#C8202B"; g.beginPath(); g.roundRect(X(m * .9) - .07 * s, Y(1.75), .14 * s, .75 * s, 10); g.fill(); }
});

// --- tampas: o que cada etapa enxerga por dentro ---
const MONO = "500 {}px 'JetBrains Mono', ui-monospace, monospace", mono = n => MONO.replace("{}", n);
const CAP = [
  null,
  g => { // Consenso: três fontes concordando
    const c = [[270, 330], [690, 330], [480, 650]];
    g.strokeStyle = "#8F98E8"; g.lineWidth = 12; poly(g, c, null, "#8F98E8", 12);
    for (const [x, y] of c) { g.fillStyle = "#FFE600"; g.beginPath(); g.arc(x, y, 104, 0, 7); g.fill();
      g.strokeStyle = NAVY; g.lineWidth = 26; g.lineCap = g.lineJoin = "round"; g.beginPath(); g.moveTo(x - 44, y + 4); g.lineTo(x - 10, y + 38); g.lineTo(x + 48, y - 34); g.stroke(); }
  },
  g => { // Campanha: grafo de infraestrutura
    const n = [[480, 500, 78], [210, 300, 46], [700, 250, 54], [770, 560, 40], [610, 800, 50], [260, 740, 58], [420, 220, 30]];
    const e = [[0, 1], [0, 2], [0, 3], [0, 4], [0, 5], [1, 6], [2, 6], [2, 3], [4, 5]];
    g.strokeStyle = "#8F98E8"; g.lineWidth = 10; for (const [a, b] of e) { g.beginPath(); g.moveTo(n[a][0], n[a][1]); g.lineTo(n[b][0], n[b][1]); g.stroke(); }
    n.forEach(([x, y, r], i) => { g.fillStyle = i ? "#F5F4F0" : "#FFE600"; g.beginPath(); g.arc(x, y, r, 0, 7); g.fill(); });
  },
  g => { // Lab RAM: despejo hexadecimal
    const b = "cf fa ed fe 07 00 00 01 03 00 00 00 02 00 00 00 63 75 72 6c 20 2d 73 4c 20 7c 20 6f 73 61 73 63 72 69 70 74 00 2f 74 6d 70 2f 6b 79".split(" ");
    g.font = mono(62); b.slice(0, 45).forEach((h, i) => { g.fillStyle = i >= 16 && i < 36 ? "#FFE600" : "#A9B0EA"; g.fillText(h, 150 + (i % 5) * 136, 190 + Math.floor(i / 5) * 84); });
  },
  g => { // SOC: a regra pronta
    g.font = mono(46);
    ["rule phexia {", "  strings:", "    $a = \"osascript\"", "    $b = \"kys[.]li\"", "  condition:", "    all of them", "}"].forEach((t, i) => { g.fillStyle = /\$|rule/.test(t) ? "#FFE600" : "#C9CEF4"; g.fillText(t, 130, 270 + i * 88); });
  },
];
function capTex(i) {
  return canvas(960, 1080, (g, W, H) => { g.fillStyle = NAVY; g.fillRect(0, 0, W, H); if (CAP[i]) CAP[i](g); });
}

function wheel() {
  const w = new THREE.Group();
  const tyre = new THREE.Mesh(new THREE.LatheGeometry([[.25, -.13], [.37, -.15], [.415, -.11], [.425, 0], [.415, .11], [.37, .15], [.25, .13]].map(p => new THREE.Vector2(...p)), 56), new THREE.MeshStandardMaterial({ color: "#1B1D24", roughness: .85 }));
  const rim = canvas(512, 512, g => {
    g.fillStyle = "#AEB4BF"; g.fillRect(0, 0, 512, 512); g.strokeStyle = "#E4E7EC"; g.lineWidth = 16; g.beginPath(); g.arc(256, 256, 238, 0, 7); g.stroke();
    g.fillStyle = "#23262F"; for (let i = 0; i < 12; i++) { const a = i * Math.PI / 6; g.beginPath(); g.arc(256 + 172 * Math.cos(a), 256 + 172 * Math.sin(a), 25, 0, 7); g.fill(); }
    g.beginPath(); g.arc(256, 256, 88, 0, 7); g.fill(); g.fillStyle = "#3A3F4D"; g.beginPath(); g.arc(256, 256, 52, 0, 7); g.fill();
  });
  const disc = new THREE.Mesh(new THREE.CylinderGeometry(.27, .27, .22, 40), [new THREE.MeshStandardMaterial({ color: "#777C88", metalness: .6, roughness: .4 }), new THREE.MeshStandardMaterial({ map: rim, metalness: .45, roughness: .38 }), new THREE.MeshStandardMaterial({ map: rim, metalness: .45, roughness: .38 })]);
  w.add(tyre, disc); w.rotation.x = Math.PI / 2;
  const spin = new THREE.Group(); spin.add(w); return spin;
}

export async function buildVan() {
  const logo = new Image(); logo.src = logoUrl; await logo.decode();

  const xs = new Set(CUTS);
  for (let x = -3.06; x < 3; x += .075) xs.add(+x.toFixed(4));
  for (let i = 0; i < 8; i++) xs.add(-3.06 + i * .02), xs.add(2.84 + i * .022);
  for (const a of ARCHES) for (let i = 0; i <= 26; i++) xs.add(a - AR * Math.cos(Math.PI * i / 26));
  const X = [...xs].filter(x => x >= -3.06 && x <= 3).sort((a, b) => a - b).filter((x, i, a) => !i || x - a[i - 1] > 1e-4 || CUTS.includes(x));
  const R = X.map(ring), n = R[0].length;

  // normais suaves calculadas na malha inteira, antes de fatiar
  const at = (s, r) => new THREE.Vector3(X[s], R[s][r][1], R[s][r][0]);
  const N = X.map((x, s) => R[s].map((_, r) => {
    let a = Math.max(0, s - 1), b = Math.min(X.length - 1, s + 1);
    const du = at(b, r).sub(at(a, r)), dv = at(s, Math.min(n - 1, r + 1)).sub(at(s, Math.max(0, r - 1)));
    if (r <= SIDE - 1 || r >= n - SIDE) { // laterais: a caixa de roda não deve entortar a normal
      const d = half(x + .02) - half(x - .02); return new THREE.Vector3(-d / .04, Math.max(0, R[s][r][1] - 1.35) * .1, 1).multiply(new THREE.Vector3(1, 1, r < n / 2 ? 1 : -1)).normalize();
    }
    return du.cross(dv).normalize().multiplyScalar(-1);
  }));
  // orientação: garante que o teto aponte para cima
  const mid = N[Math.floor(X.length / 2)][Math.floor(n / 2)]; if (mid.y < 0) for (const row of N) row.forEach((v, r) => { if (!(r <= SIDE - 1 || r >= n - SIDE)) v.negate(); });

  const paint = map => new THREE.MeshPhysicalMaterial({ map, roughness: .42, clearcoat: .7, clearcoatRoughness: .16, envMapIntensity: .75, side: THREE.DoubleSide });
  const mats = [paint(sideTex(logo, false)), paint(sideTex(logo, true)), paint(topTex()), paint(frontTex()), paint(rearTex())];
  const uv = [
    p => [(p.x + 3.1) / 6.2, (p.y - .3) / 2.6], p => [(p.x + 3.1) / 6.2, (p.y - .3) / 2.6],
    p => [(p.x + 3.1) / 6.2, 1 - (p.z + 1.1) / 2.2], p => [(p.z + 1.1) / 2.2, (p.y - .3) / 1.1], p => [(1.1 - p.z) / 2.2, (p.y - .3) / 2.5],
  ];
  const slices = [], wheels = [], edges = [];
  for (let i = 0; i < 5; i++) {
    const s0 = X.indexOf(CUTS[i]), s1 = X.indexOf(CUTS[i + 1]), cx = (CUTS[i] + CUTS[i + 1]) / 2;
    const buckets = mats.map(() => ({ p: [], n: [], u: [] }));
    const push = (b, s, r) => { const P = at(s, r), v = N[s][r], t = uv[b](P); buckets[b].p.push(P.x - cx, P.y, P.z); buckets[b].n.push(v.x, v.y, v.z); buckets[b].u.push(...t); };
    for (let s = s0; s < s1; s++) for (let r = 0; r < n - 1; r++) {
      const v = N[s][r].clone().add(N[s + 1][r + 1]).normalize(), side = r < SIDE + 3 ? 0 : r >= n - SIDE - 4 ? 1 : 2;
      const b = v.x < -.62 && X[s] < -2.85 && v.y < .6 ? 3 : side;
      push(b, s, r); push(b, s + 1, r); push(b, s + 1, r + 1); push(b, s, r); push(b, s + 1, r + 1); push(b, s, r + 1);
    }
    const g = new THREE.Group();
    const add = (b, k) => { if (!b.p.length) return; const q = new THREE.BufferGeometry();
      q.setAttribute("position", new THREE.Float32BufferAttribute(b.p, 3)); q.setAttribute("normal", new THREE.Float32BufferAttribute(b.n, 3)); q.setAttribute("uv", new THREE.Float32BufferAttribute(b.u, 2));
      const m = new THREE.Mesh(q, mats[k]); m.castShadow = true; g.add(m); };
    buckets.forEach(add);
    // tampas
    const cap = (s, dir, mat, uvf) => {
      const p = [], u = [], no = [], c = new THREE.Vector3(X[s] - cx, (floor(X[s]) + top(X[s])) / 2, 0), ringP = R[s].map(([z, y]) => new THREE.Vector3(X[s] - cx, y, z));
      for (let r = 0; r < n; r++) for (const v of [c, ringP[r], ringP[(r + 1) % n]]) { p.push(v.x, v.y, v.z); no.push(dir, 0, 0); u.push(...uvf(v)); }
      const q = new THREE.BufferGeometry(); q.setAttribute("position", new THREE.Float32BufferAttribute(p, 3)); q.setAttribute("normal", new THREE.Float32BufferAttribute(no, 3)); q.setAttribute("uv", new THREE.Float32BufferAttribute(u, 2));
      g.add(new THREE.Mesh(q, mat));
    };
    const inner = k => new THREE.MeshBasicMaterial({ map: capTex(k), side: THREE.DoubleSide, toneMapped: false });
    cap(s0, -1, i ? inner(i) : mats[3], i ? v => [(v.z + 1) / 2, (v.y - .4) / 2.35] : uv[3]);
    cap(s1, 1, i < 4 ? inner(0) : mats[4], i < 4 ? v => [(1 - v.z) / 2, (v.y - .4) / 2.35] : uv[4]);
    // borda de chapa: contorno amarelo claro em volta do corte
    for (const [s, on] of [[s0, i > 0], [s1, i < 4]]) if (on) {
      const path = new THREE.CatmullRomCurve3(R[s].map(([z, y]) => new THREE.Vector3(X[s] - cx, y, z * .985)), false, "catmullrom", .05);
      const edge = new THREE.Mesh(new THREE.TubeGeometry(path, 140, .028, 6), new THREE.MeshStandardMaterial({ color: "#FFE45C", roughness: .4 }));
      g.add(edge); edges.push(edge);
    }
    // assoalho
    const len = CUTS[i + 1] - CUTS[i], fl = new THREE.Mesh(new THREE.BoxGeometry(len * .985, .1, 1.3), new THREE.MeshStandardMaterial({ color: "#1B1F2B", roughness: .8 }));
    fl.position.y = .44; g.add(fl);
    const ax = i === 0 ? ARCHES[0] : i === 3 ? ARCHES[1] : null;
    if (ax !== null) {
      const well = new THREE.Mesh(new THREE.CylinderGeometry(AR, AR, 1.9, 40, 1, true, -Math.PI / 2, Math.PI), new THREE.MeshStandardMaterial({ color: "#14171F", roughness: 1, side: THREE.DoubleSide }));
      well.rotation.set(Math.PI / 2, 0, 0); well.rotation.order = "ZXY"; well.geometry.rotateY(Math.PI / 2); well.position.set(ax - cx, YB, 0); g.add(well);
      for (const z of [.82, -.82]) { const w = wheel(); w.position.set(ax - cx, .425, z); g.add(w); wheels.push(w); }
    }
    if (i === 0) for (const z of [1, -1]) {
      const m = new THREE.Mesh(new THREE.CapsuleGeometry(.1, .2, 6, 16), new THREE.MeshStandardMaterial({ color: DARK, roughness: .5 }));
      m.scale.set(.75, 1, .8); m.position.set(-1.84 - cx, 1.72, z * 1.17); g.add(m);
      const arm = new THREE.Mesh(new THREE.BoxGeometry(.08, .07, .24), m.material); arm.position.set(-1.8 - cx, 1.6, z * 1.04); g.add(arm);
    }
    g.userData.cx = cx; slices.push(g);
  }
  return { slices, wheels, edges };
}
