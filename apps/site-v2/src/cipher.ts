// The hero's ground: a field of ciphertext. Glyphs change all the time, runs of them carry a pulse across like a
// call on its way to the gateway, and the pointer stirs whatever is near it. Nothing in the field ever resolves
// into a readable value, which is the point of the product.
import { onMotion, still } from "./motion";
import { onTheme } from "./theme";

const GLYPHS = "0123456789abcdef";
const CW = 20;
const CH = 26;

interface Pulse {
  row: number;
  col: number;
  speed: number;
}

export function cipher(canvas: HTMLCanvasElement | null) {
  const ctx = canvas?.getContext("2d");
  if (!canvas || !ctx) return;

  let cols = 0;
  let rows = 0;
  let glyph = new Uint8Array(0);
  let base = new Float32Array(0);
  let heat = new Float32Array(0);
  let pulses: Pulse[] = [];
  let ink = "#1c1b19";
  let brand = "#007a73";
  let visible = true;
  let frame = 0;
  let last = 0;
  const pointer = { x: -1e4, y: -1e4, live: false };

  const colours = () => {
    const css = getComputedStyle(document.documentElement);
    ink = css.getPropertyValue("--foreground").trim() || ink;
    brand = css.getPropertyValue("--brand").trim() || brand;
  };

  const cell = (i: number) => {
    const x = (i % cols) * CW;
    const y = Math.floor(i / cols) * CH;
    const h = heat[i] ?? 0;
    ctx.clearRect(x, y, CW, CH);
    ctx.globalAlpha = Math.min(1, (base[i] ?? 0) + h * 0.85);
    ctx.fillStyle = h > 0.08 ? brand : ink;
    ctx.fillText(GLYPHS[glyph[i] ?? 0] ?? "0", x + CW / 2, y + CH / 2);
  };

  const all = () => {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    for (let i = 0; i < glyph.length; i++) cell(i);
  };

  const size = () => {
    const box = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(box.width * dpr);
    canvas.height = Math.round(box.height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.font = '500 13px "Azeret Mono", ui-monospace, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    cols = Math.ceil(box.width / CW);
    rows = Math.ceil(box.height / CH);
    const n = cols * rows;
    glyph = new Uint8Array(n);
    base = new Float32Array(n);
    heat = new Float32Array(n);
    for (let i = 0; i < n; i++) {
      glyph[i] = Math.floor(Math.random() * 16);
      // Most of the field is faint; a few glyphs stand a little brighter, so it reads as text and not as a tint.
      base[i] = Math.random() < 0.1 ? 0.26 + Math.random() * 0.2 : 0.06 + Math.random() * 0.11;
    }
    pulses = [];
    all();
  };

  const launch = () => {
    if (rows === 0) return;
    pulses.push({ row: Math.floor(Math.random() * rows), col: -1, speed: 26 + Math.random() * 30 });
  };

  const tick = (now: number) => {
    frame = 0;
    const dt = Math.min(0.05, (now - last) / 1000 || 0.016);
    last = now;
    const n = glyph.length;
    const dirty = new Set<number>();

    // Glyphs churn.
    for (let k = 0; k < Math.ceil(n * 0.012); k++) {
      const i = Math.floor(Math.random() * n);
      glyph[i] = Math.floor(Math.random() * 16);
      dirty.add(i);
    }

    // Pulses run along their rows and leave a tail of heat.
    if (pulses.length < 5 && Math.random() < dt * 1.4) launch();
    for (const p of pulses) {
      const before = Math.floor(p.col);
      p.col += p.speed * dt;
      for (let c = Math.max(0, before + 1); c <= Math.min(cols - 1, Math.floor(p.col)); c++) {
        const i = p.row * cols + c;
        heat[i] = 1;
        glyph[i] = Math.floor(Math.random() * 16);
      }
    }
    pulses = pulses.filter((p) => p.col < cols + 2);

    // The pointer stirs what is near it.
    if (pointer.live) {
      const R = 120;
      const c0 = Math.max(0, Math.floor((pointer.x - R) / CW));
      const c1 = Math.min(cols - 1, Math.floor((pointer.x + R) / CW));
      const r0 = Math.max(0, Math.floor((pointer.y - R) / CH));
      const r1 = Math.min(rows - 1, Math.floor((pointer.y + R) / CH));
      for (let r = r0; r <= r1; r++)
        for (let c = c0; c <= c1; c++) {
          const d = Math.hypot(c * CW + CW / 2 - pointer.x, r * CH + CH / 2 - pointer.y);
          if (d > R) continue;
          const i = r * cols + c;
          const want = (1 - d / R) * 0.9;
          if ((heat[i] ?? 0) < want) heat[i] = want;
          if (Math.random() < 0.25) glyph[i] = Math.floor(Math.random() * 16);
        }
    }

    for (let i = 0; i < n; i++) {
      const h = heat[i] ?? 0;
      if (h <= 0) continue;
      heat[i] = h < 0.02 ? 0 : h * Math.exp(-dt * 2.6);
      dirty.add(i);
    }
    dirty.forEach(cell);
    run();
  };

  const run = () => {
    if (frame || !visible || still()) return;
    last = performance.now();
    frame = requestAnimationFrame(tick);
  };

  const hero = canvas.parentElement ?? canvas;
  hero.addEventListener("pointermove", (e) => {
    const box = canvas.getBoundingClientRect();
    pointer.x = e.clientX - box.left;
    pointer.y = e.clientY - box.top;
    pointer.live = e.pointerType !== "touch";
  });
  hero.addEventListener("pointerleave", () => (pointer.live = false));

  // Joining the list sends a burst of calls across the field.
  window.addEventListener("ls:joined", () => {
    for (let r = 0; r < rows; r += 2) pulses.push({ row: r, col: -Math.random() * 14, speed: 60 + Math.random() * 50 });
    run();
  });

  new IntersectionObserver(([entry]) => {
    visible = entry?.isIntersecting ?? true;
    run();
  }).observe(canvas);
  new ResizeObserver(() => {
    size();
    run();
  }).observe(canvas);
  onMotion(run);
  onTheme(() => {
    colours();
    all();
  });

  colours();
  size();
  void document.fonts.ready.then(all);
  run();
}
