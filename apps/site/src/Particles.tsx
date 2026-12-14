import { useEffect, useRef, type RefObject } from "react";
import { useScene } from "./scene";

// The hero's mark made of points: about two thousand of them fly in from all over the picture and settle into the
// Locksmith vault mark, float over the picture for a while every 14 s and gather again. The pointer pushes them aside. Open (after joining the
// waiting list) they settle into the open mark: the ring turned a twelfth and the bolts withdrawn. The geometry is
// the kit's mark (viewBox 120, centre 60), drawn to an offscreen canvas and read back as points.

const C = 60;
const P = (r: number, a: number) => [C + r * Math.cos((a * Math.PI) / 180), C + r * Math.sin((a * Math.PI) / 180)];
const arc = (r: number, a0: number, a1: number) => {
  const [x0, y0] = P(r, a0);
  const [x1, y1] = P(r, a1);
  return `M${x0} ${y0}A${r} ${r} 0 0 1 ${x1} ${y1}`;
};
const segs = (n: number, gap: number, off: number) =>
  Array.from({ length: n }, (_, i) => [off + (i * 360) / n + gap / 2, off + ((i + 1) * 360) / n - gap / 2] as const);
const OUTER = segs(6, 20, -90);
const INNER = segs(6, 22, -60);
const BOLTS = Array.from({ length: 6 }, (_, i) => -90 + i * 60);
const STEP = 1.5;
const PERIOD = 14;
// The mark is 84% of the plate it sits on.
const MARK = 0.84;

type Target = { x: number; y: number; bolt: boolean };
// A dot's place in the mark, and its place in the scatter as a fraction of the canvas.
type Dot = {
  x: number;
  y: number;
  vx: number;
  vy: number;
  t: Target;
  seed: number;
  fx: number;
  fy: number;
  fresh: boolean;
};
// Dust: free points drifting across the whole hero, behind the words and the mark, never part of the mark.
const DUST = Array.from({ length: 420 }, () => ({
  // Uniform here; `across` places it (mostly on the right, or around the middle on a phone).
  fx: Math.random(),
  fy: Math.random(),
  speed: 0.004 + Math.random() * 0.01,
  seed: Math.random() * Math.PI * 2,
  size: 1 + Math.random() * 1.4,
}));

// A phone stacks the hero, so the mark sits in the middle: the points gather round it there instead of on the right.
const PHONE = 640;
/** Where a uniform `u` lands across the hero: leaning right by `lean` on a wide screen, around the middle on a phone. */
const across = (u: number, w: number, lean: number) => (w < PHONE ? around(u, 0.5) : Math.pow(u, lean));
/** A uniform `u` pulled toward `c`, most points near it and a few out to either edge. */
const around = (u: number, c: number) => {
  const s = 2 * u - 1;
  const k = Math.sign(s) * Math.pow(Math.abs(s), 1.8);
  return c + k * (k < 0 ? c : 1 - c);
};

function sample(open: boolean): Target[] {
  const N = 240;
  const s = N / 120;
  const c = document.createElement("canvas");
  c.width = c.height = N;
  const x = c.getContext("2d");
  if (!x) return [];
  x.scale(s, s);
  x.lineWidth = 7;
  // The bolts first, in pure green to tell them apart when reading back; the rings are painted over them, as in the
  // kit's mark.
  x.strokeStyle = "#0f0";
  for (const a of BOLTS) {
    const [x0, y0] = P(25, a);
    const [x1, y1] = P(25 + 27 * (open ? 0.3 : 1), a);
    x.beginPath();
    x.moveTo(x0!, y0!);
    x.lineTo(x1!, y1!);
    x.stroke();
  }
  x.strokeStyle = "#fff";
  const turn = open ? 30 : 0;
  for (const [a, b] of OUTER) x.stroke(new Path2D(arc(42, a + turn, b + turn)));
  for (const [a, b] of INNER) x.stroke(new Path2D(arc(25, a, b)));
  x.fillStyle = "#fff";
  x.beginPath();
  x.arc(60, 56, 8.5, 0, Math.PI * 2);
  x.fill();
  x.fill(new Path2D("M55.5 59L53 74H67L64.5 59Z"));
  const d = x.getImageData(0, 0, N, N).data;
  const out: Target[] = [];
  for (let y = 0; y < 120; y += STEP)
    for (let xx = 0; xx < 120; xx += STEP) {
      const i = (Math.round(y * s) * N + Math.round(xx * s)) * 4;
      if (d[i + 3]! > 128) out.push({ x: xx, y, bolt: d[i]! < 100 });
    }
  return out;
}

const smooth = (a: number, b: number, x: number) => {
  const t = Math.max(0, Math.min(1, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};

/** `anchor` is the box the mark sits in; the canvas may be larger, and the scatter fills all of it. */
export function Particles({ open, anchor }: { open: boolean; anchor: RefObject<HTMLElement | null> }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const dots = useRef<Dot[]>([]);
  const trail = useRef<{
    dots: { x: number; y: number; vx: number; vy: number; life: number; max: number; brand: boolean }[];
    last?: [number, number];
  }>({ dots: [] });
  const isOpen = useRef(open);
  useEffect(() => {
    isOpen.current = open;
    const targets = sample(open);
    if (!targets.length) return;
    const have = dots.current;
    // First time, every dot starts scattered; after that, dots keep their place and take new targets.
    dots.current = targets.map((t, i) => {
      const d = have[i];
      return d
        ? { ...d, t }
        : {
            x: 0,
            y: 0,
            vx: 0,
            vy: 0,
            t,
            seed: Math.random() * Math.PI * 2,
            fx: Math.random(), // uniform; placed toward the mark when drawn
            fy: Math.random(),
            fresh: true,
          };
    });
  }, [open]);

  useScene(ref, ({ ctx, w, h, t, dt, pointer, colors }) => {
    // The pointer's own trail: dots shed along its path, anywhere in the hero, that drift apart and fade.
    const tr = trail.current;
    if (dt && pointer.over) {
      const [lx, ly] = tr.last ?? [pointer.x, pointer.y];
      const dist = Math.hypot(pointer.x - lx, pointer.y - ly);
      const n = Math.min(10, Math.floor(dist / 3));
      for (let i = 0; i < n; i++) {
        const f = Math.random();
        const life = 0.6 + Math.random() * 0.7;
        tr.dots.push({
          x: lx + (pointer.x - lx) * f + (Math.random() - 0.5) * 6,
          y: ly + (pointer.y - ly) * f + (Math.random() - 0.5) * 6,
          vx: (Math.random() - 0.5) * 24,
          vy: (Math.random() - 0.5) * 24 - 8,
          life,
          max: life,
          brand: Math.random() < 0.7,
        });
      }
      tr.last = [pointer.x, pointer.y];
    } else tr.last = undefined;
    if (tr.dots.length > 400) tr.dots.splice(0, tr.dots.length - 400);
    for (let i = tr.dots.length - 1; i >= 0; i--) {
      const d = tr.dots[i]!;
      d.life -= dt;
      if (d.life <= 0 || !dt) {
        tr.dots.splice(i, 1);
        continue;
      }
      d.x += d.vx * dt;
      d.y += d.vy * dt;
      d.vx *= 0.96;
      d.vy *= 0.96;
      const a = d.life / d.max;
      ctx.globalAlpha = a;
      ctx.fillStyle = d.brand ? (colors.dark ? colors.brand : colors.accent) : colors.ink;
      const sz = 1.2 + a * 1.4;
      ctx.fillRect(d.x - sz / 2, d.y - sz / 2, sz, sz);
    }
    ctx.globalAlpha = 1;

    const box = anchor.current;
    if (!box) return;
    // Where the mark sits inside the canvas: the anchor's box, the mark 84% of it.
    const cr = ctx.canvas.getBoundingClientRect();
    const vr = box.getBoundingClientRect();
    const unit = (vr.width * MARK) / 120;
    const offX = vr.left - cr.left + (vr.width * (1 - MARK)) / 2;
    const offY = vr.top - cr.top + (vr.width * (1 - MARK)) / 2;
    const toX = (fx: number) => (fx * w - offX) / unit;
    const toY = (fy: number) => (fy * h - offY) / unit;
    // The scatter covers the whole hero but leans toward the mark: to the right, or on a phone round its middle,
    // with some above and below it.
    const cy = (vr.top - cr.top + vr.height / 2) / h;
    const phone = w < PHONE;
    const px = (pointer.x - offX) / unit;
    const py = (pointer.y - offY) / unit;

    // Open, the mark stays together.
    // One 14 s turn: the mark holds (about 6 s), the dots drift out (1 s), float over the picture (about 4 s), and
    // gather back into the mark (about 2 s). The page opens with the dots floating, so they gather soon after load.
    const p = ((t + PERIOD * 0.62) % PERIOD) / PERIOD;
    const burst = isOpen.current ? 0 : smooth(0.45, 0.53, p) * (1 - smooth(0.82, 0.97, p));
    // Fuller points on a light page: thin ones antialias into a pale wash on the light ground.
    const size = Math.max(colors.dark ? 1.2 : 1.6, STEP * unit * (colors.dark ? 0.62 : 0.82));
    for (const d of dots.current) {
      // In the burst every dot flies to its own place anywhere in the picture.
      const sx = toX(across(d.fx, w, 0.25) + 0.04 * Math.sin(t * 0.35 + d.seed));
      const sy = toY((phone ? around(d.fy, cy) : d.fy) + 0.04 * Math.cos(t * 0.3 + d.seed * 1.7));
      if (d.fresh) {
        d.fresh = false;
        d.x = sx;
        d.y = sy;
      }
      const tx = d.t.x + (sx - d.t.x) * burst;
      const ty = d.t.y + (sy - d.t.y) * burst;
      if (!dt) {
        // A still frame: every dot in its place.
        d.x = tx;
        d.y = ty;
      } else {
        // The pointer parts the dots in a small circle (about 28 px); they keep their colour.
        const k = Math.min(1, dt * 60);
        const reach = 28 / unit;
        const dx = d.x - px;
        const dy = d.y - py;
        const dist = Math.hypot(dx, dy);
        if (pointer.over && dist < reach) {
          const f = (1 - dist / reach) * 0.5 * k;
          d.vx += (dx / (dist + 0.01)) * f;
          d.vy += (dy / (dist + 0.01)) * f;
        }
        d.vx = (d.vx + (tx - d.x) * 0.035 * k) * Math.pow(0.86, k);
        d.vy = (d.vy + (ty - d.y) * 0.035 * k) * Math.pow(0.86, k);
        d.x += d.vx * k;
        d.y += d.vy * k;
      }
      // A faint shimmer, so the settled mark still breathes.
      const shimmer = Math.sin(t * 2 + d.seed * 3);
      // On a light page a point is pale while it floats, so the scatter stays quiet behind the words, and grows
      // strong as it reaches its place in the mark; the bolts take the darker brand text colour for contrast.
      const near = colors.dark ? 1 : Math.max(0, 1 - Math.hypot(d.x - d.t.x, d.y - d.t.y) / 8);
      ctx.globalAlpha = colors.dark ? 0.72 + 0.28 * shimmer : 0.42 + 0.48 * near + 0.1 * near * shimmer;
      ctx.fillStyle = d.t.bolt ? (colors.dark ? colors.brand : colors.accent) : colors.ink;
      const z = size * (0.8 + 0.2 * near);
      ctx.fillRect(offX + d.x * unit - z / 2, offY + d.y * unit - z / 2, z, z);
    }
  });
  return <canvas ref={ref} className="vault-dots" aria-hidden="true" />;
}

/** The faint dust that drifts across the whole hero, slowly up and across, under everything in it. */
export function HeroDust() {
  const ref = useRef<HTMLCanvasElement>(null);
  useScene(ref, ({ ctx, w, h, t, colors }) => {
    ctx.fillStyle = colors.ink;
    for (const d of DUST) {
      const fx = across(d.fx, w, 0.5) + 0.01 * Math.sin(t * 0.2 + d.seed); // it drifts up, not across
      const fy = (d.fy - t * d.speed * 0.6 + 1) % 1;
      ctx.globalAlpha = (colors.dark ? 0.32 : 0.42) + 0.16 * Math.sin(t * 1.3 + d.seed);
      ctx.fillRect(fx * w, fy * h + Math.sin(t * 0.7 + d.seed) * 6, d.size, d.size);
    }
  });
  return <canvas ref={ref} className="hero-dust" aria-hidden="true" />;
}
