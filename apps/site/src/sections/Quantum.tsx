import { useEffect, useRef, useState } from "react";
import { useInView, useReducedMotion } from "motion/react";
import { ArrowUpRight, Pause, Play } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Mark } from "@locksmith-hq/ui/mark";
import { QUANTUM } from "../content";

// The orb: a shell of points on a turning sphere, lit from the upper left, with the Locksmith mark glowing at its core and
// three orbits around it, each carrying a post-quantum (brand) and a classical (violet) particle: two locks on every
// key. Drawn on a canvas in true 3D, so the far side of the shell and of each orbit passes behind the sphere.
const SHELL = 720;
const GOLDEN = Math.PI * (3 - Math.sqrt(5));
const POINTS = Array.from({ length: SHELL }, (_, i) => {
  const y = 1 - (i / (SHELL - 1)) * 2;
  const r = Math.sqrt(1 - y * y);
  return [Math.cos(GOLDEN * i) * r, y, Math.sin(GOLDEN * i) * r] as const;
});
// Each orbit's plane: tilted back, then turned about the view axis by 0, 60 and 120 degrees.
const ORBITS = [0, 60, 120].map((deg, i) => ({ turn: (deg * Math.PI) / 180, speed: 0.55 + i * 0.12, phase: i * 1.7 }));

// A theme colour at an opacity, for canvas gradients. The tokens are hex; anything else is used as it is.
const fade = (hex: string, a: number) => {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return hex;
  const n = parseInt(m[1]!, 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
};

// How light a hex colour is, 0 to 1.
const luma = (hex: string) => {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return 0;
  const n = parseInt(m[1]!, 16);
  return (0.2126 * (n >> 16) + 0.7152 * ((n >> 8) & 255) + 0.0722 * (n & 255)) / 255;
};

type Vec = readonly [number, number, number];
const spin = ([x, y, z]: Vec, a: number, tilt: number): Vec => {
  const x1 = x * Math.cos(a) + z * Math.sin(a);
  const z1 = -x * Math.sin(a) + z * Math.cos(a);
  return [x1, y * Math.cos(tilt) - z1 * Math.sin(tilt), y * Math.sin(tilt) + z1 * Math.cos(tilt)];
};
// A point on an orbit of radius k at angle t, in the orbit's tilted and turned plane.
const onOrbit = (k: number, t: number, turn: number): Vec => {
  const x = Math.cos(t) * k;
  const y0 = Math.sin(t) * k;
  const y = y0 * Math.cos(1.25);
  const z = y0 * Math.sin(1.25);
  return [x * Math.cos(turn) - y * Math.sin(turn), x * Math.sin(turn) + y * Math.cos(turn), z];
};

function Orb({ run }: { run: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const source = useRef<HTMLSpanElement>(null);
  const time = useRef(0);
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    let frame = 0;
    let last = performance.now();
    // The kit's mark, copied from the page into an image with the theme's colours, to draw at the sphere's core.
    let core: { key: string; img: HTMLImageElement } | null = null;
    const mark = (brand: string, ink: string) => {
      const key = brand + ink;
      if (core?.key === key) return core.img;
      const svg = source.current?.querySelector("svg")?.cloneNode(true) as SVGSVGElement | undefined;
      if (!svg) return null;
      svg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
      svg.querySelectorAll(".ls-vm-bolt").forEach((b) => b.setAttribute("stroke", brand));
      const img = new Image();
      img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg.outerHTML.replaceAll("currentColor", ink))}`;
      img.onload = () => draw();
      core = { key, img };
      return img;
    };
    const draw = () => {
      const css = getComputedStyle(canvas);
      const brand = css.getPropertyValue("--brand").trim() || "#3fd9c8";
      const violet = css.getPropertyValue("--agent").trim() || "#8b7cf6";
      const ink = css.getPropertyValue("--foreground").trim() || "#fff";
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const size = canvas.clientWidth;
      if (canvas.width !== Math.round(size * dpr)) {
        canvas.width = Math.round(size * dpr);
        canvas.height = Math.round(size * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, size, size);
      const c = size / 2;
      const R = size * 0.27;
      const t = time.current;
      // Perspective: nearer is larger and further from the centre.
      const at = (v: Vec) => {
        const f = 1 / (1 - v[2] * 0.16);
        return [c + v[0] * R * f, c + v[1] * R * f, f] as const;
      };
      const bg = css.getPropertyValue("--background").trim() || "#1b1a18";

      // The halo the orb sits in.
      const halo = ctx.createRadialGradient(c, c, R * 0.6, c, c, R * 1.9);
      halo.addColorStop(0, fade(brand, 0.28));
      halo.addColorStop(1, fade(brand, 0));
      ctx.fillStyle = halo;
      ctx.fillRect(0, 0, size, size);

      // Everything with a depth, drawn far to near so the sphere hides what passes behind it.
      const marks: { z: number; paint: () => void }[] = [];
      // The light comes from the upper left and a little in front.
      const L: Vec = [-0.5, -0.6, 0.62];
      for (const p of POINTS) {
        const v = spin(p, t * 0.18, 0.38);
        const lit = Math.max(0, v[0] * L[0] + v[1] * L[1] + v[2] * L[2]);
        const [x, y, f] = at(v);
        const front = v[2] > 0;
        marks.push({
          z: v[2],
          paint: () => {
            ctx.globalAlpha = front ? 0.2 + lit * 0.8 : 0.05 + (v[2] + 1) * 0.1;
            ctx.fillStyle = lit > 0.72 ? ink : brand;
            ctx.beginPath();
            ctx.arc(x, y, (0.45 + (front ? lit * 1.5 : 0.2)) * f, 0, Math.PI * 2);
            ctx.fill();
          },
        });
      }
      for (const o of ORBITS) {
        // The orbit as short strokes, brighter and thicker on the near side.
        for (let k = 0; k < 160; k++) {
          const a = onOrbit(1.62, (k / 160) * Math.PI * 2, o.turn);
          const b = onOrbit(1.62, ((k + 0.6) / 160) * Math.PI * 2, o.turn);
          const [x1, y1, f] = at(a);
          const [x2, y2] = at(b);
          const near = (a[2] / 1.62 + 1) / 2;
          marks.push({
            z: a[2],
            paint: () => {
              ctx.globalAlpha = 0.06 + near * near * 0.5;
              ctx.strokeStyle = brand;
              ctx.lineWidth = 0.6 + near * 1.2 * f;
              ctx.beginPath();
              ctx.moveTo(x1, y1);
              ctx.lineTo(x2, y2);
              ctx.stroke();
            },
          });
        }
        [brand, violet].forEach((color, n) => {
          const v = onOrbit(1.62, t * o.speed + o.phase + n * Math.PI, o.turn);
          const [x, y, f] = at(v);
          marks.push({
            z: v[2],
            paint: () => {
              const near = (v[2] / 1.62 + 1) / 2;
              ctx.globalAlpha = 0.5 + near * 0.5;
              ctx.shadowColor = color;
              ctx.shadowBlur = 18;
              ctx.fillStyle = color;
              ctx.beginPath();
              ctx.arc(x, y, (2.5 + near * 3.5) * f, 0, Math.PI * 2);
              ctx.fill();
              ctx.shadowBlur = 0;
            },
          });
        });
      }
      // The highlight sits on the sphere's near surface, under anything that passes in front of it.
      const spec = { z: 1, paint: () => {} };
      marks.push(spec);
      marks.sort((a, b) => a.z - b.z);
      let body = false;
      for (const m of marks) {
        if (!body && m.z > 0) {
          body = true;
          // The sphere's body between the far side and the near side: dark glass, lit from the upper left, with a
          // rim of light at its edge.
          ctx.globalAlpha = 1;
          const glass = ctx.createRadialGradient(c - R * 0.35, c - R * 0.4, R * 0.05, c, c, R);
          glass.addColorStop(0, fade(brand, 0.34));
          glass.addColorStop(0.55, fade(brand, 0.1));
          glass.addColorStop(0.92, fade(brand, 0.06));
          glass.addColorStop(1, fade(brand, 0.38));
          ctx.fillStyle = glass;
          ctx.beginPath();
          ctx.arc(c, c, R, 0, Math.PI * 2);
          ctx.fill();
          // The dark side, away from the light.
          const shade = ctx.createRadialGradient(
            c - R * 0.4,
            c - R * 0.45,
            R * 0.2,
            c - R * 0.1,
            c - R * 0.1,
            R * 1.25,
          );
          // On a dark page the shadow is the page's own dark; on a light page it is the ink, kept faint.
          const dark = luma(bg) < 0.5;
          const night = dark ? bg : ink;
          shade.addColorStop(0, fade(night, 0));
          shade.addColorStop(0.55, fade(night, dark ? 0.1 : 0.04));
          shade.addColorStop(1, fade(night, dark ? 0.85 : 0.28));
          ctx.fillStyle = shade;
          ctx.fill();
          // The mark glows at the core, inside the glass: the near side of the shell passes in front of it.
          const img = mark(brand, ink);
          if (img?.complete && img.naturalWidth) {
            const w = R * 0.66;
            ctx.shadowColor = brand;
            ctx.shadowBlur = 28;
            ctx.drawImage(img, c - w / 2, c - w / 2, w, w);
            ctx.shadowBlur = 0;
          }
        }
        if (m === spec) {
          // A soft highlight where the light meets the near side.
          const hi = ctx.createRadialGradient(c - R * 0.42, c - R * 0.48, 0, c - R * 0.42, c - R * 0.48, R * 0.6);
          hi.addColorStop(0, fade(ink, 0.22));
          hi.addColorStop(1, fade(ink, 0));
          ctx.globalAlpha = 1;
          ctx.fillStyle = hi;
          ctx.beginPath();
          ctx.arc(c, c, R, 0, Math.PI * 2);
          ctx.fill();
          continue;
        }
        m.paint();
      }
      ctx.globalAlpha = 1;
    };
    const tick = (now: number) => {
      time.current += Math.min(now - last, 64) / 1000;
      last = now;
      draw();
      frame = requestAnimationFrame(tick);
    };
    if (run) frame = requestAnimationFrame((now) => ((last = now), tick(now)));
    else draw();
    const resize = new ResizeObserver(() => draw());
    resize.observe(canvas);
    const theme = new MutationObserver(() => draw());
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => {
      cancelAnimationFrame(frame);
      resize.disconnect();
      theme.disconnect();
    };
  }, [run]);
  return (
    <div className="pq-orb">
      <canvas ref={ref} role="img" aria-label="The Locksmith mark at the core of a turning sphere, with three orbits" />
      {/* The source of the mark drawn at the orb's core; not shown itself. */}
      <span className="pq-core" ref={source} aria-hidden="true">
        <Mark size={120} />
      </span>
    </div>
  );
}

// Post-quantum: the promise on the left with three short reasons, the mark in its orbits on the right.
export function Quantum() {
  const [paused, setPaused] = useState(false);
  const stage = useRef<HTMLDivElement>(null);
  const seen = useInView(stage, { amount: 0.2 });
  const still = useReducedMotion();
  return (
    <section id="quantum" className="ground-surface pq" aria-labelledby="quantum-h">
      <div className="wrap cols pq-cols">
        <div className="side pq-words">
          <h2 id="quantum-h">{QUANTUM.title}</h2>
          <p className="pq-lead">{QUANTUM.lead}</p>
          <p className="pq-kicker">
            {QUANTUM.algs.map((a) => (
              <code key={a}>{a}</code>
            ))}
          </p>
          <dl className="pq-points">
            {QUANTUM.points.map((x) => (
              <div key={x.name}>
                <dt>{x.name}</dt>
                <dd>{x.text}</dd>
              </div>
            ))}
          </dl>
          <p className="pq-why">
            {QUANTUM.why.text}{" "}
            {QUANTUM.why.links.map((l) => (
              <a key={l.href} href={l.href} target="_blank" rel="noreferrer">
                {l.name}
                <ArrowUpRight aria-hidden="true" />
                <span className="sr-only"> (opens in a new tab)</span>
              </a>
            ))}
          </p>
        </div>
        <div className="main pq-stage" ref={stage} data-paused={paused || !seen || undefined}>
          <Orb run={!paused && seen && !still} />
          {still ? null : (
            <Button
              variant="outline"
              size="icon-sm"
              className="panel-pause"
              aria-label={paused ? "Play the animation" : "Pause the animation"}
              onClick={() => setPaused(!paused)}
            >
              {paused ? <Play /> : <Pause />}
            </Button>
          )}
        </div>
      </div>
    </section>
  );
}
