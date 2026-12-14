import { useRef } from "react";
import { ArrowRight, Cloud, Gift, Pause, Play, Server } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Link } from "@locksmith-hq/ui/link";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { CLOSE, DOCS, REPO } from "../content";
import { setPaused, usePaused } from "../motion";
import { Waitlist } from "../Waitlist";
import type { WaitlistProps } from "../Waitlist";
import { ease, fade, useScene, type Vec } from "../scene";

// A cube's corners and faces: four corner indices each, and the face's outward normal.
const CORNERS: Vec[] = [-1, 1].flatMap((x) => [-1, 1].flatMap((y) => [-1, 1].map((z) => [x, y, z] as Vec)));
const FACES: [number[], Vec][] = [
  [
    [0, 1, 3, 2],
    [-1, 0, 0],
  ],
  [
    [4, 6, 7, 5],
    [1, 0, 0],
  ],
  [
    [0, 4, 5, 1],
    [0, -1, 0],
  ],
  [
    [2, 3, 7, 6],
    [0, 1, 0],
  ],
  [
    [0, 2, 6, 4],
    [0, 0, -1],
  ],
  [
    [1, 5, 7, 3],
    [0, 0, 1],
  ],
];
const turn = ([x, y, z]: Vec, yaw: number, pitch: number): Vec => {
  const x1 = x * Math.cos(yaw) + z * Math.sin(yaw);
  const z1 = -x * Math.sin(yaw) + z * Math.cos(yaw);
  return [x1, y * Math.cos(pitch) - z1 * Math.sin(pitch), y * Math.sin(pitch) + z1 * Math.cos(pitch)];
};
const HEX = "0123456789abcdef";
const hashOf = (k: number) =>
  Array.from({ length: 6 }, (_, i) => HEX[(Math.imul(k + 7, 2654435761) >>> (i * 4)) & 15]).join("");
// The light comes from the upper left, from the viewer's side.
const LIGHT: Vec = [-0.42, -0.78, -0.46];

// The audit ledger as a chain of blocks drifting past in 3D. Blocks arrive from the right as outlines, are sealed
// as they cross the middle (a flash, then solid), and leave on the left linked to the one before. The pointer
// leans the chain and lifts the block under it.
function LedgerChain() {
  const ref = useRef<HTMLCanvasElement>(null);
  const state = useRef({ yaw: 0, lifts: new Map<number, number>() });
  useScene(ref, ({ ctx, w, h, t, dt, pointer, colors }) => {
    const { brand, ink, bg } = colors;
    const S = state.current;
    S.yaw = ease(S.yaw, pointer.active ? (pointer.x / w - 0.5) * 0.5 : 0, dt, 3);
    const F = h * 2.9;
    const gap = 1.9;
    const speed = 0.32;
    const flow = t * speed;
    const span = Math.ceil(((w / 2) * 7.5) / F / gap) + 2;
    const at = (v: Vec) => [w / 2 + (v[0] / v[2]) * F, h * 0.5 + (v[1] / v[2]) * F] as const;
    type Block = { k: number; c: Vec; yaw: number; sealed: number; flash: number; lift: number };
    const blocks: Block[] = [];
    for (let i = -span; i <= span; i++) {
      const k = i + Math.floor(flow);
      const x = (i - (flow % 1)) * gap;
      const lift = S.lifts.get(k) ?? 0;
      const c: Vec = [x, 0.28 * Math.sin(x * 0.45 + 1) - lift * 0.5, 7 + 1.1 * Math.cos(x * 0.32)];
      // Seconds since this block crossed the middle; negative while it is still waiting.
      const age = -x / gap / speed;
      blocks.push({
        k,
        c: turn(c, S.yaw * 0.6, 0),
        yaw: x * 0.16 + S.yaw + 0.5,
        sealed: age >= 0 ? 1 : 0,
        flash: age >= 0 ? Math.exp(-age * 2.5) : 0,
        lift,
      });
    }
    // The block nearest the pointer lifts; the others settle.
    let near = -1;
    let best = 70;
    for (const b of blocks) {
      const [x, y] = at(b.c);
      const d = Math.hypot(x - pointer.x, y - pointer.y);
      if (pointer.over && d < best) {
        best = d;
        near = b.k;
      }
    }
    for (const b of blocks) S.lifts.set(b.k, ease(b.lift, b.k === near ? 1 : 0, dt, 8));
    for (const k of S.lifts.keys()) if (k < Math.floor(flow) - span - 1) S.lifts.delete(k);

    // The seal line in the middle, where each block is sealed.
    const line = ctx.createLinearGradient(0, 0, 0, h);
    line.addColorStop(0, fade(brand, 0));
    line.addColorStop(0.5, fade(brand, 0.45));
    line.addColorStop(1, fade(brand, 0));
    ctx.fillStyle = line;
    ctx.fillRect(w / 2 - 0.5, 0, 1, h);

    // The links: each block to the one before it, solid once sealed.
    ctx.lineWidth = 1.2;
    for (let i = 1; i < blocks.length; i++) {
      const [x1, y1] = at(blocks[i - 1]!.c);
      const [x2, y2] = at(blocks[i]!.c);
      const sealed = blocks[i]!.sealed;
      ctx.setLineDash(sealed ? [] : [3, 5]);
      ctx.globalAlpha = sealed ? 0.55 : 0.3;
      ctx.strokeStyle = sealed ? brand : ink;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    // The blocks, far to near.
    blocks.sort((a, b) => b.c[2] - a.c[2]);
    for (const b of blocks) {
      const size = 0.42 + b.lift * 0.06;
      const pts = CORNERS.map((p) => {
        const v = turn([p[0] * size, p[1] * size, p[2] * size], b.yaw, -0.42);
        return [v[0] + b.c[0], v[1] + b.c[1], v[2] + b.c[2]] as Vec;
      });
      const fadeOut = Math.max(0, 1 - Math.abs(b.c[0]) / ((w / 2 / F) * b.c[2] + 0.6));
      if (fadeOut <= 0) continue;
      const faces = FACES.map(([ids, n]) => {
        const nn = turn(n, b.yaw, -0.42);
        const mid = ids.reduce<Vec>(
          (m, i) => [m[0] + pts[i]![0] / 4, m[1] + pts[i]![1] / 4, m[2] + pts[i]![2] / 4],
          [0, 0, 0],
        );
        return { ids, nn, mid, show: nn[0] * mid[0] + nn[1] * mid[1] + nn[2] * mid[2] < 0 };
      }).filter((f) => f.show);
      if (b.flash > 0.02) {
        ctx.shadowColor = brand;
        ctx.shadowBlur = 30 * b.flash;
      }
      for (const f of faces) {
        const lit = Math.max(0, f.nn[0] * LIGHT[0] + f.nn[1] * LIGHT[1] + f.nn[2] * LIGHT[2]);
        ctx.beginPath();
        f.ids.forEach((i, n) => {
          const [x, y] = at(pts[i]!);
          if (n) ctx.lineTo(x, y);
          else ctx.moveTo(x, y);
        });
        ctx.closePath();
        ctx.globalAlpha = fadeOut;
        ctx.fillStyle = bg;
        ctx.fill();
        if (b.sealed) {
          ctx.fillStyle = fade(brand, 0.1 + lit * 0.42 + b.flash * 0.4 + b.lift * 0.15);
          ctx.fill();
        }
        ctx.shadowBlur = 0;
        ctx.globalAlpha = fadeOut * (b.sealed ? 0.85 : 0.4);
        ctx.strokeStyle = b.sealed ? brand : ink;
        ctx.setLineDash(b.sealed ? [] : [2, 3]);
        ctx.lineWidth = 1;
        ctx.stroke();
      }
      ctx.setLineDash([]);
      ctx.shadowBlur = 0;
      // Each block's hash on its face toward the viewer, once it is big enough to read.
      const [cx, cy] = at(b.c);
      const px = (size / b.c[2]) * F;
      if (px > 16) {
        ctx.globalAlpha = fadeOut * (b.sealed ? 0.95 : 0.5);
        ctx.fillStyle = ink;
        ctx.font = `500 ${Math.min(11, px * 0.36).toFixed(1)}px ui-monospace, "SF Mono", Menlo, monospace`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(hashOf(b.k), cx, cy + px * 0.42);
      }
    }
  });
  return <canvas ref={ref} className="ledger-band" aria-hidden="true" />;
}

const STARTS = [Gift, Server, Cloud] as const;

const GROUPS = [
  [
    "Product",
    [
      ["Products", "/products/"],
      ["Pricing", "/pricing/"],
      ["Docs", DOCS],
    ],
  ],
  [
    "Open source",
    [
      ["GitHub", REPO],
      ["Licence", `${REPO}/blob/main/LICENSING.md`],
      ["Security policy", `${REPO}/blob/main/SECURITY.md`],
    ],
  ],
] as const;

// The page's last section, one screen: the promise and the action on the left, and on the right the three ways
// to start: free, on your own servers, or in the cloud.
export function Join(props: Pick<WaitlistProps, "joined" | "onJoined">) {
  return (
    <section id="join" aria-labelledby="join-h">
      <div className="wrap cols close">
        <LedgerChain />
        <div className="close-words side">
          <div className="head">
            <h2 id="join-h">{CLOSE.title}</h2>
            <p>{CLOSE.lead}</p>
          </div>
          <Waitlist {...props} />
        </div>
        <ul className="panel starts main" data-ui>
          {CLOSE.ways.map((x, i) => {
            const Icon = STARTS[i]!;
            return (
              <li key={x.name}>
                <span className="starts-icon">
                  <Icon aria-hidden="true" />
                </span>
                <strong>
                  {"href" in x ? (
                    <a className="starts-link" href={x.href}>
                      {x.name}
                      <ArrowRight aria-hidden="true" />
                    </a>
                  ) : (
                    x.name
                  )}
                </strong>
                <span>{x.text}</span>
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}

// The footer, on the inverse ground: the logo beside the link groups, then the small print.
export function Closing() {
  const paused = usePaused();
  return (
    <footer className="closing">
      <div className="wrap">
        <div className="foot">
          <a href="/" aria-label="Locksmith, home" className="foot-logo">
            <Wordmark mark="left" size={16} />
          </a>
          {GROUPS.map(([title, links]) => (
            <nav key={title} aria-label={title}>
              <h2>{title}</h2>
              <ul>
                {links.map(([label, href]) => (
                  <li key={label}>
                    <Link href={href} external={href.startsWith("http")} className="text-current">
                      {label}
                    </Link>
                  </li>
                ))}
              </ul>
            </nav>
          ))}
        </div>
        <div className="foot-legal">
          <p>© 2026 Locksmith. Pre-release software.</p>
          {/* Stops every moving picture on the page, and remembers it. */}
          <Button variant="ghost" size="sm" aria-pressed={paused} onClick={() => setPaused(!paused)}>
            {paused ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
            {paused ? "Play animations" : "Pause animations"}
          </Button>
        </div>
      </div>
    </footer>
  );
}
