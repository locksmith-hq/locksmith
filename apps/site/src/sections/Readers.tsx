import { useRef } from "react";
import { Pill } from "@locksmith-hq/ui/pill";
import { READERS } from "../content";
import { ease, useScene } from "../scene";
import { Eye } from "lucide-react";
import { HeadMark } from "./HeadMark";

// A cheap, steady hash of two integers to 0..1: which glyph a cell shows, and when it changes.
const hash = (a: number, b: number) => {
  let x = Math.imul(a, 374761393) + Math.imul(b, 668265263);
  x = Math.imul(x ^ (x >>> 13), 1274126177);
  return ((x ^ (x >>> 16)) >>> 0) / 4294967296;
};
const GLYPHS = "0123456789abcdef";
const COLS = 76;
const ROWS = 26;

// What Locksmith stores, as a plane of ciphertext running toward you in perspective, with swells rolling across it.
// The pointer is a lens that never reveals: under it the cells lift and re-encrypt faster.
function CipherField() {
  const ref = useRef<HTMLCanvasElement>(null);
  const lens = useRef({ x: 0, y: 0, on: 0 });
  useScene(ref, ({ ctx, w, h, t, dt, pointer, colors }) => {
    const L = lens.current;
    if (pointer.over) {
      L.x = ease(L.x, pointer.x, dt, 10);
      L.y = ease(L.y, pointer.y, dt, 10);
    }
    L.on = ease(L.on, pointer.over ? 1 : 0, dt, 5);
    const fx = w * 0.11;
    const fy = h * 0.72;
    const horizon = h * 0.06;
    const flow = t * 0.45;
    const shift = flow % 1;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    // Far rows first, so near glyphs sit over far ones.
    for (let r = ROWS - 1; r >= 0; r--) {
      const z = 1 + (r - shift) * (8 / ROWS);
      if (z < 0.75) continue;
      const key = r + Math.floor(flow);
      const far = (z - 1) / 8;
      // The nearest row fades in as it arrives; the farthest fade into the haze.
      const arrive = Math.min(1, (z - 0.75) / 0.35);
      const size = 15 / Math.pow(z, 0.9);
      ctx.font = `500 ${size.toFixed(1)}px ui-monospace, "SF Mono", Menlo, monospace`;
      for (let c = 0; c < COLS; c++) {
        const X = (c / (COLS - 1) - 0.5) * 13;
        const y = 0.22 * Math.sin(X * 0.8 + t * 1.1 + z * 0.5) + 0.16 * Math.sin(z * 1.4 - t * 0.8 + X * 0.2);
        const sx = w / 2 + (X / z) * fx * 1;
        let sy = horizon + ((1.25 - y) / z) * fy;
        const d = Math.hypot(sx - L.x, sy - L.y);
        const lift = L.on * Math.exp(-((d / 110) ** 2));
        sy -= lift * 22 * Math.cos(d * 0.05 - t * 5) * (1 / Math.sqrt(z));
        const crest = Math.max(0, y / 0.38);
        const rate = 0.5 + lift * 14;
        const glyph = GLYPHS[Math.floor(hash(c, key * 131 + Math.floor(t * rate + hash(c, key) * 7)) * 16)]!;
        ctx.globalAlpha = Math.min(
          1,
          (arrive * Math.pow(1 - far, 1.1) * (0.3 + crest * 0.7) + lift * 0.6) * (colors.dark ? 1 : 2.2),
        );
        ctx.fillStyle = crest > 0.45 || lift > 0.3 ? colors.accent : colors.ink;
        ctx.fillText(glyph, sx, sy);
      }
    }
  });
  return <canvas ref={ref} className="cipher" aria-hidden="true" />;
}

// The security model as large type: one row for each party that could read a stored value, the answer beside
// its name and how beside that. Under it, the three layers of protection as one band, from before a leak to after.
export function Readers() {
  return (
    <section id="security" aria-labelledby="security-h">
      <div className="wrap">
        <div className="head">
          <h2 id="security-h">
            <HeadMark icon={Eye} />
            {READERS.title}
          </h2>
        </div>
        <CipherField />
        <ul className="readers" aria-label="Who can read a stored secret value">
          {READERS.rows.map((r) => (
            <li key={r.who} data-can={r.can}>
              <p className="readers-who">
                <strong>{r.who}</strong>{" "}
                {/* "No" is the reassuring answer, so it carries the calm tone; "Yes" is the exposure to weigh. */}
                <Pill tone={r.can ? "warning" : "live"}>{r.can ? "Yes" : "No"}</Pill>
              </p>
              <p className="readers-how">{r.text}</p>
            </li>
          ))}
        </ul>
        {/* Defense in depth as one band read left to right: before a leak, if a token leaks, after. */}
        <ol className="depth" aria-label="Defense in depth">
          {READERS.labels.map((x) => (
            <li key={x.name}>
              <span className="depth-band">
                <span className="depth-when">{x.when}</span>
                <strong>{x.name}</strong>
              </span>
              <span className="depth-text">{x.text}</span>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
