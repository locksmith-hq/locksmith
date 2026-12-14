import { useRef } from "react";
import { ArrowUpRight, LockKeyhole } from "lucide-react";
import { QUANTUM } from "../content";
import { ease, fade, useScene, type Frame, type Vec } from "../scene";

// The orb: a shell of points on a turning sphere, lit from the upper left, and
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

// Turn a point by a yaw and a pitch: the orb leaning toward the pointer.
const lean = ([x, y, z]: Vec, yaw: number, pitch: number): Vec => {
  const x1 = x * Math.cos(yaw) - z * Math.sin(yaw);
  const z1 = x * Math.sin(yaw) + z * Math.cos(yaw);
  return [x1, y * Math.cos(pitch) + z1 * Math.sin(pitch), -y * Math.sin(pitch) + z1 * Math.cos(pitch)];
};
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

function Orb() {
  const ref = useRef<HTMLCanvasElement>(null);
  // How far the orb leans toward the pointer (-1 to 1 each way), how fast it turns, and its own clock.
  const state = useRef({ x: 0, y: 0, speed: 1, t: 0 });
  useScene(ref, ({ ctx, w: size, dt, pointer, colors }: Frame) => {
    const { brand, violet, ink, bg, dark } = colors;
    const s0 = state.current;
    const aim = (v: number) => (pointer.active ? Math.max(-1, Math.min(1, (v / size) * 2 - 1)) : 0);
    s0.x = ease(s0.x, aim(pointer.x), dt);
    s0.y = ease(s0.y, aim(pointer.y), dt);
    // It turns faster while the pointer is over it.
    s0.speed = ease(s0.speed, pointer.over ? 3 : 1, dt);
    s0.t += dt * s0.speed;
    {
      const c = size / 2;
      const R = size * 0.27;
      const t = s0.t;
      // The orb leans toward the pointer: the side it points at comes forward.
      const tilt = (v: Vec) => lean(v, -s0.x * 0.45, s0.y * 0.35);
      // Perspective: nearer is larger and further from the centre.
      const at = (v: Vec) => {
        const f = 1 / (1 - v[2] * 0.16);
        return [c + v[0] * R * f, c + v[1] * R * f, f] as const;
      };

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
        const v = tilt(spin(p, t * 0.18, 0.38));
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
          const a = tilt(onOrbit(1.62, (k / 160) * Math.PI * 2, o.turn));
          const b = tilt(onOrbit(1.62, ((k + 0.6) / 160) * Math.PI * 2, o.turn));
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
          const v = tilt(onOrbit(1.62, t * o.speed + o.phase + n * Math.PI, o.turn));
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
          const night = dark ? bg : ink;
          shade.addColorStop(0, fade(night, 0));
          shade.addColorStop(0.55, fade(night, dark ? 0.1 : 0.04));
          shade.addColorStop(1, fade(night, dark ? 0.85 : 0.28));
          ctx.fillStyle = shade;
          ctx.fill();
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
    }
  });
  return (
    <div className="pq-orb">
      <canvas ref={ref} role="img" aria-label="A turning sphere of points, with three orbits" />
    </div>
  );
}

// Post-quantum: the promise on the left with three short reasons, the turning orb on the right.
export function Quantum() {
  return (
    <section id="quantum" className="ground-surface pq" aria-labelledby="quantum-h">
      <div className="wrap cols pq-cols">
        <div className="side pq-words">
          <h2 id="quantum-h" className="icon-title">
            <LockKeyhole aria-hidden="true" />
            {QUANTUM.title}
          </h2>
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
        <div className="main pq-stage">
          <Orb />
        </div>
      </div>
    </section>
  );
}
