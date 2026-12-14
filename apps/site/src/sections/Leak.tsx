import { useEffect, useRef, useState } from "react";
import { useStill } from "../motion";
import { Check, RotateCcw, X } from "lucide-react";
import { useInView } from "motion/react";
import { Button } from "@locksmith-hq/ui/button";
import { LEAK } from "../content";

const SIDES = [LEAK.without, LEAK.with] as const;

// The terminal's pace: a command is typed a character at a time after a short think; output decodes from noise,
// left to right, in a fixed time; a key line glitches once as it lands.
const THINK = 200;
const CHAR = 22;
const DECODE = 392;
const NOISE = "!<>-_/[]{}=+*^?#%&01abcdef";
const noise = () => NOISE[Math.floor(Math.random() * NOISE.length)]!;
const typed = (line: string) => line.startsWith("$ ") || line.startsWith("    ");

/** When each line of a terminal starts, in ms from the start of the run, and when the whole run ends. */
function plan(lines: readonly string[]) {
  let at = 0;
  const starts = lines.map((line) => {
    const start = at;
    at += !line ? 160 : typed(line) ? THINK + line.length * CHAR : DECODE + 120;
    return start;
  });
  return { starts, end: at };
}
const PLANS = SIDES.map((side) => plan(side.lines));
const END = Math.max(...PLANS.map((p) => p.end)) + 400;

/** One line, `ms` after it started: a command types with noise running ahead of a block cursor; output decodes. */
function Text({ line, ms }: { line: string; ms: number }) {
  if (ms >= (typed(line) ? THINK + line.length * CHAR : DECODE)) return <>{line || " "}</>;
  if (typed(line)) {
    const n = Math.max(line.startsWith("$ ") ? 2 : 0, Math.floor((ms - THINK) / CHAR));
    const ahead = Array.from(line.slice(n, n + 2), (ch) => (ch === " " ? " " : noise())).join("");
    return (
      <>
        {line.slice(0, n)}
        <span className="leak-noise">{ahead}</span>
        <span className="leak-cursor" />
      </>
    );
  }
  const n = Math.floor((ms / DECODE) * line.length);
  return (
    <>
      {line.slice(0, n)}
      <span className="leak-noise">{Array.from(line.slice(n), (ch) => (ch === " " ? " " : noise())).join("")}</span>
    </>
  );
}

/** A number that counts up to `to` once `run` turns true, with an ease that slows into the last digit. */
function Count({ to, run }: { to: number; run: boolean }) {
  const [n, setN] = useState(run ? to : 0);
  useEffect(() => {
    if (!run) return setN(0);
    // A quartic ease-out over 0.9 s, close to the site's --ease-out.
    const t0 = performance.now();
    let f = 0;
    const tick = (now: number) => {
      const t = Math.min(1, (now - t0) / 900);
      setN(Math.round(to * (1 - Math.pow(1 - t, 4))));
      if (t < 1) f = requestAnimationFrame(tick);
    };
    f = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(f);
  }, [to, run]);
  return <>{n}</>;
}

// The problem and the answer in one picture: the same Stripe call made twice, once with the key in the agent's
// environment and once through Locksmith, each ending with a count of the live key in the agent's logs.
// The moment: when the section comes into view the two terminals run side by side like a live shell. Commands
// type behind a block cursor with noise running ahead of it, output decodes out of noise, a key line glitches
// as it lands, and the counts climb to 14 and stay at 0. "Run again" replays it; under reduced motion both
// terminals stand complete.
export function Leak() {
  const root = useRef<HTMLDivElement>(null);
  const seen = useInView(root, { once: true, amount: 0.45 });
  const still = useStill();
  const [run, setRun] = useState(0);
  // Time into the run, in ms; past the end both terminals stand complete.
  const [ms, setMs] = useState(Infinity);

  useEffect(() => {
    if (still || (!seen && run === 0)) return;
    const t0 = performance.now();
    let f = 0;
    const tick = (now: number) => {
      const t = now - t0;
      setMs(t);
      if (t < END) f = requestAnimationFrame(tick);
    };
    f = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(f);
  }, [seen, run, still]);

  // Before the section is seen the lines wait hidden; they never hide when the moment cannot play.
  const waiting = !still && !seen;
  return (
    <section id="proof" aria-labelledby="proof-h">
      <div className="wrap">
        <div className="head">
          <h2 id="proof-h">{LEAK.title}</h2>
          <p>{LEAK.lead}</p>
        </div>
        <div className="leak" ref={root}>
          {SIDES.map((side, i) => {
            const safe = i === 1;
            return (
              <div key={side.name} className="leak-side" data-safe={safe || undefined}>
                <div className="leak-term" data-ui>
                  <p className="leak-term-head">
                    <span>{side.name}</span>
                    {safe && !still ? (
                      <Button variant="ghost" size="xs" onClick={() => setRun((r) => r + 1)} className="leak-replay">
                        <RotateCcw />
                        Run again
                      </Button>
                    ) : (
                      <span aria-hidden="true">agent shell</span>
                    )}
                  </p>
                  <p className="sr-only">{side.lines.join("\n")}</p>
                  <pre aria-hidden="true">
                    {side.lines.map((line, n) => {
                      const at = waiting ? -1 : ms - PLANS[i]!.starts[n]!;
                      const shown = at >= 0;
                      const count = n === side.lines.length - 1;
                      const landed = at >= DECODE;
                      return (
                        <span key={n} className="leak-line" data-wait={!shown || undefined}>
                          {count ? (
                            <span className="leak-count">
                              <Count to={Number(line)} run={shown} />
                              <span>{Number(line) === 1 ? "match" : "matches"}</span>
                            </span>
                          ) : (
                            <span
                              data-key={(side.marks as readonly number[]).includes(n) || undefined}
                              data-landed={(landed && at < DECODE + 600) || undefined}
                            >
                              {shown ? <Text line={line} ms={at} /> : line || " "}
                            </span>
                          )}
                        </span>
                      );
                    })}
                  </pre>
                </div>
                <ul className="leak-facts">
                  {side.facts.map((f) => (
                    <li key={f}>
                      {safe ? <Check aria-hidden="true" /> : <X aria-hidden="true" />}
                      {f}
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
