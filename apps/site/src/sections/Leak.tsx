import { useEffect, useRef, useState } from "react";
import { Check, RotateCcw, X } from "lucide-react";
import { useInView, useReducedMotion } from "motion/react";
import { Button } from "@locksmith-hq/ui/button";
import { LEAK } from "../content";

const SIDES = [LEAK.without, LEAK.with] as const;
const LINES = LEAK.without.lines.length;
const STEP = 220;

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
// The moment: when the section comes into view the two terminals run in step, each line wiping in from the
// left, and the counts climb to 14 and stay at 0. It plays once in about two seconds, "Run again" replays it,
// and under reduced motion both terminals stand complete.
export function Leak() {
  const root = useRef<HTMLDivElement>(null);
  const seen = useInView(root, { once: true, amount: 0.45 });
  const still = useReducedMotion();
  const [run, setRun] = useState(0);
  const [step, setStep] = useState<number>(LINES);

  useEffect(() => {
    if (still || (!seen && run === 0)) return;
    setStep(0);
    const t = window.setInterval(() => setStep((s) => (s >= LINES ? (window.clearInterval(t), s) : s + 1)), STEP);
    return () => window.clearInterval(t);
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
                      const shown = !waiting && n < step;
                      const count = n === side.lines.length - 1;
                      return (
                        <span key={n} className="leak-line" data-on={shown || undefined}>
                          {count ? (
                            <span className="leak-count">
                              <Count to={Number(line)} run={shown} />
                              <span>{Number(line) === 1 ? "match" : "matches"}</span>
                            </span>
                          ) : (
                            <span data-key={(side.marks as readonly number[]).includes(n) || undefined}>
                              {line || " "}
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
