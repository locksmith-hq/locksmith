// The hero's picture: the Locksmith vault mark as the face of a combination dial, as large as the screen
// allows. Two pieces of the product stand in a row
// under it, the agent's terminal and the ledger entry the call leaves, and change every 5.2 s (Git, an HTTP API,
// AWS). The mark plays its one motion on a loop (outer ring, inner ring, bolts out, bolts in); joining the waiting
// list leaves it open. The loops rest on a phone, under reduced motion, off screen and behind the pause button.
import { useEffect, useRef, useState } from "react";
import type { CSSProperties } from "react";
import { Pause, Play } from "lucide-react";
import { useInView, useReducedMotion } from "motion/react";
import { Button } from "@locksmith-hq/ui/button";
import { Card, CardContent } from "@locksmith-hq/ui/card";
import { Mark } from "@locksmith-hq/ui/mark";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { AgentLogo } from "./Agents";
import { CALLS } from "./content";

export function Collage({ unlocked = false }: { unlocked?: boolean }) {
  const root = useRef<HTMLDivElement>(null);
  const seen = useInView(root, { amount: 0.3 });
  const still = useReducedMotion();
  const [wide, setWide] = useState(false);
  const [at, setAt] = useState(0);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(min-width: 640px)");
    const read = () => setWide(mq.matches);
    read();
    mq.addEventListener("change", read);
    return () => mq.removeEventListener("change", read);
  }, []);

  const loops = wide && !still;
  const run = loops && seen && !paused;
  useEffect(() => {
    if (!run) return;
    const t = setInterval(() => setAt((n) => (n + 1) % CALLS.length), 5200);
    return () => clearInterval(t);
  }, [run]);

  return (
    <div className="collage ly-collage" ref={root}>
      <div className="collage-vault">
        {/* The plate the mark sits on. */}
        <svg className="collage-face" viewBox="-300 -300 600 600" aria-hidden="true">
          <circle r="298" />
        </svg>
        <Mark size={320} open={unlocked} animated={run && !unlocked} className="collage-mark" />
        {loops ? (
          <Button
            variant="outline"
            size="icon-sm"
            className="panel-pause collage-pause"
            aria-label={paused ? "Play the animation" : "Pause the animation"}
            onClick={() => setPaused(!paused)}
          >
            {paused ? <Play /> : <Pause />}
          </Button>
        ) : null}
      </div>
      {CALLS.map((c, i) => (
        <div key={c.scope} className="collage-set" data-on={i === at || undefined} inert={i !== at}>
          <div className="piece piece-term" data-ui>
            <p>
              <b className="agent-name">
                <AgentLogo name={c.agent} />
                {c.agent}
              </b>
              <span>{c.session}</span>
            </p>
            <pre>
              <span className="typed" style={{ "--n": c.lines[0].length } as CSSProperties}>
                {c.lines[0]}
              </span>
              {"\n" + c.lines.slice(1).join("\n")}
            </pre>
          </div>
          <Card className="piece piece-ledger" data-ui>
            <CardContent>
              <Timeline items={[{ title: c.event, when: "now", by: "agent", children: c.detail }]} />
            </CardContent>
          </Card>
        </div>
      ))}
    </div>
  );
}
