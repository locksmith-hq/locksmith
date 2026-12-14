// The hero's picture: the Locksmith vault mark made of points (Particles.tsx), scattering over the whole hero, as large as the screen
import { useStill } from "./motion";
// allows. Two pieces of the product stand in a row
// under it, the agent's terminal and the ledger entry the call leaves, and change every 5.2 s (Git, an HTTP API,
// AWS). Joining the waiting list leaves the mark open. The mark rests under reduced motion and off screen; the pieces
// also rest on a phone.
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { CSSProperties } from "react";
import { useInView } from "motion/react";
import { Card, CardContent } from "@locksmith-hq/ui/card";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { AgentLogo } from "./Agents";
import { CALLS } from "./content";
import { Particles } from "./Particles";

export function Collage({ unlocked = false }: { unlocked?: boolean }) {
  const root = useRef<HTMLDivElement>(null);
  const vault = useRef<HTMLDivElement>(null);
  const [host, setHost] = useState<HTMLElement | null>(null);
  useEffect(() => setHost(root.current?.closest("section") ?? null), []);
  const seen = useInView(root, { amount: 0.3 });
  const still = useStill();
  const [wide, setWide] = useState(false);
  const [at, setAt] = useState(0);

  useEffect(() => {
    const mq = window.matchMedia("(min-width: 640px)");
    const read = () => setWide(mq.matches);
    read();
    mq.addEventListener("change", read);
    return () => mq.removeEventListener("change", read);
  }, []);

  const loops = wide && !still;
  const run = loops && seen;
  useEffect(() => {
    if (!run) return;
    const t = setInterval(() => setAt((n) => (n + 1) % CALLS.length), 5200);
    return () => clearInterval(t);
  }, [run]);

  return (
    <div className="collage ly-collage" ref={root}>
      {/* The points cover the whole hero, so they live in the hero section; the mark forms in the vault's box. */}
      {host ? createPortal(<Particles open={unlocked} anchor={vault} />, host) : null}
      <div className="collage-vault" ref={vault} />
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
