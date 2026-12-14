import { useRef, useState } from "react";
import { useInView } from "motion/react";
import { Facts } from "@locksmith-hq/ui/facts";
import { RelayPath } from "@locksmith-hq/ui/relay-path";
import { ScopeChip } from "@locksmith-hq/ui/scope-chip";
import { WAYS } from "../content";

// How an agent acts without the key, as one stage on one screen: the three ways in a row across the top, the
// relay drawn large across the page under them, and what the agent holds and where the key goes along its
// foot. A way is chosen with a press; the bar over it marks the one on stage.
export function Ways() {
  const [at, setAt] = useState(0);
  const stage = useRef<HTMLDivElement>(null);
  const seen = useInView(stage, { amount: 0.2 });
  const way = WAYS.items[at]!;
  return (
    <section id="ways" aria-labelledby="ways-h">
      <div className="wrap">
        <div className="head">
          <h2 id="ways-h">{WAYS.title}</h2>
        </div>
        <ol className="ways-pick">
          {WAYS.items.map((w, i) => (
            <li key={w.name} data-on={i === at || undefined}>
              <button type="button" aria-pressed={i === at} onClick={() => setAt(i)}>
                <span className="ways-bar" />
                <strong>{w.name}</strong>
                <span className="ways-text">{w.text}</span>
                <span className="chips">
                  {w.scopes.map((s) => (
                    <ScopeChip key={s}>{s}</ScopeChip>
                  ))}
                </span>
              </button>
            </li>
          ))}
        </ol>
        <div className="panel ways-stage" data-ui ref={stage}>
          <RelayPath key={at} service={way.service} request={way.request} paused={!seen} className="ways-path" />
          <div className="ways-foot">
            <Facts
              items={[
                { label: "The agent holds", value: way.holds },
                { label: "The key", value: way.key },
              ]}
            />
          </div>
        </div>
      </div>
    </section>
  );
}
