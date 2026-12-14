import { ArrowRight, Circle, CircleCheck, CircleDashed, Hammer } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Pill } from "@locksmith-hq/ui/pill";
import { OPEN, REPO } from "../content";

const TONE = { Done: "live", "In progress": "warning", Planned: undefined } as const;
const ICON = { Done: CircleCheck, "In progress": CircleDashed, Planned: Circle } as const;

// Open source: what is open in a row, the two ways on, then where the build stands as one board across the
// page, from the first phase on the left to general availability on the right.
export function Open() {
  return (
    <section id="open" aria-labelledby="open-h">
      <div className="wrap">
        <div className="head">
          <h2 id="open-h" className="icon-title">
            <Hammer aria-hidden="true" />
            {OPEN.title}
          </h2>
          <p>{OPEN.lead}</p>
        </div>
        <dl className="open-ledger">
          {OPEN.items.map((x) => (
            <div key={x.name}>
              <dt>{x.name}</dt>
              <dd>{x.text}</dd>
            </div>
          ))}
        </dl>
        <div className="open-actions">
          <Button variant="outline" size="lg" asChild className="btn">
            <a href={REPO} target="_blank" rel="noreferrer">
              {OPEN.source}
              <ArrowRight />
              <span className="sr-only"> (opens in a new tab)</span>
            </a>
          </Button>
          <Button variant="outline" size="lg" asChild className="btn">
            <a href="/pricing/">
              See pricing
              <ArrowRight />
            </a>
          </Button>
        </div>
        <div className="panel track-board" data-ui>
          <ol className="track" aria-label="Where the build stands">
            {OPEN.phases.map((p) => {
              const Icon = ICON[p.state];
              return (
                <li key={p.name} data-state={p.state}>
                  <Icon className="track-icon" aria-hidden="true" />
                  <Pill tone={TONE[p.state]}>{p.state}</Pill>
                  <strong>{p.name}</strong>
                  <span>{p.text}</span>
                </li>
              );
            })}
          </ol>
        </div>
      </div>
    </section>
  );
}
