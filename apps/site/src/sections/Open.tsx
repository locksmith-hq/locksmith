import { ArrowRight, Building2, Circle, CircleCheck, CircleDashed, Cloud, Code, Hammer, Server } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Pill } from "@locksmith-hq/ui/pill";
import { OPEN } from "../content";

const TONE = { Done: "live", "In progress": "warning", Planned: undefined } as const;
const ICON = { Done: CircleCheck, "In progress": CircleDashed, Planned: Circle } as const;
const STATE_TONE = { Free: "live", Beta: "live", "In development": "warning", Planned: undefined } as const;
const ICONS = {
  "Open source": Code,
  "Self-service, your way": Cloud,
  "Team, Business and Enterprise": Building2,
  "Your servers": Server,
  "Locksmith Cloud": Cloud,
} as const;

const linkProps = (href: string) => (href.startsWith("http") ? { target: "_blank", rel: "noreferrer" } : {});

// Open source: three steps from the free core (open source, then self-service on your servers or in Locksmith
// Cloud, then Team and Enterprise), then where the build stands as one board across the page, from the first
// phase on the left to general availability on the right.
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
        <ol className="open-paths" aria-label="Ways to use Locksmith">
          {OPEN.paths.map((p) => {
            const Icon = ICONS[p.name];
            return (
              <li key={p.name} className="panel open-path" data-step={p.step}>
                <div className="open-path-head">
                  <span className="open-path-icon" aria-hidden="true">
                    <Icon />
                  </span>
                  <span className="open-path-step" aria-hidden="true">
                    {p.step}
                  </span>
                  {"state" in p && <Pill tone={STATE_TONE[p.state]}>{p.state}</Pill>}
                </div>
                <h3>{p.name}</h3>
                <p>{p.text}</p>
                {"ways" in p && (
                  <ul className="open-ways">
                    {p.ways.map((w) => {
                      const WayIcon = ICONS[w.name];
                      return (
                        <li key={w.name}>
                          <a href={w.href} {...linkProps(w.href)}>
                            <WayIcon aria-hidden="true" />
                            <span className="open-way-text">
                              <strong>{w.name}</strong>
                              <span>{w.text}</span>
                            </span>
                            <Pill tone={STATE_TONE[w.state]}>{w.state}</Pill>
                          </a>
                        </li>
                      );
                    })}
                  </ul>
                )}
                {"action" in p && (
                  <Button variant="outline" size="lg" asChild className="btn open-path-action">
                    <a href={p.action.href} {...linkProps(p.action.href)}>
                      {p.action.label}
                      <ArrowRight />
                      {p.action.href.startsWith("http") && <span className="sr-only"> (opens in a new tab)</span>}
                    </a>
                  </Button>
                )}
              </li>
            );
          })}
        </ol>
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
