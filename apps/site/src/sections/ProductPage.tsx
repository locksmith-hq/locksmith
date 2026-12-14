import { lazy, Suspense, useRef, useState } from "react";
import { useInView, useReducedMotion } from "motion/react";
import type { CSSProperties, ReactNode } from "react";
import {
  AppWindow,
  ArrowRight,
  Braces,
  Pause,
  Play,
  LayoutDashboard,
  Plug,
  Puzzle,
  SquareTerminal,
  Waypoints,
  Workflow,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { Mark } from "@locksmith-hq/ui/mark";
import { Pill } from "@locksmith-hq/ui/pill";
import { AgentLogo } from "../Agents";
import { ACTION, AGENTS, PRODUCT_PAGES, PRODUCTS } from "../content";
import { Products } from "./Products";

// Each page loads only the home sections it shows, so a page without the relay never downloads it.
const Frame = lazy(() => import("./Frame").then((m) => ({ default: m.Frame })));
const Leak = lazy(() => import("./Leak").then((m) => ({ default: m.Leak })));
const Mcp = lazy(() => import("./Mcp").then((m) => ({ default: m.Mcp })));
const Platform = lazy(() => import("./Platform").then((m) => ({ default: m.Platform })));
const Secrets = lazy(() => import("./Secrets").then((m) => ({ default: m.Secrets })));
const Ways = lazy(() => import("./Ways").then((m) => ({ default: m.Ways })));

// The ids are the keys of the pages' own content; content.ts keeps the two lists in step.
type Id = keyof typeof PRODUCT_PAGES.points;
type Item = Omit<(typeof PRODUCTS.items)[number], "id"> & { id: Id };

const ICON: Record<Id, LucideIcon> = {
  console: LayoutDashboard,
  desktop: AppWindow,
  cli: SquareTerminal,
  gateway: Waypoints,
  mcp: Plug,
  plugins: Puzzle,
  action: Workflow,
  sdk: Braces,
};

// A guilloche: the engraved rosette of a banknote or a safe door. Each line is one wave wound round a circle,
// and a set of them a phase apart weaves the band.
function rose(lines: number, waves: number, mid: number, depth: number) {
  return Array.from({ length: lines }, (_, j) => {
    const phase = (j / lines) * 2 * Math.PI;
    let d = "";
    for (let i = 0; i <= 360; i += 2) {
      const a = (i * Math.PI) / 180;
      const r = mid + depth * Math.cos(waves * a + phase);
      d += `${i ? "L" : "M"}${(r * Math.cos(a)).toFixed(1)} ${(r * Math.sin(a)).toFixed(1)}`;
    }
    return d + "Z";
  });
}
const OUTER = rose(10, 12, 158, 34);
const INNER = rose(8, 9, 92, 22);

// The product's emblem: the vault mark on two engraved bands that turn against each other, a slow ring going
// out from it, and the product's own sign on a plate at its corner. The mark plays its one motion on a loop.
function Emblem({ id }: { id: Id }) {
  const Icon = ICON[id];
  const root = useRef<HTMLDivElement>(null);
  const seen = useInView(root, { amount: 0.3 });
  const still = useReducedMotion();
  const [paused, setPaused] = useState(false);
  const run = seen && !still && !paused;
  return (
    <div className="emblem-wrap" ref={root}>
      <div className="emblem" aria-hidden="true" data-paused={!run || undefined}>
        <svg className="emblem-rose" viewBox="-200 -200 400 400">
          <g className="emblem-turn">
            {OUTER.map((d) => (
              <path key={d} d={d} />
            ))}
          </g>
          <g className="emblem-turn" data-back>
            {INNER.map((d) => (
              <path key={d} d={d} />
            ))}
          </g>
        </svg>
        <span className="emblem-pulse" />
        <span className="emblem-plate">
          <Mark size={200} animated={run} />
        </span>
        <span className="emblem-sign">
          <Icon />
        </span>
      </div>
      {still ? null : (
        <Button
          variant="outline"
          size="icon-sm"
          className="panel-pause"
          aria-label={paused ? "Play the animation" : "Pause the animation"}
          onClick={() => setPaused(!paused)}
        >
          {paused ? <Play /> : <Pause />}
        </Button>
      )}
    </div>
  );
}

// The first screen of a product's page: what it is and how far along on the left, its emblem on the right, and
// three things the repository says about it along the foot.
function ProductHero({ p }: { p: Item }) {
  return (
    <section id="overview" className="phero" data-enter aria-labelledby="overview-h">
      <div className="wrap">
        <div className="cols phero-top">
          <div className="phero-words side">
            <Pill tone={p.state === "Built" ? "live" : "warning"} className="enter">
              {p.state}
            </Pill>
            <h1 id="overview-h" className="enter" style={{ "--i": 1 } as CSSProperties}>
              {p.name}
            </h1>
            <p className="enter" style={{ "--i": 2 } as CSSProperties}>
              {p.text}
            </p>
            <div className="phero-actions enter" style={{ "--i": 3 } as CSSProperties}>
              <Button size="lg" asChild className="btn">
                <a href="#join">
                  {ACTION}
                  <ArrowRight />
                </a>
              </Button>
              <Button variant="outline" size="lg" asChild className="btn">
                <a href="/products/">
                  {PRODUCTS.all}
                  <ArrowRight />
                </a>
              </Button>
            </div>
          </div>
          <div className="phero-art main">
            <Emblem id={p.id} />
          </div>
        </div>
        <dl className="points points-row">
          {PRODUCT_PAGES.points[p.id].map((x) => (
            <div key={x.name}>
              <dt>{x.name}</dt>
              <dd>{x.text}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

// The smith commands, one at a time: pick one on the left and the terminal types it, with what it does under it
// as the command's own help says it.
function Commands() {
  const { title, commands } = PRODUCT_PAGES.cli;
  const [at, setAt] = useState(1);
  const c = commands[at]!;
  return (
    <section id="commands" className="ground-surface" aria-labelledby="commands-h">
      <div className="wrap">
        <div className="head">
          <h2 id="commands-h">{title}</h2>
        </div>
        <div className="cols deck">
          <ol className="deck-list side">
            {commands.map((x, i) => (
              <li key={x.cmd}>
                <button type="button" aria-pressed={i === at} onClick={() => setAt(i)}>
                  <code>{x.cmd.split(" ").slice(0, 2).join(" ")}</code>
                </button>
              </li>
            ))}
          </ol>
          <div className="panel deck-term main" data-ui>
            <div className="code-head">
              <span>~/payments-api</span>
              <CopyButton value={c.cmd} label="the command" />
            </div>
            <pre key={at} aria-live="polite">
              <span className="typed" style={{ "--n": c.cmd.length + 2 } as CSSProperties}>
                $ {c.cmd}
              </span>
              {"\n"}
              <span className="deck-help"># {c.text}</span>
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}

// A file from the repository beside what its lines mean: the action's workflow, the SDK's first call.
function Code(props: {
  id: string;
  title: string;
  file: string;
  code: readonly string[];
  list: readonly { name: string; text: string }[];
}) {
  return (
    <section id={props.id} className="ground-surface" aria-labelledby={`${props.id}-h`}>
      <div className="wrap">
        <div className="head">
          <h2 id={`${props.id}-h`}>{props.title}</h2>
        </div>
        <div className="cols code-split">
          <dl className="points side">
            {props.list.map((x) => (
              <div key={x.name}>
                <dt>
                  <code>{x.name}</code>
                </dt>
                <dd>{x.text}</dd>
              </div>
            ))}
          </dl>
          <div className="panel code-panel main" data-ui>
            <div className="code-head">
              <span>{props.file}</span>
              <CopyButton value={props.code.join("\n")} label="the file" />
            </div>
            <pre>
              {props.code.map((l, i) => (
                <span key={i} className="code-line">
                  {l || " "}
                </span>
              ))}
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}

// The nine agents as a wall of their own marks.
function AgentsWall() {
  return (
    <section id="agents" className="ground-surface" aria-labelledby="agents-h">
      <div className="wrap">
        <div className="head">
          <h2 id="agents-h">{PRODUCT_PAGES.plugins.title}</h2>
        </div>
        <ul className="wall">
          {AGENTS.map((a) => (
            <li key={a.name}>
              <AgentLogo name={a.name} />
              <strong>{a.name}</strong>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

// What each page shows after its first screen: the product itself, live, as the home page draws it.
const SHOWS: Record<Id, () => ReactNode> = {
  console: () => (
    <>
      <Secrets />
      <Platform />
    </>
  ),
  desktop: () => <Frame />,
  cli: () => <Commands />,
  gateway: () => (
    <>
      <Ways />
      <Leak />
    </>
  ),
  mcp: () => <Mcp />,
  plugins: () => <AgentsWall />,
  action: () => <Code id="workflow" {...PRODUCT_PAGES.action} />,
  sdk: () => <Code id="client" {...PRODUCT_PAGES.sdk} />,
};

// One product on a page of its own: its first screen, the product live, and the way to the others. An address
// that names no product shows them all.
export function ProductPage({ id }: { id: string }) {
  const p = (PRODUCTS.items as readonly Item[]).find((x) => x.id === id && x.id in ICON);
  if (!p) return <Products />;
  return (
    <>
      <ProductHero p={p} />
      <Suspense fallback={null}>{SHOWS[p.id]()}</Suspense>
      <section id="more" aria-labelledby="more-h">
        <div className="wrap">
          <div className="head">
            <h2 id="more-h">{PRODUCT_PAGES.more}</h2>
          </div>
          <ul className="prods prods-more">
            {(PRODUCTS.items as readonly Item[])
              .filter((x) => x.id !== p.id)
              .map((x) => {
                const Icon = ICON[x.id];
                return (
                  <li key={x.id} data-id={x.id} className="panel">
                    <div className="prod-head">
                      <h3>
                        <a href={`/products/${x.id}/`}>{x.name}</a>
                      </h3>
                      <Icon aria-hidden="true" />
                    </div>
                    <p className="tier-text">{x.text}</p>
                  </li>
                );
              })}
          </ul>
        </div>
      </section>
    </>
  );
}
