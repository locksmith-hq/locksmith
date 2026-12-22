import type { ReactNode } from "react";
import { Lock } from "lucide-react";
import { Pill } from "@locksmith-hq/ui/pill";
import { AgentLogo, Agents } from "../Agents";
import { PRODUCTS } from "../content";

type Id = (typeof PRODUCTS.items)[number]["id"];

// One small true fragment for each product: its own commands, tool names and calls. The names in the console and
// the desktop picture are made up, like the other names in the pictures.
const PICTURES: Record<Id, ReactNode> = {
  console: (
    <div className="prod-console">
      <p className="tier-dim">
        acme / payments-api / <strong>production</strong>
      </p>
      {["STRIPE_SECRET_KEY", "DATABASE_URL"].map((n) => (
        <p key={n} className="prod-row">
          <code>{n}</code>
          <span className="sealed">
            <Lock />
            Sealed
          </span>
        </p>
      ))}
    </div>
  ),
  desktop: (
    <div className="prod-console">
      {[
        ["Claude Code", "stripe-live", "live"],
        ["Codex", "aws-dev", undefined],
      ].map(([agent, key, tone]) => (
        <p key={agent} className="prod-row">
          <span>
            <strong className="agent-name">
              <AgentLogo name={agent as "Claude Code" | "Codex"} />
              {agent}
            </strong>{" "}
            <span className="tier-dim">{key}</span>
          </span>
          <Pill tone={tone as "live" | undefined}>{tone ? "Active" : "Ended"}</Pill>
        </p>
      ))}
    </div>
  ),
  cli: (
    <pre className="tier-term">
      <span>$ smith run -- npm start</span>
      <span>$ smith scan --staged</span>
    </pre>
  ),
  gateway: (
    <pre className="tier-term">
      <span>agent → gateway → Stripe</span>
      <span className="tier-dim"> + the key, on the way out</span>
    </pre>
  ),
  mcp: (
    <pre className="tier-term">
      <span>list_grants</span>
      <span>relay_request</span>
    </pre>
  ),
  plugins: <Agents />,
  action: (
    <pre className="tier-term">
      <span>uses: …/github-action@sha</span>
      <span className="tier-dim">with: smith-version, policy</span>
    </pre>
  ),
  sdk: (
    <pre className="tier-term">
      <span>
        createLocksmith({"{"} token {"}"})
      </span>
      <span className="tier-dim">await ls.GET("/v1/agents")</span>
    </pre>
  ),
};

// Everything Locksmith ships, as a grid of tiles: what each one is, a fragment of it, and whether it is built
// or in progress.
export function Products() {
  return (
    <section id="products" className="ground-surface" aria-labelledby="products-h">
      <div className="wrap">
        <div className="head">
          <h1 id="products-h">{PRODUCTS.title}</h1>
        </div>
        <ul className="prods">
          {PRODUCTS.items.map((p) => (
            <li key={p.id} data-id={p.id} className="panel">
              <div className="prod-head">
                <h2>
                  <a href={`/products/${p.id}/`}>{p.name}</a>
                </h2>
                <Pill tone={p.state === "Built" ? "live" : "warning"}>{p.state}</Pill>
              </div>
              <p className="tier-text">{p.text}</p>
              <div className="prod-picture" data-ui inert>
                {PICTURES[p.id]}
              </div>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
