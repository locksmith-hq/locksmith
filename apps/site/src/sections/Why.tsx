import { Check } from "lucide-react";
import { Pill } from "@locksmith-hq/ui/pill";
import { ScopeChip } from "@locksmith-hq/ui/scope-chip";
import { AgentLogo } from "../Agents";
import { WHY } from "../content";

// Made up for the picture, like the other names in them.
const PEOPLE = [
  { who: "Emily", agent: "Claude Code", where: "payments", scopes: ["http"] },
  { who: "Jake", agent: "Cursor", where: "web", scopes: ["git"] },
  { who: "Olivia", agent: "Codex", where: "billing", scopes: ["db"] },
] as const;

// A key's access log with nothing in it: the agent read the key, and no row says who, which agent or when.
function EmptyLog() {
  return (
    <div className="why-log">
      <p className="why-log-head">
        <span>Access log</span>
        <code>STRIPE_SECRET_KEY</code>
      </p>
      <p className="why-log-cols">
        <span>Who</span>
        <span>Agent</span>
        <span>When</span>
      </p>
      <div className="why-log-rows">
        {[0, 1, 2].map((i) => (
          <p key={i}>
            <span />
            <span />
            <span />
          </p>
        ))}
        <strong>No entries</strong>
      </div>
    </div>
  );
}

// One picture for each reason: an agent reading a key with nothing on record, people whose agents reach only
// what they were given, and an agent at work inside a product.
function Picture({ at }: { at: number }) {
  if (at === 0) return <EmptyLog />;
  if (at === 1)
    return (
      <div className="prod-console why-people">
        {PEOPLE.map((p) => (
          <p key={p.who} className="prod-row">
            <span className="agent-name">
              <AgentLogo name={p.agent} />
              <strong>{p.who}</strong>
              <span className="tier-dim">{p.where}</span>
            </span>
            <span className="chips">
              {p.scopes.map((s) => (
                <ScopeChip key={s}>{s}</ScopeChip>
              ))}
            </span>
          </p>
        ))}
      </div>
    );
  return (
    <pre className="tier-term">
      <span>support-agent · production</span>
      <span>refund ch_3Q… via Stripe</span>
      <span> </span>
      <span className="tier-dim"># runs all day, with a live key</span>
    </pre>
  );
}

// Why Locksmith exists: three reasons side by side, each with what it looks like and what Locksmith does about it.
export function Why() {
  return (
    <section id="why" className="ground-surface" aria-labelledby="why-h">
      <div className="wrap">
        <div className="head">
          <h2 id="why-h">
            {WHY.title} <span className="stake">{WHY.stake}</span>
          </h2>
          <p>{WHY.lead}</p>
        </div>
        <ul className="tiers">
          {WHY.reasons.map((r, i) => (
            <li key={r.name}>
              <h3>{r.name}</h3>
              <p className="tier-text">{r.text}</p>
              <div className="panel tier-picture" data-ui inert>
                <Picture at={i} />
              </div>
              <ul className="tier-items">
                <li data-planned={("planned" in r && r.planned) || undefined}>
                  {"planned" in r && r.planned ? <Pill>In progress</Pill> : <Check aria-hidden="true" />}
                  <span>{r.answer}</span>
                </li>
              </ul>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
