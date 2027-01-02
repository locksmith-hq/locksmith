import { useState } from "react";
import { ArrowRight, Check, Coins, Minus, ThumbsUp } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { ACTION, PRICING } from "../content";
import { HeroDust } from "../Particles";
import { COMPARE, PLAN_NAMES, PLAN_QUESTIONS, PLANS, type Cell, type PlanColumn, type PlanName } from "../plans";

const BADGE = { "Most popular": ThumbsUp, "Best value": Coins } as const;

function Column({ p }: { p: PlanColumn }) {
  const Badge = p.badge && BADGE[p.badge];
  const id = `plan-${p.name.toLowerCase()}`;
  return (
    <li className="panel plan" data-plan={p.name}>
      {Badge && (
        <span className="plan-badge">
          <Badge aria-hidden="true" />
          {p.badge}
        </span>
      )}
      <div>
        <h2 id={id}>{p.name}</h2>
        <p className="tier-text">{p.who}</p>
      </div>
      <div className="plan-cost">
        <p className="plan-amount">
          <strong data-soon={p.price === "Soon" || undefined}>{p.price}</strong>
          {p.price !== "Soon" && <span>up to 3 users</span>}
        </p>
        <p className="plan-bill">{p.price !== "Soon" && "No credit card required"}</p>
      </div>
      <Button
        variant={p.badge === "Most popular" ? "default" : "outline"}
        size="lg"
        asChild
        className="btn plan-action"
      >
        <a href="#join" aria-describedby={id}>
          {ACTION}
          <ArrowRight />
        </a>
      </Button>
      <dl className="plan-facts">
        {p.facts.map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <div>
        <p className="plan-includes" data-all={p.name !== "Free" || undefined}>
          {p.includes}
        </p>
        <ul className="plan-features">
          {p.features.map((x) => (
            <li key={x}>
              <Check aria-hidden="true" />
              {x}
            </li>
          ))}
        </ul>
      </div>
    </li>
  );
}

// The plans of Locksmith Cloud side by side.
export function Pricing() {
  return (
    <>
      <section id="pricing" aria-labelledby="pricing-h">
        <HeroDust />
        <div className="wrap">
          <div className="head pricing-head">
            <h1 id="pricing-h">
              {PRICING.title[0]}
              <br />
              {PRICING.title[1]}
            </h1>
            <p>{PRICING.lead}</p>
            <p className="pricing-stage">{PRICING.stage}</p>
          </div>
          <ul className="plans">
            {PLANS.map((p) => (
              <Column key={p.name} p={p} />
            ))}
          </ul>
          <p className="pricing-fine">{PRICING.fine}</p>
          <ul className="pricing-notes">
            {PRICING.notes.map((n) => (
              <li key={n.name}>
                <h3>{n.name}</h3>
                <p>{n.text}</p>
                {"action" in n && (
                  <a href={n.action.href} target="_blank" rel="noreferrer">
                    {n.action.label}
                    <ArrowRight aria-hidden="true" />
                    <span className="sr-only"> (opens in a new tab)</span>
                  </a>
                )}
              </li>
            ))}
          </ul>
        </div>
      </section>
      <Compare />
      <PlanQuestions />
    </>
  );
}

function Value({ v }: { v: Cell }) {
  if (typeof v === "string") return v;
  const Icon = v ? Check : Minus;
  return (
    <span className="cmp-mark" data-on={v || undefined}>
      <Icon aria-hidden="true" />
      <span className="sr-only">{v ? "Included" : "Not included"}</span>
    </span>
  );
}

// Every limit and feature in one table. A phone shows one plan at a time, picked above the rows.
function Compare() {
  const [shown, setShown] = useState<PlanName>("Team");
  return (
    <section id="compare" className="ground-surface" aria-labelledby="compare-h">
      <div className="wrap">
        <div className="head">
          <h2 id="compare-h">{PRICING.compare}</h2>
        </div>
        <ToggleGroup
          type="single"
          className="mb-4 w-full min-[820px]:hidden"
          value={shown}
          onValueChange={(v: string) => v && setShown(v as PlanName)}
          aria-label="Plan to show"
        >
          {PLAN_NAMES.map((n) => (
            <ToggleGroupItem key={n} value={n} className="min-h-11 flex-1 px-1">
              {n}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <table className="cmp" aria-labelledby="compare-h">
          <thead>
            <tr>
              <th scope="col">
                <span className="sr-only">Feature</span>
              </th>
              {PLAN_NAMES.map((n) => (
                <th key={n} scope="col" data-plan={n}>
                  {n}
                </th>
              ))}
            </tr>
          </thead>
          {COMPARE.map((g) => (
            <tbody key={g.name}>
              <tr className="cmp-group">
                <th colSpan={5} scope="rowgroup">
                  {g.name}
                </th>
              </tr>
              {g.rows.map((r) => (
                <tr key={r.name}>
                  <th scope="row">
                    {r.name}
                    {r.about && <small>{r.about}</small>}
                  </th>
                  {r.cells.map((v, i) => (
                    <td key={PLAN_NAMES[i]} data-plan={PLAN_NAMES[i]} data-shown={PLAN_NAMES[i] === shown || undefined}>
                      <Value v={v} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          ))}
        </table>
      </div>
    </section>
  );
}

function PlanQuestions() {
  return (
    <section id="plan-questions" aria-labelledby="plan-questions-h">
      <div className="wrap questions">
        <div className="head">
          <h2 id="plan-questions-h">{PRICING.questions}</h2>
        </div>
        <dl className="faq">
          {PLAN_QUESTIONS.map((x) => (
            <div key={x.q}>
              <dt>{x.q}</dt>
              <dd>{x.a}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}
