import { ArrowRight, Check, LockOpen } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Pill } from "@locksmith-hq/ui/pill";
import { PRICING } from "../content";

const TONE = { Beta: "live", "In development": "warning", Planned: "warning" } as const;

// The plans side by side: Free with its price, what it holds and the way to install it; Locksmith Cloud, still in
// development; the paid plans with what they will add and no price until one is set. Under them, the four
// operations no plan can ever gate.
export function Pricing() {
  return (
    <section id="pricing" aria-labelledby="pricing-h">
      <div className="wrap">
        <div className="head">
          <h1 id="pricing-h">{PRICING.title}</h1>
        </div>
        <ul className="plans">
          {PRICING.plans.map((p, i) => {
            const external = p.action.href.startsWith("http");
            return (
              <li key={p.name} className="panel plan" data-paid={i > 0 || undefined}>
                <div className="plan-head">
                  <h3>{p.name}</h3>
                  <Pill tone={TONE[p.state]}>{p.state}</Pill>
                </div>
                <p className="plan-price">{p.price}</p>
                <p className="tier-text">{p.note}</p>
                <ul className="tier-items">
                  {p.items.map((x) => (
                    <li key={x}>
                      <Check aria-hidden="true" />
                      <span>{x}</span>
                    </li>
                  ))}
                </ul>
                <Button variant={i === 0 ? "default" : "outline"} size="lg" asChild className="btn plan-action">
                  <a href={p.action.href} {...(external ? { target: "_blank", rel: "noreferrer" } : {})}>
                    {p.action.label}
                    <ArrowRight />
                    {external ? <span className="sr-only"> (opens in a new tab)</span> : null}
                  </a>
                </Button>
              </li>
            );
          })}
          <li className="plan plan-never">
            <LockOpen aria-hidden="true" className="plan-never-icon" />
            <h3>{PRICING.never.name}</h3>
            <p className="tier-text">{PRICING.never.text}</p>
            <ul className="plan-ops">
              {PRICING.never.items.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
          </li>
        </ul>
      </div>
    </section>
  );
}
