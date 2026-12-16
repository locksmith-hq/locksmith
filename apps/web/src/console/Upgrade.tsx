// The Upgrade page of the open console: what each plan adds, and the way to the next one. It shows no prices:
// the plan catalog is in the billing module (see paid.ts). With that module the button goes to its page. Without it,
// on sample data the console just moves the workspace to the plan. On a real workspace only the API can change a plan
// (switching it on screen would unlock pages the API still refuses): a dev build's `paid.changePlan` asks it to, and
// with neither there is no button.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import * as seed from "./data";
import { Head } from "./kit";
import { useState } from "react";
import { paid } from "./paid";
import { FEATURES, livePlan, salesLink, setLivePlan, workspaceCap, type PlanId } from "./plans";

const PLANS: { id: PlanId; who: string }[] = [
  { id: "Free", who: "One user or a small project, with everything needed to keep secrets from agents." },
  {
    id: "Team",
    who: "Teams that share projects: groups, approvals from other users and notifications where you work.",
  },
  { id: "Enterprise", who: "Companies with an identity provider, audit pipelines and their own roles." },
];
const ORDER: PlanId[] = ["Free", "Team", "Enterprise"];

export function Upgrade({
  name,
  plan,
  setPlan,
  say,
}: {
  name: string;
  plan: PlanId;
  setPlan: (p: PlanId) => void;
  say: (note: string) => void;
}) {
  const [changing, setChanging] = useState<PlanId | null>(null);
  const changePlan = paid.changePlan;
  // A real workspace's plan is the API's: ask it, then show what it now reports.
  const change = (to: PlanId) => {
    if (!changePlan) return;
    setChanging(to);
    changePlan(to)
      .then((e) => {
        setLivePlan(e);
        setPlan(livePlan.id ?? "Free");
      })
      .catch((e: unknown) => say(e instanceof Error ? e.message : `The plan could not be changed to ${to}.`))
      .finally(() => setChanging(null));
  };
  return (
    <section>
      <Head title="Upgrade" sub={`${name} is on the ${plan} plan. What the other plans add:`} />
      {seed.live.on && !paid.billing && !changePlan && plan !== "Enterprise" && (
        <Alert className="mb-4">
          <AlertDescription>
            Billing is not connected to this console yet, so the plan cannot be changed here.
          </AlertDescription>
        </Alert>
      )}
      <div className="plans">
        {PLANS.map((p) => {
          const adds = Object.values(FEATURES).filter((f) => f.plan === p.id);
          const current = p.id === plan;
          const above = ORDER.indexOf(p.id) > ORDER.indexOf(plan);
          return (
            <Card variant="panel" key={p.id} className="panel plan flex flex-col" data-current={current || undefined}>
              <h2>{p.id}</h2>
              <div className="plan-tag">{current && <Badge>Current plan</Badge>}</div>
              <p className="text-muted-foreground">{p.who}</p>
              <p className="plan-limit">
                {workspaceCap(p.id) === null
                  ? "As many workspaces as you need"
                  : workspaceCap(p.id) === 1
                    ? "1 workspace"
                    : `Up to ${workspaceCap(p.id)} workspaces`}
              </p>
              {adds.length > 0 && (
                <ul className="plan-adds">
                  {adds.map((f) => (
                    <li key={f.title}>{f.title}</li>
                  ))}
                </ul>
              )}
              <div className="plan-action">
                {/* The dev switch also goes back down, so a workspace can be tried on each plan. */}
                {!above && !current && changePlan && seed.live.on && (
                  <Button variant="outline" type="button" disabled={changing !== null} onClick={() => change(p.id)}>
                    {changing === p.id ? `Moving to ${p.id}…` : `Move to ${p.id}`}
                  </Button>
                )}
                {above &&
                  // The plan switch reaches every plan, Enterprise too; without it Enterprise is a sales talk.
                  (changePlan && seed.live.on && !paid.billing ? (
                    <Button type="button" disabled={changing !== null} onClick={() => change(p.id)}>
                      {changing === p.id ? `Moving to ${p.id}…` : `Upgrade to ${p.id}`}
                    </Button>
                  ) : p.id === "Enterprise" ? (
                    salesLink() && (
                      <Button asChild variant="outline">
                        <a href={salesLink()}>Talk to us</a>
                      </Button>
                    )
                  ) : paid.billing ? (
                    <Button asChild>
                      <a href="#/billing">Upgrade to {p.id}</a>
                    </Button>
                  ) : seed.live.on ? null : (
                    <Button type="button" onClick={() => setPlan(p.id)}>
                      Upgrade to {p.id}
                    </Button>
                  ))}
              </div>
            </Card>
          );
        })}
      </div>
    </section>
  );
}
