// The billing page of the open console: the plan the workspace is on and how it pays. Without prices, invoices
// and usage: those are the billing module's (see paid.ts), which replaces this page when a build has it.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import * as seed from "./data";
import { Head } from "./kit";
import { FEATURES, offersUpgrade, type PlanId } from "./plans";

// Sample data: the console is not connected to a payment provider.
const CARD = { brand: "Visa", last4: "4242", expires: "08/2028", email: "billing@acme.example" };

export function PlanAndBilling({
  name,
  plan,
}: {
  ws: number;
  name: string;
  plan: PlanId;
  setPlan: (p: PlanId) => void;
}) {
  // A real workspace has no payment method until billing is connected; the sample card is for sample data only.
  const paying = plan !== "Free" && !seed.live.on;
  const adds = Object.values(FEATURES).filter((f) => f.plan === plan);
  return (
    <section>
      <Head title="Plan and billing" sub={`The plan ${name} is on, and how it pays.`} />
      <div className="grid gap-4">
        <Card variant="panel" className="panel block">
          <h2>
            Current plan <Badge>{plan}</Badge>
          </h2>
          {adds.length > 0 ? (
            <>
              <p className="text-muted-foreground">What {plan} adds to Free:</p>
              <ul className="m-0 mb-2.5 max-w-xl p-0 list-none">
                {adds.map((f) => (
                  <li
                    key={f.title}
                    className="flex min-h-[34px] items-center gap-2.5 border-t border-border first:border-t-0"
                  >
                    {f.title}
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <p className="text-muted-foreground">Everything in the open product, with no limits on what you keep.</p>
          )}
          {plan !== "Enterprise" && offersUpgrade() && (
            <Button asChild className="mt-3">
              <a href="#/upgrade">Upgrade</a>
            </Button>
          )}
        </Card>
        <Card variant="panel" className="panel block">
          <h2>Payment method</h2>
          {paying ? (
            <ul className="m-0 mb-2.5 max-w-xl p-0 list-none">
              <li className="flex min-h-[34px] items-center gap-2.5 border-t border-border first:border-t-0">
                <span>
                  {CARD.brand} ending {CARD.last4}
                </span>
                <span className="text-muted-foreground">Expires {CARD.expires}</span>
              </li>
              <li className="flex min-h-[34px] items-center gap-2.5 border-t border-border first:border-t-0">
                <span className="text-muted-foreground">Invoices go to</span>
                <span>{CARD.email}</span>
              </li>
            </ul>
          ) : (
            <p className="text-muted-foreground">
              {seed.live.on
                ? "No payment method. Billing is not connected yet."
                : "No payment method. You add one when you upgrade."}
            </p>
          )}
        </Card>
      </div>
    </section>
  );
}
