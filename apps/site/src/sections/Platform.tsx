import { ArrowRight, Check } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Avatar, AvatarFallback } from "@locksmith-hq/ui/avatar";
import { Pill } from "@locksmith-hq/ui/pill";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { PLATFORM } from "../content";

// Made up for the pictures, like the other names in them.
const MEMBERS = [
  { name: "Emily Carter", email: "emily@acme.example", role: "Owner" },
  { name: "Jake Turner", email: "jake@acme.example", role: "Admin" },
  { name: "Olivia Brooks", email: "olivia@acme.example", role: "Member" },
] as const;

const initials = (name: string) =>
  name
    .split(" ")
    .map((w) => w[0])
    .join("");

// One picture for each size, from the product's own parts: the CLI for one developer, the members of a team,
// the activity trail of an organization.
function Picture({ at }: { at: number }) {
  if (at === 0)
    return (
      <pre className="tier-term">
        <span>$ smith run -- npm start</span>
        <span className="tier-dim">payments-api / dev: 6 secrets</span>
        <span> </span>
        <span>$ smith scan --staged</span>
        <span className="tier-hit">src/config.ts:12: STRIPE_SECRET_KEY</span>
      </pre>
    );
  if (at === 1)
    return (
      <ul className="tier-members">
        {MEMBERS.map((m) => (
          <li key={m.email}>
            <Avatar size="sm">
              <AvatarFallback>{initials(m.name)}</AvatarFallback>
            </Avatar>
            <p>
              <strong>{m.name}</strong>
              <span>{m.email}</span>
            </p>
            <Pill tone={m.role === "Owner" ? "live" : undefined}>{m.role}</Pill>
          </li>
        ))}
      </ul>
    );
  return (
    <Timeline
      className="tier-trail"
      items={[
        {
          title: "STRIPE_SECRET_KEY updated to v5",
          when: "4 min ago",
          children: "By Jake Turner, in payments-api / production",
        },
        {
          title: "GET /v1/charges relayed",
          when: "9 min ago",
          by: "agent",
          children: "Claude Code, with key stripe-live",
        },
        {
          title: "Olivia Brooks joined as Member",
          when: "1 hour ago",
          tone: "live",
          children: "Invited by Emily Carter",
        },
      ]}
    />
  );
}

// Beyond agents: the secrets manager itself, as one stage that grows with a switch from one developer to a team
// to an organization. Each size says what it is, lists what is built (a planned line says so), and shows it.
export function Platform() {
  return (
    <section id="platform" aria-labelledby="platform-h">
      <div className="wrap">
        <div className="head">
          <h2 id="platform-h">{PLATFORM.title}</h2>
        </div>
        <Tabs defaultValue="0" className="scale">
          <TabsList className="scale-pick" aria-label="Workspace size">
            {PLATFORM.tiers.map((t, i) => (
              <TabsTrigger key={t.name} value={String(i)}>
                {t.name}
              </TabsTrigger>
            ))}
          </TabsList>
          {PLATFORM.tiers.map((t, i) => (
            <TabsContent key={t.name} value={String(i)} className="scale-stage">
              <div className="scale-words">
                <p className="scale-text">{t.text}</p>
                <ul className="scale-items">
                  {t.items.map((x) => (
                    <li key={x.name} data-planned={("planned" in x && x.planned) || undefined}>
                      {"planned" in x && x.planned ? <Pill>Planned</Pill> : <Check aria-hidden="true" />}
                      <span>{x.name}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <div className="panel scale-picture" data-ui inert>
                <Picture at={i} />
              </div>
            </TabsContent>
          ))}
        </Tabs>
        <Button variant="outline" size="lg" asChild className="btn more">
          <a href="/products/">
            See every product
            <ArrowRight />
          </a>
        </Button>
      </div>
    </section>
  );
}
