import { useRef, useState } from "react";
import { Activity, Bot, KeyRound, LayoutGrid, Search, Settings, ShieldCheck } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Mark } from "@locksmith-hq/ui/mark";
import { SessionCard } from "@locksmith-hq/ui/session-card";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { FRAME } from "../content";

// The desktop app's own pages, in its own order (apps/desktop/src/shell/pages.ts).
const PAGES = [
  ["Home", LayoutGrid],
  ["Approvals", ShieldCheck],
  ["Sessions", Activity],
  ["Agents", Bot],
  ["Secrets", KeyRound],
  ["Findings", Search],
  ["Settings", Settings],
] as const;

// What the open session did, in the app's own words (apps/desktop/src/pages/sessions/actions.ts).
const ACTIONS = [
  {
    title: "POST api.stripe.com",
    when: "1m ago",
    tone: "warning" as const,
    children: "Waits for approval, with STRIPE_SECRET_KEY",
  },
  { title: "GET api.stripe.com", when: "3m ago", children: "Answered 200, with STRIPE_SECRET_KEY" },
  { title: "Git push on github.com", when: "8m ago", children: "Allowed, with GITHUB_TOKEN" },
  { title: "Git fetch on github.com", when: "12m ago", children: "Allowed, with GITHUB_TOKEN" },
  { title: "AWS credentials in eu-west-1", when: "20m ago", tone: "danger" as const, children: "Denied: No grant" },
];

// The product, big: the desktop app on its Sessions page, the list beside the open session, made from the app's own
// parts. One control in it is live: "Revoke session" ends the open session and the list marks it (the app asks first).
// "Start the session again" resets the picture. Everything else in the window is a picture and takes no keyboard.
export function Frame() {
  const [revoked, setRevoked] = useState(false);
  const head = useRef<HTMLDivElement>(null);
  // The control swaps for its opposite, so the keyboard's place moves to the new one.
  const flip = (to: boolean) => {
    setRevoked(to);
    requestAnimationFrame(() => head.current?.querySelector("button")?.focus());
  };
  return (
    <section id="product" className="ground-surface" aria-labelledby="product-h">
      <div className="wrap">
        <div className="head">
          <h2 id="product-h" className="icon-title">
            <Activity aria-hidden="true" />
            {FRAME.title}
          </h2>
          <p>{FRAME.lead}</p>
        </div>
        <div className="app-corners">
          <div
            className="app frame"
            data-ui
            data-revoked={revoked || undefined}
            role="group"
            aria-label="The Locksmith desktop app on its Sessions page: two live sessions and an expired one. The open one, Claude Code, shows each call it made and the secret it used."
          >
            <div className="app-in">
              <div className="app-bar">
                <Mark small size={18} />
                <span>Locksmith</span>
              </div>
              <div className="app-side" inert>
                <Wordmark mark="left" size={15} />
                <p className="app-space">Acme</p>
                <ul>
                  {PAGES.map(([name, Icon]) => (
                    <li key={name} data-on={name === "Sessions" || undefined}>
                      <Icon />
                      {name}
                      {name === "Sessions" && <span>{revoked ? 1 : 2}</span>}
                    </li>
                  ))}
                </ul>
              </div>
              <div className="app-list" inert>
                <p className="app-title">Sessions</p>
                <SessionCard
                  logo="claude"
                  name="Claude Code"
                  detail="5 calls"
                  state={revoked ? "revoked" : "live"}
                  aside={revoked ? "Revoked" : "Live"}
                  selected
                />
                <SessionCard logo="openai" name="Codex" detail="2 calls" aside="Live" />
                <SessionCard logo="claude" name="Claude Code" detail="31 calls" state="expired" aside="Expired" />
              </div>
              <div className="app-open">
                <div className="app-open-head" ref={head}>
                  <p className="app-title">Claude Code</p>
                  {revoked ? (
                    <Button variant="outline" onClick={() => flip(false)}>
                      Start the session again
                    </Button>
                  ) : (
                    <Button variant="outline" className="text-(--destructive-text)" onClick={() => flip(true)}>
                      Revoke session
                    </Button>
                  )}
                </div>
                <p className="sr-only" role="status">
                  {revoked ? "Session revoked." : ""}
                </p>
                <Timeline inert items={ACTIONS} />
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
