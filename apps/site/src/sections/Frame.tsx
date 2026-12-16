import { useRef, useState } from "react";
import { Activity, KeyRound, LayoutDashboard, ScrollText, SquareTerminal, Ticket, Waypoints } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { HoldToConfirm } from "@locksmith-hq/ui/hold-to-confirm";
import { Facts } from "@locksmith-hq/ui/facts";
import { LeaseTimer } from "@locksmith-hq/ui/lease-timer";
import { Mark } from "@locksmith-hq/ui/mark";
import { Pill } from "@locksmith-hq/ui/pill";
import { ScopeChip } from "@locksmith-hq/ui/scope-chip";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { AgentLogo } from "../Agents";
import { FRAME } from "../content";
import { HeadMark } from "./HeadMark";

const MIN = 60 * 1000;

// The desktop app's own screens, in its own order (apps/desktop).
const SCREENS = [
  ["Overview", LayoutDashboard],
  ["Sessions", Activity],
  ["Keys", KeyRound],
  ["Tokens", Ticket],
  ["Relays", Waypoints],
  ["Audit", ScrollText],
] as const;

const SESSIONS = [
  {
    agent: "Claude Code",
    command: "claude",
    where: "payments-api / production",
    scopes: ["run", "git", "http"],
    left: 42,
  },
  { agent: "Cursor", command: "cursor-agent", where: "web / staging", scopes: ["run", "http"], left: 27 },
  { agent: "Codex", command: "codex exec", where: "billing / staging", scopes: ["run", "db"], left: 9 },
] as const;

// The product, big: the desktop app on its Sessions screen, the list beside the open session, made from the
// app's own parts. One control in it is live, as in the app: hold "Revoke session" and the open session ends
// at once, its timer stops, the list marks it and the activity gains the entry. "Start the session again" resets the
// picture. Everything else in the window is a picture and takes no keyboard.
export function Frame() {
  const [start] = useState(() => Date.now());
  const [revoked, setRevoked] = useState(false);
  const head = useRef<HTMLDivElement>(null);
  // The control swaps for its opposite, so the keyboard's place moves to the new one.
  const flip = (to: boolean) => {
    setRevoked(to);
    requestAnimationFrame(() => head.current?.querySelector("button")?.focus());
  };
  const open = SESSIONS[0];
  return (
    <section id="product" className="ground-surface" aria-labelledby="product-h">
      <div className="wrap">
        <div className="head">
          <h2 id="product-h">
            <HeadMark icon={SquareTerminal} />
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
            aria-label="The Locksmith desktop app on its Sessions screen. Three agents have live sessions. The open one, Claude Code, shows its scopes, the time it has left and everything it did."
          >
            <div className="app-in">
              <div className="app-bar">
                <Mark small size={18} />
                <span>Locksmith</span>
                <Pill tone="live">Unlocked</Pill>
              </div>
              <ul className="app-side" inert>
                {SCREENS.map(([name, Icon]) => (
                  <li key={name} data-on={name === "Sessions" || undefined}>
                    <Icon />
                    {name}
                  </li>
                ))}
              </ul>
              <div className="app-list" inert>
                <p className="app-title">
                  Sessions <span>{revoked ? 2 : 3} live</span>
                </p>
                <ul>
                  {SESSIONS.map((s, i) => (
                    <li key={s.agent} data-on={i === 0 || undefined} data-ended={(revoked && i === 0) || undefined}>
                      <p>
                        <strong className="agent-name">
                          <AgentLogo name={s.agent} />
                          {s.agent}
                        </strong>
                        {revoked && i === 0 ? (
                          <Pill tone="danger">Revoked</Pill>
                        ) : (
                          <LeaseTimer expiresAt={start + s.left * MIN} total={60 * MIN} label="Session" />
                        )}
                      </p>
                      <p>
                        <code>{s.command}</code> in {s.where}
                      </p>
                      <p>
                        {s.scopes.map((x) => (
                          <ScopeChip key={x}>{x}</ScopeChip>
                        ))}
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
              <div className="app-open">
                <div className="app-open-head" ref={head}>
                  <p className="app-title">
                    <span className="agent-name">
                      <AgentLogo name={open.agent} />
                      {open.agent}
                    </span>{" "}
                    <span>ls_8f2a1c04</span>
                  </p>
                  {revoked ? (
                    <Button variant="outline" size="sm" onClick={() => flip(false)}>
                      Start the session again
                    </Button>
                  ) : (
                    <HoldToConfirm size="sm" onConfirm={() => flip(true)}>
                      Hold to revoke
                    </HoldToConfirm>
                  )}
                </div>
                <p className="sr-only" role="status">
                  {revoked ? "Session revoked. Its token stopped working at once." : ""}
                </p>
                <Facts
                  inert
                  items={[
                    { label: "Command", value: <code>{open.command}</code> },
                    { label: "Project", value: open.where },
                    { label: "Started by", value: "You, 18 minutes ago" },
                    { label: "Token", value: <code>lsk_9c1e…</code> },
                  ]}
                />
                <p className="app-title">Activity</p>
                <Timeline
                  inert
                  items={[
                    ...(revoked
                      ? [
                          {
                            title: "Session revoked",
                            when: "now",
                            tone: "danger" as const,
                            children: "By you. Its token lsk_9c1e… stopped working at once.",
                          },
                        ]
                      : []),
                    {
                      title: "Push signed for acme/payments-api",
                      when: "2 min ago",
                      by: "agent",
                      children: "git, with key github-deploy",
                    },
                    {
                      title: "GET api.stripe.com/v1/charges relayed",
                      when: "9 min ago",
                      by: "agent",
                      children: "http, with key stripe-live. The key was removed from the answer.",
                    },
                    {
                      title: "Call to pastebin.com blocked",
                      when: "14 min ago",
                      tone: "danger",
                      children: "The host is not in this session's scopes.",
                    },
                    {
                      title: "Session started",
                      when: "18 min ago",
                      tone: "live",
                      children: "Scopes run, git and http, for 60 minutes.",
                    },
                  ]}
                />
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
