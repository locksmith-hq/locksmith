// Home as a dashboard: banners for what needs someone, counts, and charts of what the console already holds
// (sessions, secrets, grants, agents, users), so it reads the same on sample data and connected.
import { localDay, localDayStart, localWeekday } from "./time";
import { ChevronLeft, ChevronRight, OctagonAlert, TriangleAlert } from "lucide-react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { FlowMap, type FlowMapProps } from "@locksmith-hq/ui/flow-map";
import { Stat } from "@locksmith-hq/ui/stat";
import { blockOf } from "./AgentBlock";
import { useEffect, useState } from "react";
import { whenShown } from "./lazy";
import { isLive, refName, remote } from "./live";
import * as seed from "./data";
import type { Agent, Event, Member, Secret, Session } from "./data";

const HOUR = 3600;
const DAY = 24 * HOUR;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export interface DashboardInput {
  sessions: Session[];
  secrets: Secret[];
  agents: Agent[];
  members: Member[];
  /** Every agent is refused until an admin resumes them. */
  paused: boolean;
  /** Audit events of the last 7 days (or more); the refused and withheld ones are counted. */
  events: Pick<Event, "at" | "outcome">[];
  /** The events are one page of a longer list: the counts are "at least". */
  capped?: boolean;
  /** Seconds since the epoch. */
  now: number;
}

interface Banner {
  tone: "danger" | "warning";
  title: string;
  text: string;
  href: string;
  action: string;
}

/** The numbers, series and banners Home draws, from the console's own data. Pure, so dashboard.test.ts checks it. */
export function dashboardOf({ sessions, secrets: all, agents, members, paused, events, capped, now }: DashboardInput) {
  // A decoy is a trap, not one of the workspace's secrets: no count, chart or idle list includes it.
  const secrets = all.filter((s) => !s.decoy);
  const grants = secrets.flatMap((s) => s.grants);
  const live = sessions.filter((s) => s.state === "active");
  const today = localDayStart(now);
  const label = (t: number) => localDay(t);
  // One point per day of the last 14, oldest first; the last is today so far.
  const perDay = Array.from({ length: 14 }, (_, i) => {
    const start = today - (13 - i) * DAY;
    return { day: label(start), count: sessions.filter((s) => s.started >= start && s.started < start + DAY).length };
  });
  // The last 7 days by hour: a row per day (oldest first), a cell per hour.
  const heat = Array.from({ length: 7 }, (_, i) => {
    const start = today - (6 - i) * DAY;
    return {
      day: localWeekday(start),
      hours: Array.from(
        { length: 24 },
        (_, h) => sessions.filter((s) => s.started >= start + h * HOUR && s.started < start + (h + 1) * HOUR).length,
      ),
    };
  });
  const count = (keys: string[]) =>
    [...new Set(keys)]
      .map((k) => ({ name: k, count: keys.filter((x) => x === k).length }))
      .sort((a, b) => b.count - a.count);
  const age = (s: Secret) => (now - s.updated) / DAY;
  // A cloud role has no value to grow old.
  const valued = secrets.filter((s) => !s.cloudRole);
  const ages = [
    { name: "< 7 days", count: valued.filter((s) => age(s) < 7).length },
    { name: "7–30 days", count: valued.filter((s) => age(s) >= 7 && age(s) < 30).length },
    { name: "30–90 days", count: valued.filter((s) => age(s) >= 30 && age(s) < 90).length },
    { name: "90+ days", count: valued.filter((s) => age(s) >= 90).length },
  ];
  const expiringSoon = grants.filter((g) => g.expires !== null && g.expires > now && g.expires - now < DAY).length;
  const blocked = agents.filter((a) => blockOf(a)).length;
  const stale = ages[3]!.count;
  const week = events.filter((e) => e.at > now - 7 * DAY);
  const refused = week.filter((e) => e.outcome === "denied").length;
  const withheld = week.filter((e) => e.outcome === "redaction_failed").length;
  const banners: Banner[] = [];
  if (paused)
    banners.push({
      tone: "danger",
      title: "Every agent is paused",
      text: "The gateway refuses every agent and issues no token until an admin resumes them.",
      href: "#/access/settings",
      action: "Open gateway settings",
    });
  if (withheld)
    banners.push({
      tone: "danger",
      title: `${plural(withheld, "response")} withheld this week: redaction failed`,
      text: "The gateway could not strip a secret from an upstream answer, so the agent got nothing. Check those calls.",
      href: "#/access/activity",
      action: "Open activity",
    });
  if (expiringSoon)
    banners.push({
      tone: "warning",
      title: `${plural(expiringSoon, "grant")} ${expiringSoon === 1 ? "expires" : "expire"} within a day`,
      text: "Agents that rely on them are refused once they end. Extend the ones still needed.",
      href: "#/access/grants",
      action: "Review grants",
    });
  if (blocked)
    banners.push({
      tone: "warning",
      title: `${plural(blocked, "agent")} ${blocked === 1 ? "is" : "are"} blocked`,
      text: "The gateway refuses each call they make until the block ends.",
      href: "#/access/agents",
      action: "Review agents",
    });
  if (stale)
    banners.push({
      tone: "warning",
      title: `${plural(stale, "secret")} unchanged for 90 days or more`,
      text: "Long-lived values are the ones most worth rotating.",
      href: "#/secrets",
      action: "Open secrets",
    });
  const perDaySeen = perDay.some((p) => p.count > 0);
  const byRole = count(members.map((m) => m.role));
  return {
    banners,
    // A chart with nothing to draw is left out until there is. A lone owner is not a breakdown of roles.
    charts: {
      sessions: perDaySeen || heat.some((r) => r.hours.some((n) => n > 0)),
      ages: valued.length > 0,
      roles: members.length > 1,
      projects: secrets.length > 0,
      agents: grants.length > 0,
    },
    live: live.length,
    today: sessions.filter((s) => s.started >= today).length,
    agents: agents.length,
    agentsLive: new Set(live.map((s) => s.agent)).size,
    users: members.length,
    usersToday: members.filter((m) => m.seen !== undefined && m.seen > now - DAY).length,
    secrets: secrets.length,
    projects: new Set(secrets.map((s) => s.project)).size,
    grants: grants.length,
    expiringSoon,
    refused: `${refused}${capped ? "+" : ""}`,
    withheld: `${withheld}${capped ? "+" : ""}`,
    // Idle: not used in 30 days. A secret never used counts once its value is 30 days old, not from the day it is made.
    idle: secrets.filter((s) => now - (s.lastUsed ?? s.updated) > 30 * DAY).length,
    perDay,
    heat,
    byProject: count(secrets.map((s) => s.project)),
    byAgent: count(grants.map((g) => g.agent)),
    byRole,
    ages,
  };
}

export interface SetupInput {
  /** Every project of the workspace, with the environments it marks as production. */
  projects: { prod: string[] }[];
  /** Every secret of the workspace, not only the project in scope. */
  secrets: Secret[];
  agents: Agent[];
  /** AI tools connected now (MCP clients that are not disconnected). */
  clients: number;
  /** Agent sessions so far: an agent used a secret through the gateway. */
  sessions: number;
  /** Connections that sync secrets to another service. */
  connections: number;
  members: Member[];
  /** Whole environments or projects given to agents. */
  scopeGrants: number;
  requireCode: boolean;
  /** This Locksmith can send email, so a sign-in code can be required. */
  canSend: boolean;
  /** The plan has single sign-on. */
  sso: boolean;
  /** The viewer signed in through the company's identity provider, so single sign-on is set up. */
  ssoLogin: boolean;
  /** The viewer has opened the audit log in this workspace. */
  auditSeen: boolean;
}

export interface SetupStep {
  id: string;
  title: string;
  href: string;
  action: string;
  done: boolean;
}

/**
 * The setup of a workspace, in order, each step ticked from what the workspace already holds. Pure, so
 * dashboard.test.ts checks it.
 */
export function setupOf(i: SetupInput): SetupStep[] {
  const secrets = i.secrets.filter((s) => !s.decoy);
  const step = (id: string, title: string, href: string, action: string, done: boolean): SetupStep => ({
    id,
    title,
    href,
    action,
    done,
  });
  const steps: SetupStep[] = [
    step("project", "Create a project", "#/projects", "Create", i.projects.length > 0),
    // Marking production is what protects it: agents need an owner's say before they touch it.
    step(
      "environments",
      "Mark production",
      "#/environments",
      "Review",
      i.projects.some((p) => p.prod.length > 0),
    ),
    step("secret", "Add a secret", "#/secrets", "Add", secrets.length > 0),
    step("connect", "Connect an AI tool", "#/mcp", "Connect", i.clients > 0 || i.agents.length > 0),
    step(
      "access",
      "Give an agent access",
      "#/access/grants",
      "Grant",
      i.scopeGrants > 0 || secrets.some((s) => s.grants.length > 0),
    ),
    step("call", "Make a first gateway call", "#/access/sessions", "Watch", i.sessions > 0),
    step("sync", "Add a connection", "#/integrations", "Add", i.connections > 0),
  ];
  // The owner is the first member; an invite not yet accepted counts.
  steps.push(step("invite", "Invite a user", "#/members", "Invite", i.members.length > 1));
  // Without email and without single sign-on there is nothing this step could turn on, so it is left out.
  if (i.canSend || i.sso)
    steps.push(
      step(
        "sign-in",
        i.canSend && i.sso ? "Require 2FA or set up SSO" : i.canSend ? "Require 2FA" : "Set up SSO",
        i.canSend ? "#/settings/sign-in" : "#/settings/sso",
        "Set up",
        i.requireCode || i.ssoLogin,
      ),
    );
  steps.push(step("audit", "Check the audit log", "#/activity", "Open", i.auditSeen));
  return steps;
}

// The space a chart takes, so nothing moves when it arrives.
const space = <div className="h-48 w-full" aria-hidden="true" />;
const PerDay = whenShown(() => import("./DashboardCharts").then((m) => m.PerDay), space);
const Ages = whenShown(() => import("./DashboardCharts").then((m) => m.Ages), space);
const Ranked = whenShown(() => import("./DashboardCharts").then((m) => m.Ranked), space);

function Panel({ title, note, children }: { title: string; note: string; children: React.ReactNode }) {
  return (
    <Card variant="panel" className="dash-panel">
      <figure>
        <figcaption>
          <b>{title}</b>
          <span>{note}</span>
        </figcaption>
        {children}
      </figure>
    </Card>
  );
}

/** Sessions by day and hour: one hue, darker for more; each cell names its count on hover. */
function Heat({ rows }: { rows: { day: string; hours: number[] }[] }) {
  const max = Math.max(1, ...rows.flatMap((r) => r.hours));
  return (
    <div className="heat" role="img" aria-label="Sessions started by day and hour, last 7 days">
      {rows.map((r) => (
        <div key={r.day} className="heat-row">
          <span className="heat-day">{r.day}</span>
          {r.hours.map((n, h) => (
            <span
              key={h}
              className="heat-cell"
              style={{ "--heat": n / max } as React.CSSProperties}
              data-empty={n === 0 || undefined}
              title={`${r.day} ${String(h).padStart(2, "0")}:00, ${plural(n, "session")}`}
            />
          ))}
        </div>
      ))}
      <div className="heat-row heat-axis" aria-hidden="true">
        <span className="heat-day" />
        {[0, 6, 12, 18].map((h) => (
          <span key={h} style={{ gridColumn: `${h + 2} / span 6` }}>
            {String(h).padStart(2, "0")}:00
          </span>
        ))}
      </div>
    </div>
  );
}

/**
 * The last week's refused and withheld calls. Sample data reads the sample ledger; connected, one page of the
 * gateway's failed events of the week (the API has no count), so more than a page shows as "100+".
 */
const ACKED = "locksmith.console.acked";
const readAcked = (): string[] => {
  try {
    return JSON.parse(localStorage.getItem(ACKED) ?? "[]") as string[];
  } catch {
    return [];
  }
};

/**
 * The banners, one at a time. The arrows move through them; Acknowledge hides one in this browser until its title
 * changes (a new count is news again).
 */
function BannerStack({ banners }: { banners: Banner[] }) {
  const [acked, setAcked] = useState(readAcked);
  const [at, setAt] = useState(0);
  const open = banners.filter((b) => !acked.includes(b.title));
  if (open.length === 0) return null;
  const i = Math.min(at, open.length - 1);
  const b = open[i]!;
  const acknowledge = () => {
    // Keep only titles still raised, so the list does not grow forever.
    const next = [...acked.filter((t) => banners.some((x) => x.title === t)), b.title];
    try {
      localStorage.setItem(ACKED, JSON.stringify(next));
    } catch {
      // private window: acknowledged for this page only
    }
    setAcked(next);
  };
  // One alert at a time: the count and arrows say how many more wait, so nothing is drawn behind it.
  return (
    <div className="dash-banners">
      <Alert
        key={b.title}
        variant={b.tone === "danger" ? "destructive" : "warning"}
        aria-live="polite"
        className="items-center"
      >
        {b.tone === "danger" ? <OctagonAlert /> : <TriangleAlert />}
        <AlertTitle>{b.title}</AlertTitle>
        <AlertDescription>{b.text}</AlertDescription>
        <AlertAction className="dash-banner-actions">
          {open.length > 1 && (
            <span className="dash-banner-nav">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label="Previous alert"
                disabled={i === 0}
                onClick={() => setAt(i - 1)}
              >
                <ChevronLeft />
              </Button>
              <span className="dash-banner-count">
                {i + 1} of {open.length}
              </span>
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label="Next alert"
                disabled={i === open.length - 1}
                onClick={() => setAt(i + 1)}
              >
                <ChevronRight />
              </Button>
            </span>
          )}
          <Button asChild variant="outline" size="sm">
            <a href={b.href}>{b.action}</a>
          </Button>
          <Button variant="ghost" size="sm" onClick={acknowledge}>
            Acknowledge
          </Button>
        </AlertAction>
      </Alert>
    </div>
  );
}

type Recent = {
  events: Pick<Event, "at" | "outcome">[];
  capped: boolean;
  /** "unknown" when the ledger could not be read: the tiles say so instead of a 0. */
  read: "loading" | "yes" | "unknown";
};

function useRecentRefusals(now: number, own: string[] | undefined): Recent {
  const [got, setGot] = useState<Recent>(
    isLive() ? { events: [], capped: false, read: "loading" } : { events: seed.events, capped: false, read: "yes" },
  );
  const agents = own?.join(",");
  useEffect(() => {
    if (!isLive()) return;
    if (agents === "") return setGot({ events: [], capped: false, read: "yes" });
    let on = true;
    const from = new Date((now - 7 * DAY) * 1000).toISOString();
    const actor = agents?.split(",");
    remote.auditPage({ category: ["gateway"], result: ["failed"], from, ...(actor && { actor }) }, null).then(
      (page) => on && setGot({ events: page.events, capped: page.next !== null, read: "yes" }),
      () => on && setGot({ events: [], capped: false, read: "unknown" }),
    );
    return () => {
      on = false;
    };
  }, [now, agents]);
  return got;
}

/** One entry per call that reached a host: an attempt's outcome names no host, and a refused host is not recorded. */
const SENT = ["relay.attempt", "git.fetch", "git.push"];
const SHOWN = 10;

type Flow = FlowMapProps["flows"][number];

/** Calls per agent and host, the busiest first. Sample events name the host in their target. */
export function flowsOf(events: Pick<Event, "actor" | "target" | "host" | "outcome">[], agents: Agent[]): Flow[] {
  const by = new Map<string, Flow>();
  for (const e of events) {
    const host = e.host ?? /→ ([^\s,]+)/.exec(e.target)?.[1];
    if (!host) continue;
    const name = refName(e.actor);
    const p = agents.find((a) => a.name === name)?.profile;
    const logo = p?.logo ?? agentLogoFor(p?.product, name);
    const f = by.get(`${name} ${host}`) ?? { agent: name, ...(logo && { logo }), host, calls: 0, refused: 0 };
    f.calls++;
    if (e.outcome === "denied") f.refused = (f.refused ?? 0) + 1;
    by.set(`${name} ${host}`, f);
  }
  return [...by.values()].sort((a, b) => b.calls - a.calls);
}

/** Which agent called which host in the last day. Nothing shows until there is a call, or when it cannot be read. */
function Flows({ now, agents, own }: { now: number; agents: Agent[]; own: string[] | undefined }) {
  const [got, setGot] = useState<{ events: Event[]; capped: boolean }>(() => ({
    events: isLive() ? [] : seed.events.filter((e) => e.at > now - DAY),
    capped: false,
  }));
  const refs = own?.join(",");
  useEffect(() => {
    if (!isLive() || refs === "") return;
    let on = true;
    const from = new Date((now - DAY) * 1000).toISOString();
    remote.auditPage({ kind: SENT, from, ...(refs && { actor: refs.split(",") }) }, null).then(
      (page) => on && setGot({ events: page.events, capped: page.next !== null }),
      () => {}, // the page's other tiles say when the ledger cannot be read
    );
    return () => {
      on = false;
    };
  }, [now, refs]);
  const flows = flowsOf(got.events, agents);
  if (flows.length === 0) return null;
  return (
    <FlowMap
      className="mb-4"
      flows={flows.slice(0, SHOWN)}
      period={[
        got.capped ? `latest ${plural(got.events.length, "call")}` : "last 24 hours",
        flows.length > SHOWN && `the ${SHOWN} busiest of ${flows.length} routes`,
      ]
        .filter(Boolean)
        .join(", ")}
    />
  );
}

export type DashboardProps = Omit<DashboardInput, "events" | "capped"> & {
  /** The names of the viewer's own agents when the page is about those alone (a member's Home); all agents without it. */
  ownAgents?: string[] | undefined;
};

export function Dashboard({ ownAgents, ...props }: DashboardProps) {
  const refs = ownAgents && remote.agentRefs(ownAgents);
  const { read, ...recent } = useRecentRefusals(props.now, refs);
  const d = dashboardOf({ ...props, ...recent });
  const weekly = (count: string, note: string) =>
    read === "yes"
      ? { value: count, note }
      : read === "loading"
        ? { value: "…", note, "aria-busy": true }
        : { value: "–", note: "could not be read; reload to try again" };
  const charts = d.charts;
  return (
    <div className="dash">
      <BannerStack banners={d.banners} />
      <div className="dash-stats">
        <Stat
          label="Live sessions"
          value={d.live}
          tone={d.live ? "live" : undefined}
          note={`${d.today} started today`}
        />
        <Stat label="Agents" value={d.agents} note={`${d.agentsLive} with a live session`} />
        <Stat label="Users" value={d.users} note={`${d.usersToday} active today`} />
        <Stat label="Secrets" value={d.secrets} note={`in ${plural(d.projects, "project")}`} />
        <Stat
          label="Grants"
          value={d.grants}
          tone={d.expiringSoon ? "warning" : undefined}
          note={d.expiringSoon ? `${d.expiringSoon} expire within a day` : "none expire within a day"}
        />
        <Stat label="Idle secrets" value={d.idle} tone={d.idle ? "warning" : undefined} note="not used in 30 days" />
        <Stat
          label="Blocked key uses"
          {...weekly(d.refused, ownAgents ? "by your agents this week" : "refused by the gateway this week")}
        />
        <Stat
          label="Redaction failures"
          tone={d.withheld !== "0" ? "danger" : undefined}
          {...weekly(d.withheld, ownAgents ? "answers to your agents this week" : "answers withheld this week")}
        />
      </div>
      <Flows now={props.now} agents={props.agents} own={refs} />
      {/* Paired by height: the two session views, then the two taller charts, then the two short ranked lists. */}
      {Object.values(charts).some(Boolean) && (
        <div className="dash-charts">
          {charts.sessions && (
            <Panel title="Sessions per day" note="Last 14 days">
              <PerDay rows={d.perDay} />
            </Panel>
          )}
          {charts.sessions && (
            <Panel title="When agents work" note="Sessions started by day and hour, last 7 days">
              <Heat rows={d.heat} />
            </Panel>
          )}
          {charts.ages && (
            <Panel title="Secret age" note="Time since each secret last changed">
              <Ages rows={d.ages} />
            </Panel>
          )}
          {charts.agents && (
            <Panel title="Grants by agent" note="Secrets each agent may use">
              <Ranked rows={d.byAgent} label="Grants" />
            </Panel>
          )}
          {charts.roles && (
            <Panel title="Users by role" note="Everyone in this workspace">
              <Ranked rows={d.byRole} label="Users" />
            </Panel>
          )}
          {charts.projects && (
            <Panel title="Secrets by project" note="Every secret you can see">
              <Ranked rows={d.byProject} label="Secrets" />
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
