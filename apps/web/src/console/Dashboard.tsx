// Home as a dashboard: banners for what needs someone, counts, and charts of what the console already holds
// (sessions, secrets, grants, agents, users), so it reads the same on sample data and connected.
import { Bar, BarChart, CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";
import { ChevronLeft, ChevronRight, OctagonAlert, TriangleAlert } from "lucide-react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";
import { Stat } from "@locksmith-hq/ui/stat";
import { blockOf } from "./AgentBlock";
import { useEffect, useState, type ReactNode } from "react";
import { isLive, remote } from "./live";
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
  const dayStart = (t: number) => {
    const d = new Date(t * 1000);
    d.setHours(0, 0, 0, 0);
    return d.getTime() / 1000;
  };
  const today = dayStart(now);
  const label = (t: number) => new Date(t * 1000).toLocaleDateString("en", { month: "short", day: "numeric" });
  // One point per day of the last 14, oldest first; the last is today so far.
  const perDay = Array.from({ length: 14 }, (_, i) => {
    const start = today - (13 - i) * DAY;
    return { day: label(start), count: sessions.filter((s) => s.started >= start && s.started < start + DAY).length };
  });
  // The last 7 days by hour: a row per day (oldest first), a cell per hour.
  const heat = Array.from({ length: 7 }, (_, i) => {
    const start = today - (6 - i) * DAY;
    return {
      day: new Date(start * 1000).toLocaleDateString("en", { weekday: "short" }),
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
  const ages = [
    { name: "< 7 days", count: secrets.filter((s) => age(s) < 7).length },
    { name: "7–30 days", count: secrets.filter((s) => age(s) >= 7 && age(s) < 30).length },
    { name: "30–90 days", count: secrets.filter((s) => age(s) >= 30 && age(s) < 90).length },
    { name: "90+ days", count: secrets.filter((s) => age(s) >= 90).length },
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
      ages: secrets.length > 0,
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
  /** An organization workspace: a personal one has nobody to invite and no sign-in rules of its own. */
  org: boolean;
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
 * dashboard.test.ts checks it. A personal workspace has no invite or sign-in step.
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
  if (i.org) {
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
  }
  steps.push(step("audit", "Check the audit log", "#/activity", "Open", i.auditSeen));
  return steps;
}

const axis = { tickLine: false, axisLine: false, tickMargin: 8 } as const;
const one = (label: string): ChartConfig => ({ count: { label, color: "var(--chart-1)" } });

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

/** A horizontal bar per name, longest first: one series, so no legend; the panel title names it. */
function Ranked({ rows, label }: { rows: { name: string; count: number }[]; label: string }) {
  return (
    <ChartContainer config={one(label)} className="w-full" style={{ height: Math.max(120, rows.length * 34 + 24) }}>
      <BarChart data={rows} layout="vertical" margin={{ left: 0, right: 12 }}>
        <CartesianGrid horizontal={false} />
        <XAxis type="number" allowDecimals={false} {...axis} />
        <YAxis
          type="category"
          dataKey="name"
          // Wide enough for the longest name in the mono axis font (about 7.5px a letter), up to 180px.
          width={Math.min(180, 16 + 7.5 * Math.max(0, ...rows.map((r) => r.name.length)))}
          {...axis}
        />
        <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={4} maxBarSize={20} />
      </BarChart>
    </ChartContainer>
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
 * The banners as a stack: the first one in front, the others peeking out under it. The arrows move through them;
 * Acknowledge hides one in this browser until its title changes (a new count is news again).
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
  // The alerts after this one sit behind it, a little lower and narrower, so the stack shows how many wait.
  const behind = [1, 2].filter((d) => d < open.length).map((d) => open[(i + d) % open.length]!);
  const card = (x: Banner, depth: number, body: ReactNode) => (
    <div
      key={`${depth}-${x.title}`}
      className="dash-stack-card"
      data-depth={depth}
      aria-hidden={depth > 0 || undefined}
      inert={depth > 0 || undefined}
    >
      <Alert variant={x.tone === "danger" ? "destructive" : "warning"} aria-live={depth ? undefined : "polite"}>
        {x.tone === "danger" ? <OctagonAlert /> : <TriangleAlert />}
        <AlertTitle>{x.title}</AlertTitle>
        <AlertDescription>{x.text}</AlertDescription>
        {body}
      </Alert>
    </div>
  );
  return (
    <div className="dash-banners" data-behind={behind.length || undefined}>
      {behind.map((x, d) => card(x, d + 1, null)).reverse()}
      {card(
        b,
        0,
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
        </AlertAction>,
      )}
    </div>
  );
}

function useRecentRefusals(now: number) {
  const [got, setGot] = useState<{ events: Pick<Event, "at" | "outcome">[]; capped: boolean }>({
    events: isLive() ? [] : seed.events,
    capped: false,
  });
  useEffect(() => {
    if (!isLive()) return;
    const from = new Date((now - 7 * DAY) * 1000).toISOString();
    remote.auditPage({ category: ["gateway"], result: ["failed"], from }, null).then(
      (page) => setGot({ events: page.events, capped: page.next !== null }),
      () => {}, // the tiles show 0 and the Activity page has the ledger
    );
  }, [now]);
  return got;
}

export type DashboardProps = Omit<DashboardInput, "events" | "capped">;

export function Dashboard(props: DashboardProps) {
  const recent = useRecentRefusals(props.now);
  const d = dashboardOf({ ...props, ...recent });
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
        <Stat label="Blocked key uses" value={d.refused} note="refused by the gateway this week" />
        <Stat
          label="Redaction failures"
          value={d.withheld}
          tone={d.withheld !== "0" ? "danger" : undefined}
          note="answers withheld this week"
        />
      </div>
      {Object.values(charts).some(Boolean) && (
        <div className="dash-charts">
          {charts.sessions && (
            <Panel title="Sessions per day" note="Last 14 days">
              <ChartContainer config={one("Sessions")} className="h-48 w-full">
                <LineChart data={d.perDay} margin={{ left: 0, right: 28, top: 8 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="day" {...axis} minTickGap={32} padding={{ right: 12 }} />
                  <YAxis allowDecimals={false} width={28} {...axis} />
                  <ChartTooltip content={<ChartTooltipContent indicator="line" />} />
                  <Line
                    dataKey="count"
                    type="monotone"
                    stroke="var(--color-count)"
                    strokeWidth={2}
                    dot={false}
                    activeDot={{ r: 4 }}
                  />
                </LineChart>
              </ChartContainer>
            </Panel>
          )}
          {charts.sessions && (
            <Panel title="When agents work" note="Sessions started by day and hour, last 7 days">
              <Heat rows={d.heat} />
            </Panel>
          )}
          {charts.ages && (
            <Panel title="Secret age" note="Time since each secret last changed">
              <ChartContainer config={one("Secrets")} className="h-48 w-full">
                <BarChart data={d.ages} margin={{ left: 0, right: 8, top: 8 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="name" {...axis} interval={0} />
                  <YAxis allowDecimals={false} width={28} {...axis} />
                  <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
                  <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} maxBarSize={56} />
                </BarChart>
              </ChartContainer>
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
          {charts.agents && (
            <Panel title="Grants by agent" note="Secrets each agent may use">
              <Ranked rows={d.byAgent} label="Grants" />
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
