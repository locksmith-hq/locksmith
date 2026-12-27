import { useMemo, useState, type ReactNode } from "react";
import { ArrowRight, RotateCcw, ShieldCheck } from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { unwrap } from "@locksmith/sdk";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@locksmith-hq/ui/chart";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { Stat } from "@locksmith-hq/ui/stat";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { api } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import type { PageId } from "../../shell/pages";
import { isRunning, isWaiting, OfAgent, StatusBadge, useAgents, type Agent } from "../agents/computer";
import { kindOf, lookOf } from "../findings/kind";
import { severityOf } from "../findings/severity";
import { useFindings, type Finding } from "../findings/store";
import {
  changeOf,
  OUTCOMES,
  overviewOf,
  RANGES,
  recorder,
  setRange,
  useActivity,
  useRange,
  type Overview,
  type Range,
} from "./overview";
import { LOOK, SecretFlow } from "./SecretFlow";
import "./home.css";

/** How long Home tells that a hook was put back, in milliseconds. */
const NEWS = 24 * 60 * 60 * 1000;
/** The most rows of a list; its page has them all. */
const SHOWN = 4;
const DURING: Record<Range, string> = { day: "today", week: "in the last 7 days", month: "in the last 30 days" };

export const useCount = (): number | undefined => undefined;

const waiting = async () =>
  unwrap(await api.GET("/v1/agent-approvals", { params: { query: { state: "open" } } })).items;

function Choice<T extends string>(p: { label: string; value: T; of: Record<T, string>; onChange: (v: T) => void }) {
  return (
    <ToggleGroup
      type="single"
      size="sm"
      variant="outline"
      spacing={0}
      className="flex-none"
      aria-label={p.label}
      value={p.value}
      onValueChange={(v) => v && p.onChange(v as T)}
    >
      {(Object.keys(p.of) as T[]).map((k) => (
        <ToggleGroupItem key={k} value={k}>
          {p.of[k]}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}

/** Beside the page's title. */
export function Tools() {
  return <Choice<Range> label="Period" value={useRange()} of={RANGES} onChange={setRange} />;
}

function Panel(p: { title: string; tools?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <Card variant="panel" className={p.className}>
      <div className="mb-4 flex min-h-8 items-center justify-between gap-3">
        <h2>{p.title}</h2>
        {p.tools}
      </div>
      {p.children}
    </Card>
  );
}

const More = ({ children, onClick }: { children: ReactNode; onClick: () => void }) => (
  <Button type="button" variant="ghost" size="sm" className="-mr-2 text-muted-foreground" onClick={onClick}>
    {children}
    <ArrowRight />
  </Button>
);

const CHART = Object.fromEntries(OUTCOMES.map((o) => [o, { label: LOOK[o].label, color: LOOK[o].color }]));

function ByDay({ steps, audited }: Pick<Overview, "steps" | "audited">) {
  const known = OUTCOMES.filter((o) => audited || o === "blocked");
  return (
    <div className="h-[252px]">
      <div className="mb-2 flex gap-4 text-xs text-muted-foreground">
        {known.map((o) => (
          <span key={o} className="flex items-center gap-1.5">
            <i className="size-2 rounded-[2px]" style={{ background: LOOK[o].color }} />
            {LOOK[o].label}
          </span>
        ))}
      </div>
      <ChartContainer config={CHART} className="aspect-auto h-[228px] w-full">
        <BarChart data={steps} margin={{ top: 6, right: 14, bottom: 0, left: -28 }} maxBarSize={22}>
          <CartesianGrid vertical={false} />
          <XAxis dataKey="label" tickLine={false} tickMargin={8} minTickGap={16} />
          <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
          <ChartTooltip content={<ChartTooltipContent />} />
          {known.map((o) => (
            <Bar
              key={o}
              dataKey={o}
              stackId="tries"
              fill={LOOK[o].color}
              stroke="var(--card)"
              strokeWidth={2}
              radius={3}
              isAnimationActive={false}
            />
          ))}
        </BarChart>
      </ChartContainer>
    </div>
  );
}

function Running({ agents, go }: { agents: Agent[]; go: (page: PageId) => void }) {
  const running = agents.filter(isRunning);
  const rest = agents.filter((a) => !isRunning(a));
  return (
    <Panel title="Running now" className="flex flex-col" tools={<More onClick={() => go("agents")}>Agents</More>}>
      <ul className="flex flex-1 flex-col gap-4">
        {running.map((a) => (
          <li key={a.id} className="flex items-center gap-3">
            <span className="relative">
              <AgentLogo name={a.name} size={36} />
              <LiveDot className="absolute -right-0.5 -bottom-0.5 ring-2 ring-card" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-medium">{a.name}</span>
              <span className="block truncate text-xs text-muted-foreground">
                {a.folders.length > 0 && `${a.folders.join(", ")} · `}
                <TimeStamp at={a.since! * 1000} />
              </span>
            </span>
            <OfAgent agent={a} go={go} />
            {a.protected !== "yes" && <StatusBadge agent={a} />}
          </li>
        ))}
        {!running.length && (
          <li className="text-sm text-muted-foreground">
            {agents.length
              ? "No agent is running."
              : "No agents yet. They show here by themselves once they are installed."}
          </li>
        )}
      </ul>
      {rest.length > 0 && (
        <div className="mt-4 flex items-center gap-2 border-t pt-4 text-xs text-muted-foreground">
          {rest.map((a) => (
            <AgentLogo key={a.id} name={a.name} size={24} />
          ))}
          {`${rest.length} not running`}
        </div>
      )}
    </Panel>
  );
}

const SEVERITY = {
  Critical: "var(--agent)",
  High: "var(--out-sent)",
  Medium: "var(--out-read)",
  Low: "var(--muted-foreground)",
};

const LEVELS = Object.keys(SEVERITY) as (keyof typeof SEVERITY)[];

function NewFindings(p: { all: Finding[]; fresh: Finding[]; during: string; go: (page: PageId) => void }) {
  const { all, fresh, during, go } = p;
  const rank = (f: Finding) => LEVELS.indexOf(severityOf(f.rule).name);
  const news = [...fresh].sort((a, b) => rank(a) - rank(b)).slice(0, SHOWN);
  const levels = LEVELS.map((name) => ({
    name,
    count: all.filter((f) => severityOf(f.rule).name === name).length,
  })).filter((l) => l.count > 0);
  return (
    <Panel title="New findings" tools={<More onClick={() => go("findings")}>{`All ${all.length}`}</More>}>
      <div aria-hidden className="flex h-2 gap-0.5">
        {levels.map((l) => (
          <i key={l.name} className="rounded-full" style={{ flex: l.count, background: SEVERITY[l.name] }} />
        ))}
      </div>
      <div className="mt-2.5 mb-3 flex gap-4 text-xs text-muted-foreground">
        {levels.map((l) => (
          <span key={l.name} className="flex items-center gap-1.5">
            <i className="size-2 rounded-[2px]" style={{ background: SEVERITY[l.name] }} />
            {l.name} <b className="font-semibold text-foreground">{l.count}</b>
          </span>
        ))}
        {levels.length > 0 && <span className="ml-auto">open now</span>}
      </div>
      <ul className="divide-y">
        {news.map((f) => {
          const { icon: Icon, color } = lookOf(f.rule);
          const level = severityOf(f.rule);
          return (
            <li key={f.id} className="flex h-14 items-center gap-3">
              <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-muted">
                <Icon className={`size-4 ${color}`} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium">{kindOf(f.rule)}</span>
                <span className="block truncate font-mono text-xs text-muted-foreground">{f.file}</span>
              </span>
              <Pill tone={level.tone} className={level.look}>
                {level.name}
              </Pill>
            </li>
          );
        })}
        {!news.length && <li className="py-3 text-sm text-muted-foreground">{`Nothing new was found ${during}.`}</li>}
      </ul>
    </Panel>
  );
}

const DID = { blocked: "was stopped from reading", read: "read", sent: "sent" };

const nothing = (audited: boolean, during: string) =>
  audited ? `No agent tried to read or send a secret ${during}.` : `Nothing was blocked ${during}.`;

function Latest({ tries, none, go }: Pick<Overview, "tries"> & { none: string; go: (page: PageId) => void }) {
  const page = recorder();
  return (
    <Panel title="Latest attempts" tools={page && <More onClick={() => go(page.id)}>{page.name}</More>}>
      <ul className="divide-y">
        {tries.slice(0, SHOWN).map((l) => {
          const { icon: Icon, text, weak, label } = LOOK[l.outcome];
          return (
            <li key={l.key} className="flex h-[52px] items-center gap-3">
              <span
                role="img"
                aria-label={label}
                className={`grid size-8 shrink-0 place-items-center rounded-lg ${weak} ${text}`}
              >
                <Icon className="size-4" />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm">
                  <b className="font-semibold">{l.agent}</b> {DID[l.outcome]}{" "}
                  <span className="font-mono text-xs">{l.secret}</span>
                </span>
                <span className="block truncate text-xs text-muted-foreground">
                  {l.where && `${l.where} · `}
                  <TimeStamp at={l.at} />
                </span>
              </span>
            </li>
          );
        })}
        {!tries.length && <li className="py-3 text-sm text-muted-foreground">{none}</li>}
      </ul>
    </Panel>
  );
}

/** What the user should know of the agents' protection, in a few words. */
function protection(agents: Agent[]): string {
  if (!agents.length) return "None found yet";
  const some = (n: number, what: string) => (n ? `${n} ${what}` : "");
  const waiting = agents.filter(isWaiting).length;
  return (
    some(waiting, waiting === 1 ? "needs setup" : "need setup") ||
    some(agents.filter((a) => a.protected === "hooks_off").length, "unprotected") ||
    some(agents.filter((a) => a.protected !== "yes").length, "not verified") ||
    "All protected"
  );
}

function Notice({ icon, children, actions }: { icon: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <Card variant="panel" className="flex-row items-center gap-3 px-5 py-3">
      <span className="grid size-8 flex-none place-items-center rounded-lg bg-(--brand-weak) text-(--brand-text) [&_svg]:size-4">
        {icon}
      </span>
      <span className="min-w-0 flex-1 text-sm font-medium">{children}</span>
      {actions}
    </Card>
  );
}

export function Page({ go }: { go: (page: PageId) => void }) {
  const agents = useAgents();
  const approvals = useRead(waiting, ["approvals"]);
  const findings = useFindings();
  const activity = useActivity();
  const range = useRange();
  const [view, setView] = useState<"agent" | "day">("agent");
  const errors = [agents.error, approvals.error, findings.error, activity.error].filter((e) => e !== undefined);
  const open = approvals.data ?? [];
  const all = agents.data ?? undefined;
  const { report } = findings;
  const during = DURING[range];
  const sums = useMemo(
    () => activity.data && overviewOf(range, activity.data, report?.findings ?? []),
    // `activity.data` is a new object each time, but what is in it is not.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [range, activity.data?.kept, activity.data?.recorded, report],
  );
  const { audited = false, steps = [], tries = [], fresh = [], before } = sums ?? {};
  const back = (all ?? []).filter((a) => a.put_back !== null && Date.now() - a.put_back * 1000 < NEWS);
  const critical = report?.findings.filter((f) => severityOf(f.rule).name === "Critical").length;
  const lastSent = tries.find((t) => t.outcome === "sent");
  const none = nothing(audited, during);
  const page = recorder();
  const blockedBy = sums?.agents.filter((a) => a.blocked).length;
  const blockedNote =
    sums &&
    (blockedBy
      ? (changeOf(range, sums.totals.blocked, before?.blocked) ??
        `By ${blockedBy} ${blockedBy === 1 ? "agent" : "agents"}`)
      : `None ${during}`);
  // Each part shows as soon as it is known, and one that failed says so above and leaves the others alone.
  const loading = <Loader label="Looking at this computer" />;

  return (
    <div className="flex flex-col gap-4">
      {[...new Set(errors)].map((error) => (
        <Alert key={error} variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ))}
      {open.length > 0 && (
        <Notice
          icon={<ShieldCheck />}
          actions={
            <>
              <span className="flex -space-x-1.5">
                {[...new Set(open.map((a) => a.agent_name))].slice(0, SHOWN).map((n) => (
                  <AgentLogo key={n} name={n} size={26} />
                ))}
              </span>
              <Button type="button" size="sm" onClick={() => go("approvals")}>
                Review
              </Button>
            </>
          }
        >
          {open.length === 1
            ? `${open[0]!.agent_name} waits for your answer`
            : `${open.length} requests wait for your answer`}
        </Notice>
      )}
      {back.map((a) => (
        <Notice
          key={a.id}
          icon={<RotateCcw />}
          actions={
            <span className="text-xs text-muted-foreground">
              <TimeStamp at={a.put_back! * 1000} />
            </span>
          }
        >
          {`The hook of ${a.name} was removed, and Locksmith put it back`}
        </Notice>
      ))}
      <div className="grid grid-cols-2 gap-4 min-[1160px]:grid-cols-4 [&>*]:min-w-0">
        <Stat
          label="Agents running"
          tone="live"
          value={all ? all.filter(isRunning).length : "–"}
          unit={all && `/ ${all.length}`}
          spark={audited ? steps.map((x) => x.agents) : undefined}
          note={all && protection(all)}
        />
        <Stat
          label="New findings"
          tone={fresh.length ? "warning" : undefined}
          value={report && sums ? fresh.length : "–"}
          spark={report && steps.map((x) => x.findings)}
          note={report && `${report.findings.length} open, ${critical} critical`}
        />
        <Stat
          label="Reads blocked"
          value={sums?.totals.blocked ?? "–"}
          spark={steps.map((x) => x.blocked)}
          note={blockedNote}
        />
        <Stat
          label="Secrets sent"
          tone={audited && sums?.totals.sent ? "danger" : undefined}
          value={audited ? sums!.totals.sent : "–"}
          spark={audited ? steps.map((x) => x.sent) : undefined}
          note={
            sums && (!audited ? "Agents are not recorded" : lastSent ? `Last by ${lastSent.agent}` : `None ${during}`)
          }
        />
      </div>
      <div className="grid gap-4 min-[1160px]:grid-cols-[minmax(0,1fr)_300px]">
        <Panel
          title="Agents and your secrets"
          tools={
            <Choice
              label="Show"
              value={view}
              of={{ agent: "By agent", day: range === "day" ? "By hour" : "By day" }}
              onChange={setView}
            />
          }
        >
          {!sums ? (
            loading
          ) : !tries.length ? (
            <div className="grid h-[252px] place-content-center justify-items-center gap-3 text-center text-sm text-muted-foreground">
              {none}
              {!audited && page && (
                <Button type="button" variant="outline" size="sm" onClick={() => go(page.id)}>
                  Record agents
                </Button>
              )}
            </div>
          ) : view === "agent" ? (
            <SecretFlow agents={sums.agents} audited={audited} />
          ) : (
            <ByDay steps={steps} audited={audited} />
          )}
        </Panel>
        {all ? <Running agents={all} go={go} /> : <Panel title="Running now">{!agents.error && loading}</Panel>}
      </div>
      <div className="grid grid-cols-2 gap-4 [&>*]:min-w-0">
        {report && sums ? (
          <NewFindings all={report.findings} fresh={fresh} during={during} go={go} />
        ) : (
          <Panel title="New findings">{!findings.error && loading}</Panel>
        )}
        {sums ? <Latest tries={tries} none={none} go={go} /> : <Panel title="Latest attempts">{loading}</Panel>}
      </div>
    </div>
  );
}
