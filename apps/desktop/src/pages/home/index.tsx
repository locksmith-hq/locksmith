import { useState, type ReactNode } from "react";
import { ArrowRight, ShieldCheck } from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { unwrap } from "@locksmith/sdk";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@locksmith-hq/ui/chart";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { PlanBadge } from "@locksmith-hq/ui/plan-badge";
import { Stat } from "@locksmith-hq/ui/stat";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { api } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import type { PageId } from "../../shell/pages";
import { isRunning, isWaiting, useAgents, type Agent } from "../agents/computer";
import { kindOf, lookOf } from "../findings/kind";
import { severityOf } from "../findings/severity";
import { useFindings, type Finding } from "../findings/store";
import { OUTCOMES, RANGES, setRange, totals, useOverview, useRange, type Overview, type Range } from "./overview";
import { LOOK, SecretFlow } from "./SecretFlow";
import "./home.css";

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

function ByDay({ steps }: Pick<Overview, "steps">) {
  return (
    <div className="h-[252px]">
      <div className="mb-2 flex gap-4 text-xs text-muted-foreground">
        {OUTCOMES.map((o) => (
          <span key={o} className="flex items-center gap-1.5">
            <i className="size-2 rounded-[2px]" style={{ background: LOOK[o].color }} />
            {LOOK[o].label}
          </span>
        ))}
      </div>
      <ChartContainer config={CHART} className="aspect-auto h-[228px] w-full">
        <BarChart data={steps} margin={{ top: 6, right: 0, bottom: 0, left: -28 }} barSize={22}>
          <CartesianGrid vertical={false} />
          <XAxis dataKey="label" tickLine={false} tickMargin={8} />
          <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
          <ChartTooltip content={<ChartTooltipContent />} />
          {OUTCOMES.map((o) => (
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
            {isWaiting(a) && <Badge variant="secondary">Setup needed</Badge>}
          </li>
        ))}
        {!running.length && <li className="text-sm text-muted-foreground">No agent is running.</li>}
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

function NewFindings({ all, fresh, go }: { all: Finding[]; fresh: number[]; go: (page: PageId) => void }) {
  const news = fresh.flatMap((id) => all.find((f) => f.id === id) ?? []);
  const levels = (Object.keys(SEVERITY) as (keyof typeof SEVERITY)[])
    .map((name) => ({ name, count: all.filter((f) => severityOf(f.rule).name === name).length }))
    .filter((l) => l.count > 0);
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
        <span className="ml-auto">open now</span>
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
        {!news.length && <li className="py-3 text-sm text-muted-foreground">Nothing new was found.</li>}
      </ul>
    </Panel>
  );
}

const DID = { blocked: "was stopped from reading", read: "read", sent: "sent" };

function Latest({ latest, audited, go }: Pick<Overview, "latest" | "audited"> & { go: (page: PageId) => void }) {
  return (
    <Panel title="Latest attempts" tools={audited && <More onClick={() => go("recordings")}>Recordings</More>}>
      <ul className="divide-y">
        {latest.map((l) => {
          const { icon: Icon, text, weak, label } = LOOK[l.outcome];
          return (
            <li key={l.id} className="flex h-[52px] items-center gap-3">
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
        {!latest.length && (
          <li className="py-3 text-sm text-muted-foreground">No agent tried to read or send a secret.</li>
        )}
      </ul>
    </Panel>
  );
}

export function Page({ go }: { go: (page: PageId) => void }) {
  const agents = useAgents();
  const approvals = useRead(waiting, ["approvals"]);
  const { report } = useFindings();
  const overview = useOverview();
  const [view, setView] = useState<"agent" | "day">("agent");
  const error = agents.error ?? approvals.error ?? overview.error;
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    );
  }
  if (!agents.data || !overview.data || !report) return <Loader label="Looking at this computer" />;
  const { steps, change, latest, fresh, audited } = overview.data;
  const open = approvals.data ?? [];
  const all = totals(steps);
  const running = agents.data.filter(isRunning).length;
  const toFinish = agents.data.filter(isWaiting).length;
  const critical = report.findings.filter((f) => severityOf(f.rule).name === "Critical").length;
  const lastSent = latest.find((l) => l.outcome === "sent");

  return (
    <div className="flex flex-col gap-4">
      {open.length > 0 && (
        <Card variant="panel" className="flex-row items-center gap-3 px-5 py-3">
          <span className="grid size-8 place-items-center rounded-lg bg-(--brand-weak) text-(--brand-text)">
            <ShieldCheck className="size-4" />
          </span>
          <span className="flex-1 text-sm font-medium">
            {open.length === 1
              ? `${open[0]!.agent_name} waits for your answer`
              : `${open.length} requests wait for your answer`}
          </span>
          <span className="flex -space-x-1.5">
            {[...new Set(open.map((a) => a.agent_name))].map((n) => (
              <AgentLogo key={n} name={n} size={26} />
            ))}
          </span>
          <Button type="button" size="sm" onClick={() => go("approvals")}>
            Review
          </Button>
        </Card>
      )}
      <div className="grid grid-cols-2 gap-4 min-[1160px]:grid-cols-4 [&>*]:min-w-0">
        <Stat
          label="Agents running"
          tone="live"
          value={running}
          unit={`/ ${agents.data.length}`}
          spark={steps.map((x) => x.agents)}
          note={toFinish ? `${toFinish} needs setup` : "All protected"}
        />
        <Stat
          label="New findings"
          tone={fresh.length ? "warning" : undefined}
          value={fresh.length}
          spark={steps.map((x) => x.findings)}
          note={`${report.findings.length} open, ${critical} critical`}
        />
        <Stat
          label="Reads blocked"
          value={all.blocked}
          spark={steps.map((x) => x.blocked)}
          note={all.blocked ? `${change.blocked}% more than the week before` : "None this week"}
        />
        {audited ? (
          <Stat
            label="Secrets sent"
            tone={all.sent ? "danger" : undefined}
            value={all.sent}
            spark={steps.map((x) => x.sent)}
            note={lastSent ? `Last by ${lastSent.agent}` : "None left this computer"}
          />
        ) : (
          <Stat label="Secrets sent" value={<PlanBadge plan="Team" />} note="Agent Audit shows what agents send" />
        )}
      </div>
      <div className="grid gap-4 min-[1160px]:grid-cols-[minmax(0,1fr)_300px]">
        <Panel
          title="Agents and your secrets"
          tools={<Choice label="Show" value={view} of={{ agent: "By agent", day: "By day" }} onChange={setView} />}
        >
          {overview.data.agents.length === 0 ? (
            <div className="grid h-[252px] place-items-center text-center text-sm text-muted-foreground">
              No agent tried to read or send a secret.
            </div>
          ) : view === "agent" ? (
            <SecretFlow agents={overview.data.agents} audited={audited} />
          ) : (
            <ByDay steps={steps} />
          )}
        </Panel>
        <Running agents={agents.data} go={go} />
      </div>
      <div className="grid grid-cols-2 gap-4">
        <NewFindings all={report.findings} fresh={fresh} go={go} />
        <Latest latest={latest} audited={audited} go={go} />
      </div>
    </div>
  );
}
