// The agents on this computer, as Rust found them (`src-tauri/src/agents`). Home shows them too.
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Badge } from "@locksmith-hq/ui/badge";
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { call, on } from "../../lib/bridge";
import { useRead, type Read } from "../../lib/read";
import { OfAgent } from "../recordings/opened";
import { called } from "../recordings/list";
import { stateOf } from "../recordings/recordings-state";

export interface Agent {
  id: string;
  name: string;
  protected: "yes" | "after_restart" | "after_review" | "hooks_off" | "unconfirmed" | "off" | "no";
  /** The names of the folders it works in, or worked in when it was last seen. */
  folders: string[];
  /** How many of it are open: the same agent in three terminals is three. */
  open: number;
  /** How many of those work on something now; the others wait for the user. Undefined when nothing records it. */
  working?: number;
  /** How many of those that are open nobody wrote to yet. They are not counted. */
  unused?: number;
  /** Since when it runs; null when it does not. Times are seconds since 1970. */
  since: number | null;
  seen: number | null;
  /** Settings Locksmith could not change, and why. */
  problem: string | null;
}

/** Fresh whenever Rust says the list changed. `data` is null until it has looked for the first time. */
export function useAgents(): Read<Agent[] | null> {
  const read = useRead(() => call<Agent[] | null>("plugin:agents|agents"), []);
  const { again } = read;
  useEffect(() => on("agents", again), [again]);
  const recorded = useRead(() => call<OpenOne[] | null>("plugin:recordings|working_here"), ["recordings"]).data;
  const [now, setNow] = useState(Date.now);
  // Some only stop: that they are idle shows without any news.
  const some = recorded?.some((r) => stateOf(r, now / 1000) === "recording");
  useEffect(() => {
    setNow(Date.now());
    if (!some) return;
    const timer = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(timer);
  }, [some, recorded]);
  const data = useMemo(
    () => read.data && read.data.map((a) => withWork(a, recorded ?? [], now)),
    [read.data, recorded, now],
  );
  return { ...read, data };
}

/** A recording that is not over. */
type OpenOne = Parameters<typeof stateOf>[0] & {
  agent: string;
  /** Whether anybody wrote to it. The Claude app keeps some open that nobody did. */
  used?: boolean;
};

function withWork(a: Agent, recorded: OpenOne[], now: number): Agent {
  const its = recorded
    .filter((r) => called(r.agent) === a.name)
    .map((r) => ({ state: stateOf(r, now / 1000), used: r.used !== false }));
  const working = its.filter((r) => r.state === "recording").length;
  const idle = its.filter((r) => r.state === "idle");
  if (!working && !idle.length) return a;
  const unused = Math.min(idle.filter((r) => !r.used).length, a.open);
  return { ...a, working: Math.min(working, a.open - unused), unused };
}

/**
 * The user can do something so that the agent no longer reads secret files. Hooks that are off are their own choice: in the
 * agent, or for all agents in the app, which the Agents page says once.
 */
export const isWaiting = (a: Agent) => ["after_restart", "after_review", "no"].includes(a.protected);

/** Whether it is open, at work or not. */
export const isOpen = (a: Agent) => a.since !== null;

/** Those that somebody wrote to. */
const inUse = (a: Agent) => a.open - (a.unused ?? 0);

/** How many agents work, and how many are open and wait for the user. Two of one kind are two, as in Recordings. */
export function countOf(all: Agent[]): { running: number; idle: number } {
  const open = all.filter(isOpen);
  const running = open.reduce((n, a) => n + (a.working ?? a.open), 0);
  return { running, idle: open.reduce((n, a) => n + inUse(a), 0) - running };
}
/** The same in words: "1 agent running", or "3 agents idle" when none is. */
export function countedOf(all: Agent[]): string {
  const { running, idle } = countOf(all);
  const n = running || idle;
  return `${n || "No"} ${n === 1 ? "agent" : "agents"} ${idle && !running ? "idle" : "running"}`;
}
/** "3 open, 1 running", when it is more than one. */
export const manyOf = (a: Agent) =>
  isOpen(a) && inUse(a) > 1 ? `${inUse(a)} open${a.working ? `, ${a.working} running` : ""}` : "";

type Status = { badge: string; variant?: "default" | "secondary" | "destructive"; help?: string };

/**
 * One word for what the user wants to know: is it open, and is there something wrong? An agent that cannot read secret
 * files is just Running, Idle or not running; any other says so, and what to do about it.
 */
function statusOf(a: Agent): Status {
  switch (a.protected) {
    case "yes":
      if (!isOpen(a)) return { badge: "Not running" };
      return a.working === 0 ? { badge: "Idle" } : { badge: "Running", variant: "default" };
    case "after_restart":
      return {
        badge: "Restart needed",
        help: `Close ${a.name} and open it again. Until then it can read secret files.`,
      };
    case "after_review":
      return {
        badge: "Setup needed",
        help: `Type /hooks in ${a.name} and approve the Locksmith hook. Until then it can read secret files.`,
      };
    case "hooks_off":
      return {
        badge: "Unprotected",
        variant: "destructive",
        help: `Hooks are switched off in the settings of ${a.name}, so it can read secret files. Switch them on to stop that.`,
      };
    case "off":
      return { badge: "Unprotected" };
    case "no":
      return {
        badge: "Unprotected",
        variant: "destructive",
        help: `${a.name} has no working Locksmith hook, so it can read secret files.`,
      };
    case "unconfirmed":
      return {
        badge: "Not verified",
        help: `The Locksmith hook is in place, but it is not verified yet that ${a.name} obeys it.`,
      };
  }
}

export function StatusBadge({ agent }: { agent: Agent }) {
  const { badge, variant = "secondary" } = statusOf(agent);
  return <Badge variant={variant}>{badge}</Badge>;
}

function listed(names: string[]): string {
  if (names.length > 3) return `${names.slice(0, 2).join(", ")} and ${names.length - 2} more`;
  return names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : (names[0] ?? "");
}

function Row({ media, title, children, actions }: Record<"media" | "title" | "children" | "actions", ReactNode>) {
  return (
    <Item role="listitem" variant="outline" size="sm" className="flex-nowrap bg-card">
      <ItemMedia>{media}</ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="font-medium">{title}</ItemTitle>
        {children}
      </ItemContent>
      <ItemActions>{actions}</ItemActions>
    </Item>
  );
}

/** `go`: where other pages can be opened. The menu bar panel cannot, so there nothing leads to its recordings. */
export function AgentRow({ agent, go }: { agent: Agent; go?: (page: string) => void }) {
  const { help } = statusOf(agent);
  const where = listed(agent.folders);
  const at = agent.since ?? agent.seen;
  return (
    <Row
      media={<AgentLogo name={agent.name} />}
      title={agent.name}
      actions={
        <>
          {go && <OfAgent agent={agent} go={go} />}
          <StatusBadge agent={agent} />
        </>
      }
    >
      <ItemDescription>
        {at === null ? (
          "Not seen running yet"
        ) : (
          <>
            {manyOf(agent) && `${manyOf(agent)}. `}
            {where && `In ${where}, `}
            {agent.since === null ? (where ? "last seen " : "Last seen ") : where ? "started " : "Started "}
            <TimeStamp at={at * 1000} />
          </>
        )}
      </ItemDescription>
      {help && <ItemDescription className="line-clamp-none text-foreground">{help}</ItemDescription>}
      {agent.problem && (
        <ItemDescription className="text-(--destructive-text)">
          Locksmith could not change a settings file. {agent.problem}
        </ItemDescription>
      )}
    </Row>
  );
}

export function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="mb-7">
      <h2 className="mb-2.5 text-sm font-semibold">{title}</h2>
      <div role="list" className="flex flex-col gap-2">
        {children}
      </div>
    </section>
  );
}
