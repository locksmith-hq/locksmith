// The agents on this computer, as Rust found them (`src-tauri/src/agents`). Home shows them too.
import { useEffect, type ReactNode } from "react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Badge } from "@locksmith-hq/ui/badge";
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { call, on } from "../../lib/bridge";
import { useRead, type Read } from "../../lib/read";
import { paidPages } from "../../paid";

export interface Agent {
  id: string;
  name: string;
  protected: "yes" | "after_restart" | "after_review" | "hooks_off" | "unconfirmed" | "no";
  /** The names of the folders it works in, or worked in when it was last seen. */
  folders: string[];
  /** Since when it runs; null when it does not. Times are seconds since 1970. */
  since: number | null;
  seen: number | null;
  /** When its hook was gone and was put back. */
  put_back: number | null;
  /** Settings Locksmith could not change, and why. */
  problem: string | null;
}

/** Fresh whenever Rust says the list changed. `data` is null until it has looked for the first time. */
export function useAgents(): Read<Agent[] | null> {
  const read = useRead(() => call<Agent[] | null>("plugin:agents|agents"), []);
  const { again } = read;
  useEffect(() => on("agents", again), [again]);
  return read;
}

/** What the user can do so that the agent is protected; nothing when it is, or when it is their own choice. */
export const isWaiting = (a: Agent) => ["after_restart", "after_review", "no"].includes(a.protected);

const SAYS: Record<Agent["protected"], { badge: string; help?: (a: Agent) => string }> = {
  yes: { badge: "Protected" },
  after_restart: {
    badge: "Restart needed",
    help: (a) => `Close ${a.name} and open it again. It started before its protection was added.`,
  },
  after_review: {
    badge: "Approval needed",
    help: (a) => `Type /hooks in ${a.name} and approve the Locksmith hook. Until then nothing is refused.`,
  },
  hooks_off: {
    badge: "Hooks are off",
    help: (a) => `The settings of ${a.name} switch every hook off, so it can read secret files.`,
  },
  unconfirmed: {
    badge: "Not confirmed",
    help: (a) => `The Locksmith hook is in place, but it is not confirmed yet that ${a.name} obeys it.`,
  },
  no: { badge: "Not protected", help: (a) => `${a.name} has no working Locksmith hook, so it can read secret files.` },
};

function listed(names: string[]): string {
  if (names.length > 3) return `${names.slice(0, 2).join(", ")} and ${names.length - 2} more`;
  return names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : (names[0] ?? "");
}

export function Row({
  media,
  title,
  children,
  actions,
}: Record<"media" | "title" | "children" | "actions", ReactNode>) {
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

/** `go`: where other pages can be opened. The menu bar panel cannot, so there a paid page adds nothing. */
export function AgentRow({ agent, go }: { agent: Agent; go?: (page: string) => void }) {
  const { badge, help } = SAYS[agent.protected];
  const where = listed(agent.folders);
  const at = agent.since ?? agent.seen;
  return (
    <Row
      media={<AgentLogo name={agent.name} />}
      title={agent.name}
      actions={
        <>
          {go && paidPages().map((p) => p.OfAgent && <p.OfAgent key={p.id} agent={agent} go={go} />)}
          <Badge
            variant={agent.protected === "yes" ? "default" : agent.protected === "no" ? "destructive" : "secondary"}
          >
            {badge}
          </Badge>
        </>
      }
    >
      <ItemDescription>
        {at === null ? (
          "Not seen running yet"
        ) : (
          <>
            {where && `In ${where}, `}
            {agent.since === null ? (where ? "last seen " : "Last seen ") : where ? "started " : "Started "}
            <TimeStamp at={at * 1000} />
          </>
        )}
      </ItemDescription>
      {help && <ItemDescription className="line-clamp-none text-foreground">{help(agent)}</ItemDescription>}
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
