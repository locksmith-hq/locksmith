// The table of recordings, in the desktop app and in the console: a row for each conversation, which opens its page. The
// console also says on which machine it was and whose. It knows nothing of where it is shown.
import { Fragment, useEffect, useMemo, useState, type MouseEvent, type ReactNode } from "react";
import { AgentLogo, agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { PagerBar } from "@locksmith-hq/ui/pager-bar";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { CircleAlert, CircleDashed, FilePen, Globe, KeyRound, Send, Terminal, type LucideIcon } from "lucide-react";
import { saidOf, type Pause } from "./pauses";
import type { Conversation, Part } from "./recordings-conversations";
import { plain } from "./recordings-model";
import { home, nameOf } from "./recordings-moments";
import { projectOf, readsFrom, timesOf, titleOf, type Did, type Match } from "./recordings-search";
import { STATUS, activityOf, secretsOf, stateOf } from "./recordings-state";
import { Amount, Amounts } from "./secret-amount";

/** What a row is made of. */
export interface Listed extends Part {
  agent: string;
  /** The folder the agent was started in; empty when the recorder did not say. */
  folder: string;
  /** What the agent called a tool for, over all runs. None when nobody said. */
  commands?: number | null;
  files: number;
  sites: number;
  ended: boolean;
  open?: boolean | null;
  working?: boolean | null;
}

export const agentOf = (r: Pick<Listed, "agent">) => plain(r.agent) || "Unknown agent";
/** As the agent calls the conversation, or else its project, or else the agent. */
export const calledOf = (r: Pick<Listed, "agent" | "folder" | "title">) => titleOf(r) || agentOf(r);

/** A length for a table: 45s, 12m, 2h 5m. */
export function brief(s: number): string {
  if (s < 60) return `${Math.max(1, Math.round(s))}s`;
  const m = Math.round(s / 60);
  return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h${m % 60 ? ` ${m % 60}m` : ""}`;
}

/** Its icon says which agent it was, and the name is only read aloud. */
export const AgentIcon = ({ agent, size = 28 }: { agent: string; size?: number }) => (
  <span className="flex-none" title={agentOf({ agent })}>
    <AgentLogo logo={agentLogoFor(agent)} size={size} />
    <span className="sr-only">{agentOf({ agent })}</span>
  </span>
);

/** What became of the agent's run. `narrow`: in fewer words, for a column. */
export const StateBadge = ({ r, narrow }: { r: Parameters<typeof stateOf>[0]; narrow?: boolean }) => {
  const state = stateOf(r);
  const { variant, label } = STATUS[state];
  // A column of badges that all say the same is noise, so only what is going on or went wrong has one.
  if (narrow && variant !== "default" && variant !== "destructive")
    return <span className={state === "complete" ? "text-(--info-text)" : "text-muted-foreground"}>{label}</span>;
  return (
    <Badge
      variant={variant}
      busy={state === "recording"}
      title={label}
      // A calm blue: it is done, and nothing is wrong.
      className={state === "complete" ? "bg-(--info-weak) text-(--info-text)" : undefined}
    >
      {narrow && state === "stopped" ? "Interrupted" : label}
    </Badge>
  );
};

/** What came of the secrets: an icon and a number for each kind, which name the secrets when the user points at them. */
const SecretAmounts = ({ r }: { r: Listed }) => {
  const all = secretsOf(r);
  if (!all.length) return <span className="text-muted-foreground">None</span>;
  return (
    <Amounts>
      {ORDER.flatMap((kind) => all.filter((x) => x.kind === kind)).map(({ kind, count, title, lines }) => (
        <Amount
          key={kind}
          kind={kind}
          count={count}
          title={title}
          lines={lines.map(({ name, folder, to, note }) => ({ name, folder, to, note }))}
        />
      ))}
    </Amounts>
  );
};
const ORDER = ["read", "temporary", "sent", "blocked", "denied", "others", "unknown"] as const;

const FOUND: Record<Did, LucideIcon> = {
  site: Globe,
  file: FilePen,
  command: Terminal,
  secret: KeyRound,
  sent: Send,
  failed: CircleAlert,
};

/** What a search found in it: "github.com, 2 times". */
const MatchLine = ({ m }: { m: Match }) => {
  const Icon = FOUND[m.kind];
  // A long path is cut at its end, which is the name that was searched for.
  const said = m.kind === "file" || m.kind === "secret" ? nameOf(m.body) : home(m.body);
  return (
    <span className="flex max-w-96 items-center gap-1.5 text-[13px] text-muted-foreground" title={plain(m.body)}>
      <Icon className="size-3.5 flex-none" aria-hidden="true" />
      <span className="truncate">{plain(said)}</span>
      <span className="-ml-1.5 flex-none">, {timesOf(m.times)}</span>
    </span>
  );
};

/** Rows on a page, and the page, from 1. */
export interface At {
  page: number;
  size: number;
}
const SIZES = [10, 25, 50];
export const FIRST_PAGE: At = { page: 1, size: 25 };

/** The time now, a few times a minute while `on`. */
function useNow(on: boolean): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!on) return;
    setNow(Date.now());
    const timer = setInterval(() => document.visibilityState === "visible" && setNow(Date.now()), 15_000);
    return () => clearInterval(timer);
  }, [on]);
  return now;
}

/** The columns that go first where there is no room for all. */
const ROOM = {
  machine: { activity: "@max-[1040px]:hidden", duration: "@max-[900px]:hidden" },
  alone: { activity: "@max-[860px]:hidden", duration: "@max-[740px]:hidden" },
};

/** Those after the last of `r`, and before the last of the `newer` row above it. */
const pausesBetween = (all: Pause[] | undefined, r: Listed, newer?: Listed) =>
  (all ?? []).filter((p) => p.from >= Date.parse(r.last_at) && (!newer || p.from < Date.parse(newer.last_at)));

/** Where nothing was recorded, because the user had quit the app. */
const PausedRow = ({ pauses }: { pauses: Pause[] }) => (
  <TableRow className="bg-muted/50 hover:bg-muted/50">
    <TableCell colSpan={7} className="py-2.5 text-[13px] whitespace-normal text-muted-foreground">
      <span className="flex items-center gap-2.5">
        <CircleDashed className="mx-0.5 size-4 flex-none" aria-hidden="true" />
        <span>
          <span className="font-medium text-foreground">{saidOf(pauses)}</span> Locksmith was closed.
        </span>
      </span>
    </TableCell>
  </TableRow>
);

export interface RecordingsTableProps<R extends Listed> {
  /** All that are loaded. The one that was active last comes first. */
  rows: Conversation<R>[];
  at: At;
  onAt: (at: At) => void;
  /** Opens one. With `href` its name is a link, and this only prepares that. */
  open: (r: Conversation<R>) => void;
  href?: (r: Conversation<R>) => string;
  /** A moment as the page around it writes it, in milliseconds. */
  when: (at: number) => ReactNode;
  /** Where it was recorded, where that is not always the same computer. */
  machine?: { label: string; name: (r: Conversation<R>) => string; user?: (r: Conversation<R>) => string };
  /** What the rows are, in the plural, below a long table. */
  noun?: string;
  /** The times in which nothing was recorded, which stand among the rows. */
  pauses?: Pause[];
}

export function RecordingsTable<R extends Listed>(p: RecordingsTableProps<R>) {
  const { at, machine, href, noun = "recordings" } = p;
  const rows = useMemo(() => [...p.rows].sort((a, b) => Date.parse(b.last_at) - Date.parse(a.last_at)), [p.rows]);
  const now = useNow(rows.some((r) => ["recording", "idle"].includes(stateOf(r))));
  const pages = Math.max(1, Math.ceil(rows.length / at.size));
  // A filter can leave fewer pages than the one that was open.
  const page = Math.min(at.page, pages);
  const shown = rows.slice((page - 1) * at.size, page * at.size);
  const room = ROOM[machine ? "machine" : "alone"];
  const press = (e: MouseEvent<HTMLElement>, r: Conversation<R>) => {
    // What is in the row does something of its own, and a text that is being selected is no press.
    const on = e.target as Element;
    if (!e.currentTarget.contains(on) || on.closest("a, button") || window.getSelection()?.toString()) return;
    if (href) e.currentTarget.querySelector("a")?.click();
    else p.open(r);
  };
  return (
    <div className="@container">
      <Table aria-label="Recordings">
        <TableHeader>
          <TableRow>
            <TableHead className="w-full">Recording</TableHead>
            {machine && <TableHead>{machine.label}</TableHead>}
            <TableHead>Last update</TableHead>
            <TableHead className={room.duration}>Duration</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Secrets</TableHead>
            <TableHead className={room.activity}>Activity</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shown.map((r, n) => {
            const name = calledOf(r);
            const project = plain(projectOf(r));
            const state = stateOf(r, now / 1000);
            const goesOn = state === "recording" ? Math.max(0, now - Date.parse(r.last_at)) : 0;
            const under = [
              !agentLogoFor(r.agent) && titleOf(r) && (
                <span key="agent" className="block text-[13px] text-muted-foreground">
                  {agentOf(r)}
                </span>
              ),
              project && project !== name && (
                <span
                  key="project"
                  className="block max-w-72 truncate text-[13px] text-muted-foreground"
                  title={plain(r.folder)}
                >
                  {project}
                </span>
              ),
              r.matches?.[0] && <MatchLine key="match" m={r.matches[0]} />,
            ].filter(Boolean);
            const look = "line-clamp-2 text-left font-medium whitespace-normal wrap-anywhere";
            const newer = rows[(page - 1) * at.size + n - 1];
            const paused = pausesBetween(p.pauses, r, newer);
            return (
              <Fragment key={r.key}>
                {paused.length > 0 && <PausedRow pauses={paused} />}
                <TableRow className="cursor-pointer" onClick={(e) => press(e, r)}>
                  <TableCell>
                    <div className={`flex min-w-44 gap-2.5 ${under.length ? "items-start" : "items-center"}`}>
                      <AgentIcon agent={r.agent} />
                      <div className="min-w-0">
                        {href ? (
                          <a
                            className={look}
                            dir={readsFrom(name)}
                            title={name}
                            href={href(r)}
                            onClick={() => p.open(r)}
                          >
                            {name}
                          </a>
                        ) : (
                          <button
                            type="button"
                            className={`${look} cursor-pointer rounded-sm outline-none focus-visible:ring-3 focus-visible:ring-ring/50`}
                            dir={readsFrom(name)}
                            title={name}
                            onClick={() => p.open(r)}
                          >
                            {name}
                          </button>
                        )}
                        {under}
                      </div>
                    </div>
                  </TableCell>
                  {machine && (
                    <TableCell>
                      <span className="block max-w-44 truncate" title={machine.name(r)}>
                        {machine.name(r)}
                      </span>
                      {machine.user && (
                        <span
                          className="block max-w-44 truncate text-[13px] text-muted-foreground"
                          title={machine.user(r)}
                        >
                          {machine.user(r)}
                        </span>
                      )}
                    </TableCell>
                  )}
                  <TableCell>{p.when(Date.parse(r.last_at))}</TableCell>
                  <TableCell className={`tabular-nums ${room.duration}`}>{brief((r.worked + goesOn) / 1000)}</TableCell>
                  <TableCell>
                    <StateBadge r={r} narrow />
                  </TableCell>
                  <TableCell>
                    <SecretAmounts r={r} />
                  </TableCell>
                  <TableCell className={`text-muted-foreground ${room.activity}`} title={activityOf(r)}>
                    <span className="block whitespace-nowrap">
                      {activityOf(r.commands ? { commands: r.commands, files: 0, sites: 0 } : r, true)}
                    </span>
                    {!!r.commands && r.files + r.sites > 0 && (
                      <span className="block text-[13px] whitespace-nowrap">
                        {activityOf({ files: r.files, sites: r.sites }, true)}
                      </span>
                    )}
                  </TableCell>
                </TableRow>
              </Fragment>
            );
          })}
        </TableBody>
      </Table>
      {rows.length > SIZES[0]! && (
        <PagerBar
          className="mt-3 border-0 px-0"
          total={rows.length}
          noun={noun}
          page={page}
          size={at.size}
          sizes={SIZES}
          onPageChange={(to, size) => p.onAt({ page: to, size })}
        />
      )}
    </div>
  );
}

/** Below the table, while the ones before the last that is loaded are not. */
export const OlderRecordings = ({ text, busy, onClick }: { text: string; busy: boolean; onClick: () => void }) => (
  <div className="mt-3 flex flex-wrap items-center gap-3 text-[13px] text-muted-foreground">
    {text}
    <Button type="button" variant="outline" size="sm" disabled={busy} onClick={onClick}>
      {busy ? "Loading…" : "Load older recordings"}
    </Button>
  </div>
);
