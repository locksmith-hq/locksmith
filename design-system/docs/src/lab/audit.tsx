// Lab: audit and activity. What happened, who really did it, and proof that the record was not changed.
import { useEffect, useId, useRef, useState } from "react";
import type { ComponentProps, KeyboardEvent, ReactNode } from "react";
import { cn } from "cn";
import {
  ArrowDown,
  ArrowRight,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Minus,
  Pause,
  Play,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { Pill } from "@locksmith-hq/ui/pill";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Progress } from "@locksmith-hq/ui/progress";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { mono, plate, plural, press, quiet, ring, ringIn, small } from "./parts";
import type { Candidate } from "./parts";

/* ---------- EventGroup ---------- */
interface EventGroupProps extends Omit<ComponentProps<"div">, "title"> {
  icon: ReactNode;
  title: ReactNode;
  /** From the first to the last: "2:31 to 2:58 PM". */
  span: string;
  events: { when: string; what: string; refused?: boolean }[];
}
function EventGroup({ icon, title, span, events, className, ...props }: EventGroupProps) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const refused = events.filter((e) => e.refused).length;
  return (
    <div data-slot="event-group" className={cn("not-last:border-b", className)} {...props}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className={cn("flex min-h-13 w-full items-center gap-3 px-4 py-2 text-left", small, press, ringIn)}
      >
        {icon}
        <span className="min-w-0 flex-1">
          <span className="block font-medium">{title}</span>
          <span className="text-muted-foreground">
            {plural(events.length, "time")}, {span}
          </span>
        </span>
        {refused > 0 && <Pill tone="danger">{refused} refused</Pill>}
        <ChevronRight
          aria-hidden
          className={cn("size-4 text-muted-foreground transition-transform duration-180", open && "rotate-90")}
        />
      </button>
      <ol id={id} hidden={!open} className="mb-3 ml-7.5 border-l pl-7">
        {events.map((e, i) => (
          <li key={i} className={cn("flex gap-4 py-1", mono)}>
            <span className="w-20 shrink-0 text-muted-foreground">{e.when}</span>
            <span className={cn("[overflow-wrap:anywhere]", e.refused && "text-(--destructive-text)")}>
              {e.what}
              {e.refused && " (refused)"}
            </span>
          </li>
        ))}
      </ol>
    </div>
  );
}

/* ---------- LiveTail ---------- */
interface TailEvent {
  id: number;
  when: string;
  who: string;
  what: string;
  refused?: boolean;
}
interface LiveTailProps extends ComponentProps<"section"> {
  /** Every event so far, oldest first. The list grows as they arrive. */
  events: TailEvent[];
}
function LiveTail({ events, className, ...props }: LiveTailProps) {
  // While paused the list stops at this event; the ones after it wait and are counted.
  const [held, setHeld] = useState<number | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const shown = held === null ? events : events.filter((e) => e.id <= held);
  const waiting = events.length - shown.length;
  useEffect(() => {
    if (held === null && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [held, events.length]);
  const hold = () => setHeld(events[events.length - 1]?.id ?? 0);
  return (
    <section
      data-slot="live-tail"
      aria-label="Live activity"
      className={cn(plate, "relative overflow-hidden", className)}
      {...props}
    >
      <header className="flex items-center justify-between gap-3 border-b px-4 py-2">
        <Pill data-up={held === null || undefined} tone={held === null ? "live" : "warning"}>
          {held === null ? "Live" : "Paused"}
        </Pill>
        <Button size="xs" variant="ghost" onClick={() => (held === null ? hold() : setHeld(null))}>
          {held === null ? <Pause aria-hidden /> : <Play aria-hidden />}
          {held === null ? "Pause" : "Resume"}
        </Button>
      </header>
      <div
        ref={box}
        role="log"
        aria-label="Events"
        aria-live="off"
        tabIndex={0}
        onScroll={(e) => {
          // Scrolling up to read holds the list still, so nothing moves under the reader.
          const el = e.currentTarget;
          if (held === null && el.scrollHeight - el.scrollTop - el.clientHeight > 40) hold();
        }}
        className={cn("h-52 overflow-y-auto py-1.5", mono, ringIn)}
      >
        {shown.map((e) => (
          <p
            key={e.id}
            className="grid grid-cols-[72px_112px_minmax(0,1fr)] gap-3 px-4 py-1 hover:bg-state-hover max-sm:grid-cols-[72px_minmax(0,1fr)]"
          >
            <span className="text-muted-foreground">{e.when}</span>
            <span className="truncate max-sm:hidden">{e.who}</span>
            <span className={cn("[overflow-wrap:anywhere]", e.refused && "text-(--destructive-text)")}>
              {e.what}
              {e.refused && " (refused)"}
            </span>
          </p>
        ))}
      </div>
      {waiting > 0 && (
        <Button size="xs" className="absolute bottom-3 left-1/2 -translate-x-1/2" onClick={() => setHeld(null)}>
          <ArrowDown aria-hidden /> {waiting} new
        </Button>
      )}
    </section>
  );
}

/* ---------- TimeBrush ---------- */
interface TimeBrushProps extends Omit<ComponentProps<"section">, "onChange"> {
  /** Events in each slot, oldest first. */
  slots: { all: number; refused: number }[];
  /** What a slot's edge is called: 0 is the start of the first slot. */
  label: (edge: number) => string;
  defaultRange?: [number, number];
  onChange?: (range: [number, number]) => void;
}
function TimeBrush({ slots, label, defaultRange, onChange, className, ...props }: TimeBrushProps) {
  const n = slots.length;
  const [range, setRange] = useState<[number, number]>(defaultRange ?? [0, n]);
  const [from, to] = range;
  const start = useRef<number | null>(null);
  const top = Math.max(...slots.map((s) => s.all), 1);
  const set = (a: number, b: number) => {
    const next: [number, number] = [Math.min(a, b), Math.max(a, b)];
    setRange(next);
    onChange?.(next);
  };
  const slotAt = (e: React.PointerEvent<HTMLElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    return Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * n)));
  };
  const inside = slots.slice(from, to);
  const sum = (k: "all" | "refused") => inside.reduce((t, s) => t + s[k], 0);
  const move = (which: 0 | 1) => (e: KeyboardEvent) => {
    const by = (
      { ArrowLeft: -1, ArrowDown: -1, ArrowRight: 1, ArrowUp: 1, PageDown: -4, PageUp: 4, Home: -n, End: n } as Record<
        string,
        number
      >
    )[e.key];
    if (!by) return;
    e.preventDefault();
    if (which === 0) set(Math.min(Math.max(0, from + by), to - 1), to);
    else set(from, Math.max(Math.min(n, to + by), from + 1));
  };
  const handle = (which: 0 | 1) => (
    <span
      role="slider"
      tabIndex={0}
      aria-label={which ? "End" : "Start"}
      aria-valuemin={which ? from + 1 : 0}
      aria-valuemax={which ? n : to - 1}
      aria-valuenow={range[which]}
      aria-valuetext={label(range[which])}
      onKeyDown={move(which)}
      className={cn("absolute inset-y-0 z-10 w-6 -translate-x-1/2 cursor-ew-resize rounded-sm", ring)}
      style={{ left: `${(range[which] / n) * 100}%` }}
    >
      <i aria-hidden className="absolute inset-y-0 left-1/2 w-0.5 -translate-x-1/2 bg-foreground" />
      <i aria-hidden className="absolute top-1/2 left-1/2 h-5 w-2 -translate-1/2 rounded-xs bg-foreground" />
    </span>
  );
  return (
    <section data-slot="time-brush" aria-label="Events over time" className={cn(plate, "p-4", className)} {...props}>
      <div className="mb-3 flex min-h-8 flex-wrap items-center gap-x-3 gap-y-1">
        <p role="status" className={cn("mr-auto", small)}>
          <b className="font-semibold">
            {label(from)} to {label(to)}
          </b>{" "}
          <span className="text-muted-foreground">
            {plural(sum("all"), "event")}, {sum("refused")} refused
          </span>
        </p>
        {(from > 0 || to < n) && (
          <Button size="sm" variant="ghost" onClick={() => set(0, n)}>
            Show all
          </Button>
        )}
      </div>
      <div
        className="relative h-20 cursor-crosshair touch-none select-none"
        onPointerDown={(e) => {
          const s = slotAt(e);
          // A press near an edge moves that edge; anywhere else starts a new range.
          const pos =
            ((e.clientX - e.currentTarget.getBoundingClientRect().left) /
              e.currentTarget.getBoundingClientRect().width) *
            n;
          start.current = Math.abs(pos - from) < 0.8 ? to : Math.abs(pos - to) < 0.8 ? from : s;
          e.currentTarget.setPointerCapture?.(e.pointerId);
        }}
        onPointerMove={(e) => {
          if (start.current === null) return;
          const s = slotAt(e);
          set(start.current, s >= start.current ? s + 1 : s);
        }}
        onPointerUp={() => (start.current = null)}
        onPointerCancel={() => (start.current = null)}
      >
        <div aria-hidden className="flex h-full items-end gap-0.5 border-b border-input">
          {slots.map((s, i) => (
            <span
              key={i}
              className={cn(
                "flex min-w-0 flex-1 flex-col justify-end transition-opacity duration-120",
                (i < from || i >= to) && "opacity-25",
              )}
              style={{ height: `${(s.all / top) * 100}%` }}
            >
              <i
                className="block rounded-t-[1px] bg-destructive"
                style={{ height: `${(s.refused / Math.max(s.all, 1)) * 100}%` }}
              />
              <i className="block flex-1 bg-brand" />
            </span>
          ))}
        </div>
        {handle(0)}
        {handle(1)}
      </div>
      <div aria-hidden className={cn("mt-1.5 flex justify-between text-muted-foreground", mono)}>
        <span>{label(0)}</span>
        <span>{label(n)}</span>
      </div>
    </section>
  );
}

/* ---------- ActingAs ---------- */
interface ActingAsProps extends ComponentProps<"span"> {
  /** What acted: an agent, or a person when there is none. */
  agent?: { name: string; logo?: string };
  person?: string;
  /** How it reached Locksmith: "MCP", "the console". */
  via?: string;
}
function ActingAs({ agent, person, via, className, ...props }: ActingAsProps) {
  const face = person && (
    <span
      aria-hidden
      className="grid size-5 shrink-0 place-items-center rounded-full bg-(--av2) text-[10px] font-semibold text-(--av2-t)"
    >
      {person[0].toUpperCase()}
    </span>
  );
  return (
    <span
      data-slot="acting-as"
      className={cn("inline-flex flex-wrap items-center gap-x-1.5 gap-y-1", small, className)}
      {...props}
    >
      {agent ? (
        <>
          <AgentLogo logo={agent.logo} type={agent.logo ? "person" : "agent_identity"} size={20} />
          <b className="font-semibold">{agent.name}</b>
          {person ? (
            <>
              <span className="text-muted-foreground">for</span>
              {face}
              {person}
            </>
          ) : (
            <span className="text-muted-foreground">on its own</span>
          )}
        </>
      ) : (
        <>
          {face}
          <b className="font-semibold">{person}</b>
        </>
      )}
      {via && <span className="text-muted-foreground">through {via}</span>}
    </span>
  );
}

/* ---------- TimeStamp ---------- */
/** "just now", "6m ago", "in 2h", "3d ago". */
export function ago(at: number, now: number): string {
  const s = Math.round(Math.abs(now - at) / 1000);
  if (s < 45) return "just now";
  const t =
    s < 3600
      ? `${Math.max(1, Math.round(s / 60))}m`
      : s < 86_400
        ? `${Math.floor(s / 3600)}h`
        : `${Math.floor(s / 86_400)}d`;
  return at > now ? `in ${t}` : `${t} ago`;
}
interface TimeStampProps extends ComponentProps<"button"> {
  at: number;
  now?: number;
}
function TimeStamp({ at, now = Date.now(), className, ...props }: TimeStampProps) {
  const d = new Date(at);
  const say = (timeZone?: string) =>
    d.toLocaleString("en", { dateStyle: "medium", timeStyle: "medium", timeZone, hour12: false });
  const rows = [
    ["Your time", say()],
    ["UTC", say("UTC")],
    ["ISO 8601", d.toISOString()],
  ];
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          data-slot="time-stamp"
          className={cn(
            "cursor-pointer rounded-sm underline decoration-(--control-border) decoration-dotted underline-offset-4 hover:decoration-foreground hover:decoration-solid",
            small,
            ring,
            className,
          )}
          {...props}
        >
          <time dateTime={d.toISOString()}>{ago(at, now)}</time>
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-auto p-2" aria-label="Exact time">
        <dl className="grid grid-cols-[auto_auto_auto] items-center gap-x-3 pl-1">
          {rows.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className={quiet}>{k}</dt>
              <dd className={mono}>{v}</dd>
              <dd>
                <CopyButton value={v} label={k} />
              </dd>
            </div>
          ))}
        </dl>
      </PopoverContent>
    </Popover>
  );
}

/* ---------- LedgerCheck ---------- */
type LedgerResult = { ok: true; entries: number; head: string } | { ok: false; at: number; when: string };
interface LedgerCheckProps extends ComponentProps<"section"> {
  entries: number;
  /** Runs the check, reporting how far it got from 0 to 100. */
  check: (progress: (percent: number) => void) => Promise<LedgerResult>;
}
function LedgerCheck({ entries, check, className, ...props }: LedgerCheckProps) {
  const [done, setDone] = useState<LedgerResult | null>(null);
  const [at, setAt] = useState<number | null>(null);
  const run = async () => {
    setDone(null);
    setAt(0);
    setDone(await check(setAt));
    setAt(null);
  };
  const busy = at !== null;
  return (
    <section
      data-slot="ledger-check"
      aria-label="Audit log check"
      className={cn(
        plate,
        "flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3",
        done && !done.ok && "border-(--destructive-border) bg-(--destructive-weak)",
        className,
      )}
      {...props}
    >
      <div className="min-w-0 flex-1 basis-64" aria-live="polite">
        <p
          className={cn(
            "flex items-center gap-2 text-sm font-semibold",
            done && !done.ok && "text-(--destructive-text)",
          )}
        >
          {done?.ok ? (
            <CircleCheck aria-hidden className="size-4 text-(--live-text)" />
          ) : done ? (
            <CircleAlert aria-hidden className="size-4" />
          ) : (
            <ShieldCheck aria-hidden className="size-4 text-muted-foreground" />
          )}
          {busy
            ? "Checking every entry"
            : !done
              ? "Audit log not checked in this session"
              : done.ok
                ? "No entry was changed or removed"
                : `The chain breaks at entry ${done.at.toLocaleString("en")}`}
        </p>
        {busy ? (
          <Progress value={at} data-size="sm" aria-label="Entries checked" className="mt-2 max-w-xs" />
        ) : (
          <p className={cn("mt-0.5 text-muted-foreground", small)}>
            {!done ? (
              `${plural(entries, "entry", "entries")}, each sealed to the one before it.`
            ) : done.ok ? (
              <>
                {plural(done.entries, "entry", "entries")}, ending in <code className={mono}>{done.head}</code>
              </>
            ) : (
              `Written ${done.when}. Entries before it are intact. Export the log and compare it with your copy.`
            )}
          </p>
        )}
      </div>
      <Button size="sm" variant="outline" disabled={busy} onClick={() => void run()}>
        {done ? "Check again" : "Check the log"}
      </Button>
    </section>
  );
}

/* ---------- ChangeDiff ---------- */
interface ChangeDiffProps extends ComponentProps<"div"> {
  changes: { setting: string; before?: string; after?: string }[];
}
function ChangeDiff({ changes, className, ...props }: ChangeDiffProps) {
  return (
    <div data-slot="change-diff" className={cn(plate, "divide-y", className)} {...props}>
      {changes.map((c) => (
        <dl
          key={c.setting}
          className={cn("grid items-baseline gap-x-4 gap-y-1 px-4 py-2.5 sm:grid-cols-[180px_minmax(0,1fr)]", small)}
        >
          <dt className="font-medium">{c.setting}</dt>
          <dd className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            {c.before !== undefined && (
              <del className="inline-flex items-center gap-1.5 rounded-sm bg-(--destructive-weak) px-1.5 py-0.5 text-(--destructive-text) decoration-1">
                <Minus aria-hidden className="size-3" />
                {c.before}
                <span className="sr-only"> was removed</span>
              </del>
            )}
            {c.before !== undefined && c.after !== undefined && (
              <ArrowRight aria-hidden className="size-3.5 text-muted-foreground" />
            )}
            {c.after !== undefined && (
              <ins className="inline-flex items-center gap-1.5 rounded-sm bg-(--live-weak) px-1.5 py-0.5 text-(--live-text) no-underline">
                <Plus aria-hidden className="size-3" />
                {c.after}
                <span className="sr-only"> is the setting now</span>
              </ins>
            )}
          </dd>
        </dl>
      ))}
    </div>
  );
}

/* ---------- ExpiryTimeline ---------- */
interface ExpiryTimelineProps extends ComponentProps<"section"> {
  days?: number;
  lanes: {
    kind: string;
    /** What happens on the day: "expires". */ verb: string;
    items: { name: string; in: number }[];
  }[];
}
function ExpiryTimeline({ days = 90, lanes, className, ...props }: ExpiryTimelineProps) {
  const all = lanes
    .flatMap((l) => l.items.map((i) => ({ ...i, kind: l.kind, verb: l.verb })))
    .sort((a, b) => a.in - b.in);
  const [pick, setPick] = useState(all[0]);
  const x = (d: number) => `${(d / days) * 100}%`;
  return (
    <section
      data-slot="expiry-timeline"
      aria-label={`What ends in the next ${days} days`}
      className={cn(plate, "p-4", className)}
      {...props}
    >
      <div className="grid grid-cols-[84px_minmax(0,1fr)] gap-x-3 sm:grid-cols-[104px_minmax(0,1fr)]">
        {lanes.map((l) => (
          <div key={l.kind} className="contents">
            <h3 className={cn("flex h-9 items-center text-xs font-medium text-muted-foreground")}>{l.kind}</h3>
            <ul className="relative mx-3 h-9 before:absolute before:inset-x-0 before:top-1/2 before:h-px before:bg-input">
              {l.items.map((i) => {
                const on = pick?.name === i.name && pick.kind === l.kind;
                return (
                  <li key={i.name} className="absolute top-1/2 -translate-1/2" style={{ left: x(i.in) }}>
                    <button
                      type="button"
                      aria-pressed={on}
                      aria-label={`${i.name}, ${l.kind}, in ${plural(i.in, "day")}`}
                      onClick={() => setPick({ ...i, kind: l.kind, verb: l.verb })}
                      className={cn("grid size-6 cursor-pointer place-items-center rounded-md", ring)}
                    >
                      <i
                        className={cn(
                          "block rounded-xs transition-[width,height] duration-120",
                          i.in <= 7 ? "bg-destructive" : i.in <= 30 ? "bg-warning" : "bg-brand",
                          on ? "h-5 w-2.5" : "h-3.5 w-1.5",
                        )}
                      />
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
        <span />
        <div aria-hidden className={cn("relative mx-3 h-5 text-muted-foreground", mono)}>
          {[0, days / 3, (days / 3) * 2, days].map((d) => (
            <span key={d} className="absolute -translate-x-1/2 whitespace-nowrap" style={{ left: x(d) }}>
              {d ? `${d}d` : "Today"}
            </span>
          ))}
        </div>
      </div>
      <div className="mt-3 flex min-h-12 flex-wrap items-center gap-x-3 gap-y-2 border-t pt-3" aria-live="polite">
        {pick ? (
          <>
            <span className={cn("mr-auto", small)}>
              <code className={cn(mono, "font-medium")}>{pick.name}</code>{" "}
              <span className="text-muted-foreground">
                {pick.verb} in {plural(pick.in, "day")}
              </span>
            </span>
            <Button size="sm" variant="outline">
              Open
            </Button>
          </>
        ) : (
          <span className={cn("text-muted-foreground", small)}>Nothing ends in the next {days} days.</span>
        )}
      </div>
    </section>
  );
}

/* ---------- demos ---------- */
const DAY = 86_400_000;
const CALLS: [string, string, boolean?][] = [
  ["codex-billing", "POST api.stripe.com/v1/refunds"],
  ["claude-laptop", "GET api.github.com/repos/acme/api"],
  ["ci-deploy", "Git push acme/api"],
  ["claude-laptop", "DELETE api.github.com/repos/acme/api", true],
  ["claude-laptop", "POST api.openai.com/v1/responses"],
];
const tailEvent = (id: number): TailEvent => {
  const [who, what, refused] = CALLS[id % CALLS.length];
  return { id, who, what, refused, when: new Date(Date.UTC(2026, 11, 23, 14, 30, id * 3)).toISOString().slice(11, 19) };
};
function TailDemo() {
  const [events, setEvents] = useState(() => Array.from({ length: 9 }, (_, i) => tailEvent(i)));
  useEffect(() => {
    // Kept to the last 200, so the demo can stay open.
    const t = setInterval(() => setEvents((e) => [...e.slice(-199), tailEvent(e[e.length - 1].id + 1)]), 1800);
    return () => clearInterval(t);
  }, []);
  return <LiveTail events={events} />;
}
function LedgerDemo() {
  const [broken, setBroken] = useState("ok");
  return (
    <div className="space-y-3">
      <LedgerCheck
        key={broken}
        entries={48_210}
        check={async (progress) => {
          for (const p of [20, 45, 70, 100]) {
            await new Promise((done) => setTimeout(done, 220));
            progress(p);
          }
          return broken === "ok"
            ? { ok: true, entries: 48_210, head: "9f2c…71ab" }
            : { ok: false, at: 31_877, when: "Dec 19 at 4:12 PM" };
        }}
      />
      <ToggleGroup type="single" value={broken} onValueChange={(v) => v && setBroken(v)} aria-label="Result to show">
        <ToggleGroupItem value="ok">Intact log</ToggleGroupItem>
        <ToggleGroupItem value="broken">Changed log</ToggleGroupItem>
      </ToggleGroup>
    </div>
  );
}
const SLOTS = Array.from({ length: 48 }, (_, i) => {
  const work = Math.max(0, Math.sin(((i - 14) / 26) * Math.PI));
  const all = Math.round(work * 46 + ((i * 7) % 9));
  return { all: i === 33 ? 78 : all, refused: i === 33 ? 41 : i % 11 === 0 ? 2 : 0 };
});

export const AUDIT: Candidate[] = [
  {
    id: "event-group",
    name: "EventGroup",
    where: "Activity and Session page",
    why: "An agent in a loop fills Activity with the same line. Repeats fold into one row that keeps the count, the time span and any refusals in sight.",
    demo: () => (
      <div className={plate}>
        <EventGroup
          icon={<AgentLogo logo="openai" size={28} />}
          title="codex-billing called api.stripe.com"
          span="2:31 to 2:58 PM"
          events={[
            { when: "2:58:04 PM", what: "GET /v1/charges" },
            { when: "2:57:51 PM", what: "GET /v1/charges" },
            { when: "2:44:12 PM", what: "POST /v1/refunds", refused: true },
            { when: "2:31:40 PM", what: "GET /v1/customers" },
          ]}
        />
        <EventGroup
          icon={<AgentLogo type="agent_identity" size={28} />}
          title="ci-deploy fetched acme/api with Git"
          span="1:02 to 1:49 PM"
          events={[
            { when: "1:49:10 PM", what: "git fetch" },
            { when: "1:02:33 PM", what: "git fetch" },
          ]}
        />
      </div>
    ),
  },
  {
    id: "live-tail",
    name: "LiveTail",
    where: "Sessions, Activity",
    why: "A list that grows while you read it loses your place. The tail follows by itself, holds still when you scroll up to read, and counts what arrived meanwhile.",
    demo: () => <TailDemo />,
  },
  {
    id: "time-brush",
    name: "TimeBrush",
    where: "Activity, above the list",
    why: "Finding “the burst around 4 PM” by date filters is guesswork. Drag across the bars, or move either edge with the arrow keys, and the list follows.",
    demo: () => (
      <TimeBrush
        slots={SLOTS}
        defaultRange={[30, 37]}
        label={(e) => `${String(Math.floor(e / 2)).padStart(2, "0")}:${e % 2 ? "30" : "00"}`}
      />
    ),
  },
  {
    id: "acting-as",
    name: "ActingAs",
    where: "Everywhere an actor is named",
    why: "“claude-laptop (sam@acme.example)” leaves open who acted. One line says it the same way everywhere: the agent, who it acts for, and how it came in.",
    replaces: "The name with an email in brackets",
    demo: () => (
      <div className="flex flex-col items-start gap-3">
        <ActingAs agent={{ name: "claude-laptop", logo: "claude" }} person="Sam" via="MCP" />
        <ActingAs agent={{ name: "ci-deploy" }} via="GitHub Actions" />
        <ActingAs person="Dana" via="the console" />
      </div>
    ),
  },
  {
    id: "time-stamp",
    name: "TimeStamp",
    where: "Every table and log",
    why: "“3m ago” cannot be matched to a server log. Press it for the exact time in your zone, UTC and ISO, each with a copy button.",
    demo: () => (
      <div className="flex gap-8">
        <TimeStamp at={Date.now() - 20_000} />
        <TimeStamp at={Date.now() - 3 * 60_000} />
        <TimeStamp at={Date.now() - 12 * DAY} />
        <TimeStamp at={Date.now() + 2.5 * 3_600_000} />
      </div>
    ),
  },
  {
    id: "ledger-check",
    name: "LedgerCheck",
    where: "Activity, page top",
    why: "“Tamper-evident” is a claim until you see it checked. One press checks the chain and says in plain words that it holds, or where it breaks.",
    demo: () => <LedgerDemo />,
  },
  {
    id: "change-diff",
    name: "ChangeDiff",
    where: "Activity, a settings change",
    why: "“Settings updated” hides what changed. Before and after sit side by side, marked by sign and wording as well as colour.",
    demo: () => (
      <ChangeDiff
        changes={[
          { setting: "Longest grant", before: "30 days", after: "7 days" },
          { setting: "Two-factor authentication", before: "Optional", after: "Required" },
          { setting: "Production approver", after: "dana@acme.example" },
          { setting: "Allowed host", before: "*.example.com" },
        ]}
      />
    ),
  },
  {
    id: "expiry-timeline",
    name: "ExpiryTimeline",
    where: "Home, Certificates and Lifecycle",
    why: "Grants, certificates and keys each show their own dates on their own page. One axis shows what ends next and what ends together.",
    demo: () => (
      <ExpiryTimeline
        lanes={[
          {
            kind: "Grants",
            verb: "loses access",
            items: [
              { name: "codex-billing", in: 3 },
              { name: "review-bot", in: 12 },
              { name: "cursor-web", in: 41 },
            ],
          },
          {
            kind: "Certificates",
            verb: "expires",
            items: [
              { name: "api.acme.example", in: 19 },
              { name: "vpn.acme.example", in: 74 },
            ],
          },
          {
            kind: "Rotation due",
            verb: "is due for rotation",
            items: [
              { name: "STRIPE_SECRET_KEY", in: 38 },
              { name: "DATABASE_URL", in: 42 },
              { name: "OPENAI_API_KEY", in: 86 },
            ],
          },
        ]}
      />
    ),
  },
];
