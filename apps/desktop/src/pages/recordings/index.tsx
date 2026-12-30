// Agent Audit: the recordings of what agents did on this computer, whatever the user's role. On Team and Enterprise the
// server keeps them, and those of other users and computers are in the console. On Free they never leave this computer.
// The window may not ask the API for the recordings paths, so the `recordings` Rust part asks for it with the user's
// sign-in and hands the JSON here (`src-tauri/src/recordings`).
// Secret values never arrive: the recorder removes them before a line is written, and this page shows only what it kept.
import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import { unwrap, type components } from "@locksmith/sdk";
import { AgentLogo, agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Loader } from "@locksmith-hq/ui/loader";
import { SessionCard } from "@locksmith-hq/ui/session-card";
import { Timeline, TimelineItem, useArrivals } from "@locksmith-hq/ui/timeline";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import {
  Bot,
  Box,
  ChevronRight,
  AppWindow,
  CircleAlert,
  Clock,
  FilePen,
  FileText,
  FlaskConical,
  GitBranch,
  Globe,
  KeyRound,
  MessageSquare,
  Package,
  Plug,
  Radio,
  Search,
  ShieldCheck,
  Terminal,
  Workflow,
  Wrench,
  type LucideIcon,
} from "lucide-react";
import { motion } from "motion/react";
import { api, call, messageOf, remembered } from "../../lib/bridge";
import { clock, date, shortClock } from "../../lib/clock";
import { useRead, type Topic } from "../../lib/read";
import { Cut } from "./cut";
import { Effects, quietOf, stopped } from "./effects";
import { Appears, Unfolds } from "./moving";
import {
  beside,
  headOf,
  home,
  momentsOf,
  nameOf,
  names,
  plural,
  sameMoment,
  type Moment,
  type MomentKind,
} from "./recordings-moments";
import {
  conversationsOf,
  isMore,
  partOf,
  readNew,
  readOn,
  runsOf,
  toldOf,
  type Conversation,
  type Part,
  type Read,
} from "./recordings-conversations";
import { placesOf, plain, type Deed, type Lines } from "./recordings-model";
import {
  ACTIONS as DONE,
  WHEN,
  didOf,
  lookingIn,
  matching,
  projectOf,
  sinceOf,
  timesOf,
  titleOf,
  type Did,
  type Looking,
} from "./recordings-search";
import { Sites } from "./recordings-sites";
import { filesChanged, folderOf, type Step } from "./recordings-steps";
import { SECRETS, STATUS, isAmong, isIdle, secretsOf, stateOf, type State } from "./recordings-state";
import { MARK, Secrets, TONE, happenedIn } from "./secrets";
import { Split, useSplit } from "./split";
import { ThisComputer, TopBanner, useHere } from "./this-computer";

/** What was recorded of an agent on this computer. Times are milliseconds since 1970. */
export interface Recorded {
  /** The conversation, which several can be of. */
  id: string;
  /** The agent's name, as the Agents page has it. */
  agent: string;
  /** Where it was started; empty when that is not known. */
  folder: string;
  began: number;
  last: number;
  /** What it did with secrets, or tried to. */
  secrets: {
    outcome: "blocked" | "read" | "sent";
    /** The file or the credential's name; the site, when it was sent. */
    what: string;
    /** The files that what was sent came from. */
    from: string[];
    at: number;
  }[];
}

/** The feature key of a plan that includes Agent Audit (`Feature::SecurityWatch`, `crates/ls-entitlements`). */
const FEATURE = "security_watch";

/** What one recording has of one conversation, as `GET /v1/recordings` returns it. */
interface Recording extends Part {
  name: string;
  agent: string;
  computer: string;
  /** The folder the agent was started in; empty when the recorder did not say. */
  folder: string;
  /** How many files it changed. */
  files: number;
  /** How many sites it reached. */
  sites: number;
  /** Whether its last line arrived; false while the agent still runs or the recorder was stopped. */
  ended: boolean;
}
type Talk = Conversation<Recording>;

/** `before` is the last one of the answer before, and `opened` the one whose conversation is asked for. */
const recordingsList = async (
  before?: Recording,
  looking?: Record<string, string | undefined>,
  local = false,
  opened?: string,
) => {
  const plan = remembered().get(PLAN_NOW) as boolean | undefined;
  // What is known shows at once. Whoever shows the list also asks for the plan, and hears when it changed (`onPlan`).
  const free = !(plan ?? (await entitled()));
  // The page and the number beside its name hear the same news at the same moment.
  const key = JSON.stringify([before?.id, looking, free, local, opened]);
  const same = asked.get(key);
  if (same) return same;
  const answer = call<Recording[]>("plugin:recordings|recordings_list", {
    before: before && { id: before.id, name: before.name },
    looking,
    opened,
    free,
    local,
  });
  asked.set(key, answer);
  setTimeout(() => asked.delete(key));
  return answer;
};
/** What was asked for in this moment. */
const asked = new Map<string, Promise<Recording[]>>();
const newestRecordings = (local = false) => recordingsList(undefined, undefined, local);
/** All runs of a conversation: the list may have only some of them. */
async function allRuns(r: Talk): Promise<Recording[]> {
  if (!r.conversation) return r.runs;
  const [newest] = r.runs;
  const rows = await recordingsList(undefined, { conversation: r.conversation.body }, false, newest!.id);
  // One that was changed meanwhile is the server's now, under another id.
  const it = rows.find((p) => p.id === newest!.id) ?? rows.find((p) => p.name === newest!.name);
  return it ? runsOf(rows, partOf(it)) : r.runs;
}
/** One page of a recording's lines, as `GET /v1/recordings/{id}` returns it: the newest, or what came before one. */
const recordingPage = (id: string, before?: number) => call<Lines>("plugin:recordings|recording_page", { id, before });
/** What was written after a page, or the newest page. */
const newerPage = (id: string, after?: number) => call<Lines>("plugin:recordings|recording_page", { id, after });

/** What the server last said of the plan: recordings on this computer can be read without it. */
const PLAN = "locksmith.recordings.plan";
/** The same, of this user and workspace. */
const PLAN_NOW = "plan";
const PLANNED = "locksmith-recordings-plan";
/** Reads again when the plan is another than the one that was known. */
function usePlan(again: () => void) {
  useEffect(() => {
    window.addEventListener(PLANNED, again);
    return () => window.removeEventListener(PLANNED, again);
  }, [again]);
}

/** Whether the plan keeps recordings on the server. Without that they stay on this computer. */
async function entitled(): Promise<boolean> {
  type Ent = components["schemas"]["EntitlementsResponse"];
  const memory = remembered();
  const now = (has: boolean) => {
    const had = memory.get(PLAN_NOW);
    memory.set(PLAN_NOW, has);
    if (had !== undefined && had !== has && memory === remembered()) window.dispatchEvent(new Event(PLANNED));
    return has;
  };
  try {
    const has = (unwrap(await api.GET("/v1/entitlements")) as Ent).features.includes(FEATURE);
    localStorage.setItem(PLAN, has ? "server" : "computer");
    return now(has);
  } catch (e) {
    const last = localStorage.getItem(PLAN);
    if (!last) throw e;
    return now(last === "server");
  }
}

/** The time now in milliseconds. It goes on by itself, `every` so many milliseconds, or not at all. */
function useNow(every: number | undefined): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!every) return;
    setNow(Date.now());
    const timer = setInterval(() => document.visibilityState === "visible" && setNow(Date.now()), every);
    return () => clearInterval(timer);
  }, [every]);
  return now;
}

/** What the list of recordings changes with: more was written on this computer. */
const NEWS: Topic[] = ["recordings"];

/** Its state, when there is something to say: that an agent is done is what one expects. */
const Status = ({ r }: { r: Recording }) => {
  const state = stateOf(r);
  if (state === "complete") return null;
  return (
    <Badge variant={STATUS[state].variant} busy={state === "recording"}>
      {STATUS[state].label}
    </Badge>
  );
};

const Failed = ({ error }: { error: string }) => (
  <Alert variant="destructive" className="mb-4">
    <AlertDescription>{error}</AlertDescription>
  </Alert>
);

/** Moments and actions drawn before a button: an agent can do thousands of things. */
const MOMENTS = 100;
const ACTIONS = 12;
/** The server lists this many recordings at a time, and the page draws this many. */
const LISTED = 200;
const CARDS = 30;

const ICONS: Record<MomentKind, LucideIcon> = {
  asked: MessageSquare,
  agent: Bot,
  secret: KeyRound,
  server: Plug,
  command: Terminal,
  git: GitBranch,
  test: FlaskConical,
  package: Package,
  container: Box,
  edit: FilePen,
  read: FileText,
  web: Globe,
  tool: Wrench,
  program: Workflow,
};

const FOUND: Record<Did, LucideIcon> = {
  site: Globe,
  file: FilePen,
  command: Terminal,
  secret: KeyRound,
  sent: KeyRound,
  failed: CircleAlert,
};

/** "4m 20s": how long something took. */
function span(took: number): string {
  const s = Math.max(1, Math.round(took));
  const [h, m] = [Math.floor(s / 3600), Math.floor(s / 60) % 60];
  return [h && `${h}h`, m && `${m}m`, s % 60 && `${s % 60}s`].filter(Boolean).join(" ");
}

const Fact = ({
  icon: Icon,
  tone,
  children,
}: {
  icon: LucideIcon;
  tone?: "warning" | "danger";
  children: ReactNode;
}) => (
  <span
    className={`inline-flex items-center gap-1.5 ${tone === "danger" ? "font-medium text-(--destructive-text)" : tone === "warning" ? "text-(--warning-text)" : ""}`}
  >
    <Icon className="size-3.5 flex-none" aria-hidden="true" />
    {children}
  </span>
);

interface OfMoment {
  m: Moment;
  short: (path: string) => string;
}
/** One moment: a line, and everything behind it on a click. Only what changed is drawn again. */
const MomentItem = memo(Line, (a, b) => a.short === b.short && (a.m === b.m || sameMoment(a.m, b.m)));
function Line({ m, short }: OfMoment) {
  const [open, setOpen] = useState(false);
  const [itself, setItself] = useState(false);
  const took = m.until === undefined || m.kind === "agent" ? 0 : m.until - m.t;
  // What an opened line has inside is not said twice.
  const facts = [
    !open && m.failed > 0 && (
      <Fact key="failed" icon={CircleAlert} tone="warning">
        {m.steps.length === 1 ? "Failed" : `${m.failed} failed`}
      </Fact>
    ),
    !open && m.files.length > 0 && (
      <Fact key="files" icon={FilePen}>
        <span className="wrap-anywhere">Changed {names(m.files.map(nameOf), 2)}</span>
      </Fact>
    ),
    !open && m.sites.length === 1 && (
      <Fact key="sites" icon={Globe}>
        Reached {m.sites[0]}
      </Fact>
    ),
    !open && m.sites.length > 1 && <Sites key="sites" names={m.sites} />,
    took >= 5 && (
      <Fact key="took" icon={Clock}>
        {span(took)}
      </Fact>
    ),
    !open && m.itself.length > 0 && (
      <Fact key="itself" icon={Workflow}>
        {m.itself.length} by hooks
      </Fact>
    ),
  ].filter(Boolean);
  const detail = !open || m.kind === "program" ? m.detail : undefined;
  const Icon = ICONS[m.kind];
  // One command that the title only sums up.
  const { code } = m.steps.length === 1 && m.kind !== "server" ? headOf(m.steps[0]!) : {};
  const time = new Date(m.latest * 1000);
  if (m.kind === "asked") {
    return (
      <TimelineItem icon={<Icon />} title="Request" when={clock(+time)} dateTime={time.toISOString()}>
        <ClampedText lines={3}>{m.title}</ClampedText>
      </TimelineItem>
    );
  }
  return (
    <Collapsible asChild open={open} onOpenChange={setOpen}>
      <TimelineItem
        icon={m.kind === "secret" && stopped(m.title) ? <ShieldCheck /> : <Icon />}
        tone={
          m.kind === "secret" ? (stopped(m.title) ? undefined : "danger") : m.kind === "program" ? "warning" : undefined
        }
        title={
          <CollapsibleTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              className="h-auto shrink justify-start gap-1 p-0! text-left font-semibold whitespace-normal hover:bg-transparent"
            >
              <Cut>{m.title}</Cut>
              <ChevronRight
                className={`size-3.5 flex-none text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
              />
            </Button>
          </CollapsibleTrigger>
        }
        when={clock(+time)}
        dateTime={time.toISOString()}
      >
        {code && !open && (
          <code className="mb-1 block font-mono text-xs">
            <Cut className="block truncate">{short(code)}</Cut>
          </code>
        )}
        {(detail || facts.length > 0) && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5">
            {detail && <Cut>{detail}</Cut>}
            {facts}
          </div>
        )}
        <CollapsibleContent forceMount>
          <Unfolds open={open}>
            <ol
              className="m-0 mt-2.5 list-none divide-y divide-border overflow-hidden rounded-lg border border-border bg-card p-0"
              aria-label={m.title}
            >
              {[...m.steps, ...(itself ? m.itself : [])]
                .sort((a, b) => b.t - a.t)
                .map((s) => (
                  <StepRow key={s.id} step={s} short={short} timed={m.steps.length > 1 || itself} />
                ))}
              {m.itself.length > 0 && (
                <li className="px-3 py-2">
                  <Button
                    type="button"
                    variant="link"
                    size="sm"
                    className="h-auto w-fit p-0 text-xs"
                    aria-expanded={itself}
                    onClick={() => setItself(!itself)}
                  >
                    {itself ? "Hide" : "Show"} {plural(m.itself.length, "command")} by hooks and the agent itself
                  </Button>
                </li>
              )}
            </ol>
          </Unfolds>
        </CollapsibleContent>
      </TimelineItem>
    </Collapsible>
  );
}

/** One thing the agent did, with what it led to, and every single action behind that. */
function StepRow({ step, short, timed }: { step: Step; short: (path: string) => string; timed: boolean }) {
  const [all, setAll] = useState(false);
  const deeds = step.commands.flatMap((c) => c.deeds).filter((d) => !d.own);
  const command = step.kind === "run" || step.kind === "program";
  const started = step.commands.slice(1).filter((c) => !c.agent);
  const quiet = quietOf(step.effects, short);
  const more = deeds.length > 0 || started.length > 0;
  const Icon = command ? Terminal : ICONS[headOf(step).kind];
  return (
    <li className="min-w-0">
      <div className="flex min-w-0 items-start gap-3 bg-muted px-3 py-2.5">
        <Icon className="mt-0.5 size-4 flex-none text-muted-foreground" aria-hidden="true" />
        <ClampedText lines={2} className="min-w-0 flex-1 text-foreground">
          {command ? (
            <code className="font-mono text-xs whitespace-pre-wrap">{home(step.what)}</code>
          ) : (
            `${step.verb} ${short(step.what)}`
          )}
        </ClampedText>
        {timed && (
          <time className="flex-none font-mono text-xs leading-5" dateTime={new Date(step.t * 1000).toISOString()}>
            {clock(step.t * 1000)}
          </time>
        )}
        {command && <CopyButton value={step.what} label="command" />}
      </div>
      {step.failed && (
        <div className="border-t border-border px-3 py-2">
          <Fact icon={CircleAlert} tone="warning">
            {step.failed}
          </Fact>
        </div>
      )}
      <Effects effects={step.effects} short={short} />
      {(more || quiet.length > 0) && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border px-3 py-2 text-xs">
          {quiet.map((q) => (
            <Fact key={q} icon={FileText}>
              <span className="wrap-anywhere">{q}</span>
            </Fact>
          ))}
          {more && (
            <Button
              type="button"
              variant="link"
              size="sm"
              className="ml-auto h-auto w-fit p-0 text-xs"
              aria-expanded={all}
              onClick={() => setAll(!all)}
            >
              {all ? "Hide every action" : "Show every action"}
            </Button>
          )}
        </div>
      )}
      {all && (
        <div className="grid gap-1.5 px-3 pb-3">
          <Actions deeds={deeds} programs={started.map((c) => c.text)} />
        </div>
      )}
    </li>
  );
}

/** Everything as it was recorded, with whole paths. */
function Actions({ deeds, programs }: { deeds: Deed[]; programs: string[] }) {
  const [most, setMost] = useState(ACTIONS);
  const rows = [
    ...programs.map((p) => ({ verb: "Started", what: p, more: "", text: undefined })),
    ...deeds.map((d) => ({
      verb: d.verb,
      what: d.what,
      more: [
        d.bytes !== undefined && plural(d.bytes, "byte"),
        d.times > 1 && `${d.times} times`,
        d.secretsOf && `with a secret from ${d.secretsOf.join(" and ")}`,
        d.secret && d.secret !== "blocked" && "holds secrets",
      ]
        .filter(Boolean)
        .join(", "),
      text: d.text,
    })),
  ];
  return (
    <>
      <ul className="m-0 grid list-none gap-1.5 p-0 text-xs" aria-label="Every action">
        {rows.slice(0, most).map((r, i) => (
          <li key={`${i} ${r.what}`} className="min-w-0 wrap-anywhere">
            {r.verb} <span className="text-foreground">{r.what}</span>
            {r.more && `, ${r.more}`}
            {r.text && (
              <ClampedText lines={3} className="mt-1 rounded-md bg-muted px-2 py-1">
                <code className="font-mono whitespace-pre-wrap">{r.text}</code>
              </ClampedText>
            )}
          </li>
        ))}
      </ul>
      {rows.length > most && (
        <Button
          type="button"
          variant="link"
          size="sm"
          className="h-auto w-fit p-0 text-xs"
          onClick={() => setMost(most + 100)}
        >
          Show {plural(Math.min(100, rows.length - most), "more action", "more actions")}
        </Button>
      )}
    </>
  );
}

interface Opened {
  runs: Recording[];
  read: Read;
  /** Whether older actions were asked for: they stay then, however long it gets. */
  asked?: boolean;
}
/** Recordings that show at once when they are opened again. Each can be many megabytes. */
const OPENED = 4;
function openedBefore(): Map<string, Opened> {
  const memory = remembered();
  const all = (memory.get("opened") as Map<string, Opened> | undefined) ?? new Map<string, Opened>();
  memory.set("opened", all);
  return all;
}
/** More lines than this since then are read faster from the end back, as for one that was never opened. */
const MISSED = 5000;
function stillGood(had: Opened | undefined, listed: Talk): Opened | undefined {
  const lines = (runs: Recording[]) => new Map(runs.map((r) => [partOf(r), r.lines]));
  const were = lines(had?.runs ?? []);
  const missed = listed.runs.some((r) => r.lines - (were.get(partOf(r)) ?? r.lines) > MISSED);
  // It was read on this computer, and is the server's now, or the other way around: it was changed here, or is gone here.
  const ids = new Map(had?.runs.map((r) => [r.name, r.id]));
  const elsewhere = listed.runs.some((r) => (ids.get(r.name) ?? r.id) !== r.id);
  return missed || elsewhere ? undefined : had;
}

/** `looking` is what is searched for in it: only that is shown, until the user asks for everything. */
function Detail({
  recording: listed,
  looking,
  go,
}: {
  recording: Talk;
  looking?: Looking;
  go: (page: string) => void;
}) {
  const [memory] = useState(() => openedBefore());
  const [got, setGot] = useState(() => stillGood(memory.get(listed.key), listed));
  /** The same, for what goes on while it is drawn. */
  const latest = useRef(got);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState("");
  const [most, setMost] = useState(MOMENTS);
  /** Whether this recording is still the one on the page. */
  const here = useRef(true);
  /** What the list says of it now; another conversation is another `Detail`. */
  const now = useRef(listed);
  now.current = listed;
  const show = useCallback(
    (next: NonNullable<typeof got>) => {
      latest.current = next;
      const { key } = now.current;
      memory.delete(key);
      memory.set(key, next);
      if (memory.size > OPENED) memory.delete(memory.keys().next().value!);
      setGot(next);
    },
    [memory],
  );
  /** Older actions and new ones are read one after the other, so that neither forgets the other's. */
  const turn = useRef(Promise.resolve());
  const load = useCallback(
    (on: () => boolean = () => here.current, anew = false) => {
      setLoading(true);
      setFailed("");
      turn.current = turn.current.then(async () => {
        if (!on()) return;
        try {
          const had = anew ? undefined : latest.current;
          if (had) had.asked = true;
          // Its newest page does not wait for the list of its runs.
          const newest = now.current.runs[0]!.id;
          let first = had ? undefined : recordingPage(newest);
          first?.catch(() => {}); // Whoever waits for it hears of it.
          const runs = had?.runs ?? (await allRuns(now.current));
          const page = (id: string, before?: number) => {
            const early = id === newest && before === undefined ? first : undefined;
            first = undefined;
            return early ?? recordingPage(id, before);
          };
          await readOn(had?.read ?? [], runs, page, (read) => {
            if (on()) show({ runs, read, asked: had?.asked });
            return on();
          });
        } catch (e) {
          // What came before an error is shown, and the button goes on from there.
          if (on()) setFailed(messageOf(e));
        }
        if (on()) setLoading(false);
      });
    },
    [show],
  );
  useEffect(() => {
    let on = true;
    here.current = true;
    if (!latest.current) load(() => on);
    return () => {
      on = false;
      here.current = false;
    };
  }, [load]);
  // The agent goes on, and so does what is open.
  useEffect(() => {
    turn.current = turn.current.then(async () => {
      if (!latest.current || !here.current) return;
      // The user was elsewhere for long: what is shown stays until its newest page is there.
      if (!stillGood(latest.current, listed)) return load(undefined, true);
      // One that cannot be read now is tried with the next news.
      const next = await readNew(latest.current, listed.runs, newerPage).catch(() => undefined);
      if (next && here.current) show({ ...next, asked: latest.current.asked });
    });
  }, [listed, show, load]);
  const recording = useMemo(() => conversationsOf(got?.runs ?? listed.runs)[0]!, [got, listed]);
  const { story, steps } = useMemo(() => toldOf(got?.read ?? [], got?.runs ?? []), [got]);
  const older = !!got && isMore(got.read, got.runs);
  const key = looking && JSON.stringify(looking);
  /** The search for which everything was asked for. Another one shows only what matches again. */
  const [every, setEvery] = useState<string>();
  const only = !!key && every !== key;
  const moments = useMemo(() => {
    if (!only) return momentsOf(steps).reverse();
    const hits = new Set(matching(steps, JSON.parse(key) as Looking));
    // Two that match, with something else between them, stay two.
    const runs: Step[][] = [[]];
    for (const step of steps) {
      if (hits.has(step)) runs.at(-1)!.push(step);
      else if (runs.at(-1)!.length > 0) runs.push([]);
    }
    return runs.flatMap(momentsOf).reverse();
  }, [steps, only, key]);
  const none = moments.length === 0;
  // The server found it, so it is further back when it is not here yet.
  useEffect(() => {
    if (only && none && older && !loading && !failed) load();
  }, [only, none, older, got, loading, failed, load]);
  const secrets = useMemo(() => {
    const { secret_sent_to: sent, secret_reads: read, secret_tries: denied, secret_blocks: blocked } = recording;
    return happenedIn({ sent, read, denied, blocked }, steps, recording.secret_others);
  }, [recording, steps]);
  // The list knows of all of them, and not only of those in what is loaded.
  const places = useMemo(() => {
    const names = (older && recording.site_names) || placesOf(story);
    return { names, total: older ? Math.max(recording.sites, names.length) : names.length };
  }, [older, recording, story]);
  const folder = useMemo(() => folderOf(steps), [steps]);
  const files = useMemo(
    () => (older ? recording.files : filesChanged(steps, folder, story.sources.length > 0)),
    [older, recording, steps, folder, story],
  );

  const short = useCallback((text: string) => home(folder ? text.replaceAll(folder, "") : text), [folder]);
  const drawn = moments.slice(0, most);

  if (!got) return <Side className="flex-1 pr-3">{failed ? <Failed error={failed} /> : <Loader />}</Side>;
  const more = () => {
    latest.current!.asked = true;
    setMost(most + MOMENTS);
    if (moments.length <= most + MOMENTS && older) load();
  };
  const everything = (
    <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={() => setEvery(key)}>
      Show everything
    </Button>
  );
  const ran = steps.filter((s) => s.kind === "run" && !beside(s)).length;
  return (
    <Side className="flex-1 pr-3">
      <Appears>
        {recording.changed_at && (
          <Alert variant="destructive" className="mb-4">
            <AlertDescription>
              This recording was changed on the computer after it was written. The server keeps the lines that arrived
              before then.
            </AlertDescription>
          </Alert>
        )}
        {recording.cut_at && (
          <Alert className="mb-4">
            <AlertDescription>
              The recorder was stopped while the agent worked. What it did after that is not here.
            </AlertDescription>
          </Alert>
        )}
        {moments.length > 0 && (
          <p
            className="m-0 mb-4 flex flex-wrap gap-x-5 gap-y-1 text-sm text-muted-foreground"
            aria-label="Summary"
            role="group"
          >
            {story.since && <span>Since {clock(story.since * 1000)}</span>}
            {/* Of the whole recording, or nothing: a number that grows as more is loaded says something wrong. */}
            {!older && ran > 0 && <Fact icon={Terminal}>{plural(ran, "command")}</Fact>}
            {files > 0 && <Fact icon={FilePen}>{plural(files, "file")} changed</Fact>}
            {(recording.lost || story.lost) > 0 && (
              <Fact icon={CircleAlert} tone="warning">
                Some actions may be missing: this computer was too busy to record everything
              </Fact>
            )}
            {places.total > 0 && <Sites {...places} />}
          </p>
        )}
        <Secrets
          all={secrets}
          began={Date.parse(recording.began_at)}
          home={home}
          go={go}
          older={older ? () => void (loading || load()) : undefined}
        />
        {moments.length || only ? (
          <>
            <div className="mb-3 flex items-center gap-1.5 text-sm text-muted-foreground">
              <h3 className="m-0 mr-1.5 text-sm font-semibold text-foreground">All activity</h3>
              {only && <>Only what matches {everything}</>}
            </div>
            {!none ? (
              <Timeline key={only ? key : ""} newestFirst aria-label="What the agent did">
                {drawn.map((m) => (
                  <MomentItem key={m.id} m={m} short={short} />
                ))}
              </Timeline>
            ) : (
              <p className="m-0 text-sm" role="status">
                {loading ? "Looking through older actions…" : "Nothing in the timeline matches."}
              </p>
            )}
          </>
        ) : (
          <EmptyState size="compact" title="Nothing to show">
            {older
              ? "The newest part of this recording holds no actions the agent took."
              : "This recording holds no actions the agent took."}
          </EmptyState>
        )}
        {failed && <Failed error={failed} />}
        {(moments.length > most || older) && <Older loading={loading} left={older} onClick={more} />}
      </Appears>
    </Side>
  );
}

/** `left`: whether older actions are still on the server, not only hidden. */
const Older = ({ loading, left, onClick }: { loading: boolean; left: boolean; onClick: () => void }) => (
  <div className="mt-5 flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
    <Button type="button" variant="outline" disabled={loading} onClick={onClick}>
      {loading ? "Loading…" : "Load more"}
    </Button>
    {left && !loading && "Older actions are not loaded yet."}
  </div>
);

/** "Today", "Yesterday" or the date. */
function dayOf(ms: number, now = new Date()): string {
  const at = new Date(ms);
  const days = Math.round((new Date(now).setHours(0, 0, 0, 0) - new Date(at).setHours(0, 0, 0, 0)) / 86_400_000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  return date(ms);
}

/** When it was started last: where it is in the list goes by that. */
const beganOf = (r: Talk) => r.started;

/** What needs a word in a narrow list. */
const SHORT: Partial<Record<State, string>> = { stopped: "Interrupted" };
interface OfCard {
  r: Talk;
  strip: boolean;
  selected: boolean;
  /** Whether the list was read on this visit. What an agent did when it was read last says nothing of now. */
  sure: boolean;
  onClick: () => void;
}
/** The agent's name beside its icon: only read aloud when the icon is its own, and seen when it is a plain one. */
const AgentName = ({ agent }: { agent: string }) => (
  <span className={agentLogoFor(agent) ? "sr-only" : ""}>{agent}, </span>
);

/** One line for what it was about and one for where and how long. What it did is on the right, once it is open. `strip`:
 * only its icon. */
const Card = ({ r, strip, selected, sure, onClick }: OfCard) => {
  const name = titleOf(r);
  const project = projectOf(r);
  const state = stateOf(r);
  // The time of one that runs is in seconds, and since when one waits in minutes.
  const now = useNow(state === "recording" ? 1000 : state === "idle" ? 20_000 : undefined);
  const quiet = Math.max(0, now - Date.parse(r.last_at));
  const took =
    state === "idle"
      ? quiet < 60_000
        ? "just now"
        : `${span(Math.floor(quiet / 60_000) * 60)} ago`
      : span((r.ran + (state === "recording" ? quiet : 0)) / 1000);
  const match = r.matches?.[0];
  const Icon = match && FOUND[match.kind];
  return (
    <SessionCard
      className={`relative w-full py-2 [&_.ls-agent-logo]:size-7! ${
        strip
          ? "grid-cols-1 justify-items-center gap-0 px-0 [&_.ls-session-main]:sr-only"
          : "grid-cols-[auto_minmax(0,1fr)] gap-2.5 px-2.5 [&_.ls-session-badge]:ml-auto [&_.ls-session-badge]:flex-none [&_.ls-session-main]:gap-0.5 [&_.ls-session-name]:line-clamp-2 [&_.ls-session-name]:whitespace-normal"
      }`}
      logo={agentLogoFor(r.agent)}
      name={name || r.agent}
      badge={<span className="@max-[235px]:sr-only">{shortClock(beganOf(r))}</span>}
      detail={
        <>
          <span className="flex min-h-5.5 items-center gap-2">
            <span className="min-w-0 flex-1 truncate">
              {name && <AgentName agent={r.agent} />}
              {project && project !== name ? `${project}, ${took}` : took}
            </span>
            <span className="flex flex-none items-center gap-2 text-xs">
              {secretsOf(r).map(({ kind, label, title, names }) => {
                const Mark = kind === "unknown" ? KeyRound : kind === "others" ? AppWindow : MARK[kind];
                return (
                  <span
                    key={kind}
                    className={`inline-flex items-center gap-1 ${kind === "unknown" || kind === "others" ? "text-(--warning-text)" : TONE[kind]}`}
                    title={title}
                  >
                    <Mark className="size-3.5" aria-hidden="true" />
                    <span aria-hidden="true">{names || "?"}</span>
                    <span className="sr-only">{label}</span>
                  </span>
                );
              })}
              {state !== "complete" && (sure || r.changed_at || r.cut_at) && (
                <Badge variant={STATUS[state].variant} busy={state === "recording"} title={STATUS[state].label}>
                  {SHORT[state] ?? STATUS[state].label}
                </Badge>
              )}
            </span>
          </span>
          {match && Icon && (
            <span className="mt-0.5 flex items-center gap-1.5 text-foreground" title={home(match.body)}>
              <Icon className="size-3.5 flex-none" aria-hidden="true" />
              <span className="truncate">
                {["file", "secret"].includes(match.kind) ? nameOf(match.body) : home(match.body)}
              </span>
              <span className="-ml-1.5 flex-none">, {timesOf(match.times)}</span>
            </span>
          )}
        </>
      }
      selected={selected}
      onClick={onClick}
    />
  );
};

/** A row of the list. */
const Row = ({ r, children }: { r: Talk; children: ReactNode }) => (
  <li title={[plain(r.title ?? ""), r.agent, r.folder && home(r.folder), clock(beganOf(r))].filter(Boolean).join("\n")}>
    {children}
  </li>
);

/** The agent whose recordings were asked for on another page, until this page opens. */
let wanted = "";
/** What the app calls some agents, and the recorder calls them. */
const ALSO: Record<string, string[]> = { "GitHub Copilot": ["Copilot"], "Devin Desktop": ["Devin", "Windsurf"] };

/** Beside each agent of this computer: an icon that leads to its recordings. `since` is there while it runs. */
export function OfAgent({ agent, go }: { agent: { name: string; since?: number | null }; go: (page: string) => void }) {
  // Without the recorder nothing is recorded, whatever runs.
  const here = useHere();
  const runs = typeof agent.since === "number" && here.data?.state === "on";
  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={`Recordings of ${agent.name}`}
            onClick={() => {
              wanted = agent.name;
              go("recordings");
            }}
          >
            <Radio className={runs ? "text-primary" : "text-muted-foreground"} />
          </Button>
        </TooltipTrigger>
        <TooltipContent>{runs ? "Recording" : "Recordings"}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

const SEEN = "locksmith.recordings.seen";
const SAW = "locksmith-recordings-seen";
const othersOf = (r: Talk) => (r.secret_others ?? []).reduce((n, o) => n + o.reads.length + o.tries.length, 0);
/** What a user must look at in a recording, or "" when that is nothing. What was blocked did no harm. More of it makes a
 * recording new again. */
const wrong = (r: Talk) =>
  r.changed_at || r.secret_reads.length || r.secret_tries.length || othersOf(r)
    ? `${r.key} ${r.changed_at ? 1 : 0} ${r.secret_reads.length} ${r.secret_tries.length}${othersOf(r) ? ` ${othersOf(r)}` : ""}`
    : "";
const seen = () => localStorage.getItem(SEEN) ?? "[]";
/** Whatever is stored there, never an error. */
function seenIn(text: string): string[] {
  try {
    const all: unknown = JSON.parse(text);
    return Array.isArray(all) ? all.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}
function see(r: Talk) {
  const [mark, had] = [wrong(r), seenIn(seen())];
  if (!mark || had.includes(mark)) return;
  // The list has at most a few hundred recordings, so older marks are of no use.
  localStorage.setItem(SEEN, JSON.stringify([mark, ...had].slice(0, 500)));
  window.dispatchEvent(new Event(SAW));
}
function onSeen(tell: () => void) {
  window.addEventListener(SAW, tell);
  return () => window.removeEventListener(SAW, tell);
}

/** What happened to secrets is the Secrets filter, so it is not among the actions too. */
const DID = Object.entries(DONE).flatMap(([did, label]) => (did === "secret" || did === "sent" ? [] : [label]));

/** What the user searches for and the filters they picked. */
interface Query {
  words: string;
  picks: FilterValue;
}
/** The name the app has for an agent of the recorder. */
export const called = (agent: string) => Object.keys(ALSO).find((k) => ALSO[k]!.includes(agent)) ?? agent;

/** The same in the server's words, or nothing for every recording. */
function askedIn({ words, picks }: Query): Record<string, string | undefined> | undefined {
  if (!words && Object.keys(picks).length === 0) return undefined;
  const did = didOf(picks.did);
  return {
    q: words || undefined,
    did: did.length > 0 ? did.join() : undefined,
    agent: picks.agent?.flatMap((a) => [a, ...(ALSO[a] ?? [])]).join("\n"),
    project: picks.project?.join("\n"),
    since: sinceOf(picks.when?.[0]),
    secrets: picks.secrets?.length ? "true" : undefined,
  };
}

/** Both, without what is in the first already. One that was changed on this computer is the server's since, under another
 * id: its row from before says nothing of that. */
const merged = (had: Recording[], more: Recording[]) => {
  const known = new Set(had.map(partOf));
  const file = (r: Recording) => partOf({ ...r, id: r.name });
  const changed = new Set(had.filter((r) => r.changed_at).map(file));
  return [...had, ...more.filter((r) => !known.has(partOf(r)) && !changed.has(file(r)))];
};

/** The newest recordings that match, and the older ones that were asked for since. */
function useRecordings(query: Query) {
  const key = JSON.stringify(query);
  const {
    data: got,
    error,
    again,
  } = useRead(
    async (local) => ({ key, rows: await recordingsList(undefined, askedIn(query), local) }),
    NEWS,
    askedIn(query) ? undefined : "recordings",
  );
  usePlan(again);
  const remembered = useRef(got);
  const [older, setOlder] = useState<{ key: string; rows: Recording[]; end: boolean }>();
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState("");
  // What arrived under any search: the choices stay while one of them is picked.
  const [known, setKnown] = useState<Recording[]>([]);
  const first = useRef(key);
  useEffect(() => {
    if (first.current === key) return;
    first.current = key;
    setFailed("");
    again();
  }, [key, again]);
  useEffect(() => {
    if (!got) return;
    setKnown((had) => merged(had, got.rows));
    // One that a new recording pushes off the first page stays, now that more is shown.
    setOlder((had) => (had?.key === got.key ? { ...had, rows: merged(got.rows, had.rows) } : had));
  }, [got]);
  // Opened with a filter, it still needs the others to choose from.
  const narrow = useRef(!!askedIn(query));
  useEffect(() => {
    if (narrow.current)
      newestRecordings().then(
        (rows) => setKnown((had) => merged(had, rows)),
        () => {}, // The list says what is wrong.
      );
  }, []);
  // The newest are read again with every change, and new ones push others down.
  const mine = older?.key === got?.key ? older : undefined;
  const data = useMemo(() => got && merged(got.rows, mine?.rows ?? []), [got, mine]);
  const now = useRef(key);
  now.current = key;
  const loadMore = async () => {
    setLoading(true);
    setFailed("");
    try {
      const rows = await recordingsList(data!.at(-1)!, askedIn(query));
      setOlder((had) => ({ key, rows: merged(had?.key === key ? had.rows : data!, rows), end: rows.length < LISTED }));
      setKnown((had) => merged(had, rows));
    } catch (e) {
      if (now.current === key) setFailed(messageOf(e));
    }
    setLoading(false);
  };
  return {
    data,
    known,
    error,
    again,
    /** Whether what is shown answers what is asked now. */
    fresh: got?.key === key,
    /** Whether it was read on this visit, not only remembered from the last one. */
    current: got !== remembered.current,
    // A full answer can have more behind it.
    more: !!got && !mine?.end && (!!mine || got.rows.length >= LISTED),
    loading,
    failed,
    loadMore,
  };
}

/** While the user types, nothing is asked. */
const TYPING = 300;

/** Gives the page what is left of the window below the title, so that its two sides scroll and the window does not. */
function useFill() {
  const ref = useRef<HTMLDivElement>(null);
  const fill = useCallback(() => {
    const [el, main] = [ref.current, ref.current?.closest("main")];
    if (!el || !main) return;
    const under = parseFloat(getComputedStyle(main).paddingBottom) || 0;
    const top = el.getBoundingClientRect().top - main.getBoundingClientRect().top + main.scrollTop;
    el.style.height = `${Math.max(0, main.clientHeight - top)}px`;
    // Down to the edge of the window: each side has the room below its own end.
    el.style.marginBottom = `${-under}px`;
  }, []);
  // What is above it can come and go with any render.
  useLayoutEffect(fill);
  useEffect(() => {
    window.addEventListener("resize", fill);
    // The banners above the window's pages change its height too.
    const main = ref.current?.closest("main");
    const seen = main && typeof ResizeObserver !== "undefined" ? new ResizeObserver(fill) : undefined;
    if (main) seen?.observe(main);
    return () => {
      window.removeEventListener("resize", fill);
      seen?.disconnect();
    };
  });
  return ref;
}

/**
 * One side: it scrolls on its own, and its end does not move the other. New things come in at its top, so what the user
 * reads further down stays where it is. Not every webview does that by itself. `news` names the list of recordings in it,
 * for its new ones to slide in, as the timeline's do by themselves.
 */
function Side({ className, children, news }: { className: string; children: ReactNode; news?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useArrivals(ref, { on: news !== undefined, entries: ":scope > section > ul > li", of: news });
  const held = useRef<{ item: Element; at: number }>(undefined);
  const from = (item: Element) => item.getBoundingClientRect().top - ref.current!.getBoundingClientRect().top;
  const hold = () => {
    const top = ref.current!.getBoundingClientRect().top;
    const items = ref.current!.scrollTop > 0 ? [...ref.current!.querySelectorAll("li")] : [];
    const item = items.find((i) => i.getBoundingClientRect().bottom > top);
    held.current = item && { item, at: from(item) };
  };
  useLayoutEffect(() => {
    if (!held.current?.item.isConnected) return;
    const moved = from(held.current.item) - held.current.at;
    if (moved) ref.current!.scrollTop += moved;
  });
  return (
    <div
      ref={ref}
      onScroll={hold}
      className={`min-h-0 overflow-x-hidden overflow-y-auto overscroll-contain pb-7 [overflow-anchor:none] [scrollbar-width:thin] ${className}`}
    >
      {children}
    </div>
  );
}

const FADED = { opacity: 0 };
const SHOWN = { opacity: 1, transition: { duration: 0.18 } };

/** `item`: the conversation that another page leads to. */
export function Page({ go, item }: { go: (page: string) => void; item?: string }) {
  const [picks, setPicks] = useState<FilterValue>((): FilterValue => (wanted ? { agent: [wanted] } : {}));
  const [typed, setTyped] = useState("");
  const [words, setWords] = useState("");
  useEffect(() => {
    wanted = "";
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setWords(typed.trim()), TYPING);
    return () => clearTimeout(timer);
  }, [typed]);
  const plan = useRead(entitled, [], PLAN_NOW);
  const here = useHere();
  const query = useMemo(() => ({ words, picks }), [words, picks]);
  const { data: all, known, error, again, fresh, current, more, loading, failed, loadMore } = useRecordings(query);
  // The server tells which have to do with secrets, not what became of them.
  const found = useMemo(
    () => all && conversationsOf(all).filter((r) => !picks.secrets?.length || isAmong(r, picks.secrets)),
    [all, picks.secrets],
  );
  const [most, setMost] = useState(CARDS);
  useEffect(() => setMost(CARDS), [query]);
  // An agent that was only opened has nothing to tell. A search still finds it.
  const [idle, setIdle] = useState(false);
  const idles = useMemo(() => (askedIn(query) ? [] : (found ?? []).filter(isIdle)), [found, query]);
  const data = useMemo(
    () => (idle || idles.length === found?.length ? found : found?.filter((r) => !idles.includes(r))),
    [found, idle, idles],
  );
  const split = useSplit();
  const fill = useFill();
  const [picked, setPicked] = useState<string>();
  const searching = !!askedIn(query);
  // The first one is opened until the user picks. It stays open when another begins above it.
  const first = useRef<{ query: Query; key?: string }>({ query });
  if (first.current.query !== query) first.current = { query };
  const open = data?.find((r) => r.key === picked) ?? data?.find((r) => r.key === first.current.key) ?? data?.[0];
  if (fresh) first.current.key = open?.key;
  // It may be on an older page of the list, so those are read until it is there.
  const [goal, setGoal] = useState(item);
  const [lost, setLost] = useState<"gone" | "failed">();
  useEffect(() => {
    if (!goal || !data) return;
    const at = data.findIndex((r) => r.runs.some((p) => p.id === goal || p.conversation?.body === goal));
    if (at >= 0) {
      setPicked(data[at]!.key);
      setMost((n) => Math.max(n, at + 1));
      setGoal(undefined);
    } else if (failed) {
      setLost("failed");
      setGoal(undefined);
    } else if (error) setGoal(undefined);
    else if (fresh && current && !loading) {
      if (more) void loadMore();
      else {
        setLost("gone");
        setGoal(undefined);
      }
    }
  }, [goal, data, error, failed, fresh, current, loading, more, loadMore]);
  useEffect(() => {
    if (open && !goal) see(open);
  }, [open, goal]);

  // The list after a wait fades in. One that was remembered is there.
  const waited = useRef(!data);
  const cards = data?.slice(0, most) ?? [];

  const free = plan.data === false;
  if (!data || goal) return error ? <Failed error={error} /> : <Loader />;
  const options = (of: (r: Recording) => string, picked: string[] = []) =>
    [...new Set([...known.map(of), ...picked])].filter(Boolean).sort((a, b) => a.localeCompare(b));
  const bar = (known.length > 0 || searching) && (
    <FilterBar
      className="mb-5"
      defaultValue={picks}
      onChange={setPicks}
      filters={[
        { key: "did", label: "Action", options: DID },
        { key: "secrets", label: "Secrets", options: Object.values(SECRETS), single: true },
        { key: "agent", label: "Agent", options: options((r) => called(r.agent), picks.agent) },
        { key: "project", label: "Project", options: options(projectOf) },
        { key: "when", label: "When", options: WHEN, single: true },
      ]}
    >
      <InputGroup className="w-80 max-w-full">
        <InputGroupAddon>
          <Search />
        </InputGroupAddon>
        <InputGroupInput
          type="search"
          aria-label="Search recordings"
          placeholder="Name, site, file or command"
          maxLength={200}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
      </InputGroup>
    </FilterBar>
  );
  const older = (data.length > most || more) && (
    <div className="grid gap-3">
      {failed && <Failed error={failed} />}
      <Button
        type="button"
        variant="outline"
        className="h-auto min-h-8 px-1 whitespace-normal"
        disabled={loading || !fresh}
        onClick={() => {
          setMost(most + CARDS);
          if (data.length <= most + CARDS && more) void loadMore();
        }}
      >
        {loading ? "Loading…" : "Load more"}
      </Button>
    </div>
  );
  if (!open) {
    const agents = Object.keys(picks).join() === "agent" && !words ? picks.agent!.join(" or ") : "";
    return (
      // The same element as below: the filters stay open when the last recording goes.
      <motion.div ref={fill} className="flex flex-col" initial={waited.current && FADED} animate={SHOWN}>
        {error && <Failed error={error} />}
        <ThisComputer here={here} free={free} onChange={again} />
        {bar}
        {!searching ? (
          <EmptyState title="No recordings yet">
            {!free && here.data?.state === "on" && !here.data.id && here.data.sends !== false
              ? "This computer was set up from another workspace or by an administrator, so its recordings are not here."
              : "What agents do on this computer shows here once it is recorded."}
          </EmptyState>
        ) : agents ? (
          <EmptyState title={`No recordings of ${agents} yet`}>They show here from the next time it works.</EmptyState>
        ) : (
          <EmptyState kind="no-results" size="compact" title="No recording matches">
            Remove a filter, or search for something else.
          </EmptyState>
        )}
      </motion.div>
    );
  }
  const days = new Map<string, Talk[]>();
  for (const r of cards) {
    const day = dayOf(beganOf(r));
    days.set(day, [...(days.get(day) ?? []), r]);
  }
  return (
    <motion.div ref={fill} className="flex flex-col" initial={waited.current && FADED} animate={SHOWN}>
      {error && <Failed error={error} />}
      <ThisComputer here={here} free={free} onChange={again} />
      {bar}
      {lost && !picked && (
        <Alert className="mb-4">
          <AlertDescription>
            {lost === "gone" ? "That recording is no longer on this computer." : "That recording could not be loaded."}
            {lost === "failed" && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  setLost(undefined);
                  setGoal(item);
                  void loadMore();
                }}
              >
                Try again
              </Button>
            )}
          </AlertDescription>
        </Alert>
      )}
      {searching && (
        <p className="m-0 mb-4 text-sm text-muted-foreground" role="status">
          {!fresh
            ? "Searching…"
            : more
              ? `The newest ${data.length} recordings that match`
              : `${plural(data.length, "recording")} ${data.length === 1 ? "matches" : "match"}`}
        </p>
      )}
      <div
        className="grid min-h-60 flex-1 grid-rows-[minmax(0,1fr)] gap-3"
        style={{ gridTemplateColumns: `minmax(0, ${split.width}px) auto minmax(320px, 1fr)` }}
      >
        <Side className="@container grid content-start gap-4 pr-3" news={JSON.stringify(query)}>
          {[...days].map(([day, some]) => (
            <section key={day}>
              <h2 className="m-0 mb-1 text-xs font-medium text-muted-foreground">{day}</h2>
              <ul className="flex flex-col gap-0.5" aria-label={`Recordings of ${day}`}>
                {some.map((r) => (
                  <Row key={r.key} r={r}>
                    <Card
                      r={r}
                      strip={split.strip}
                      sure={current}
                      selected={r.key === open.key}
                      onClick={() => setPicked(r.key)}
                    />
                  </Row>
                ))}
              </ul>
            </section>
          ))}
          {older}
          {idles.length > 0 && data !== found && (
            <Button
              type="button"
              variant="link"
              size="sm"
              className="h-auto justify-start p-0 text-xs whitespace-normal"
              onClick={() => setIdle(true)}
            >
              Show {idles.length} in which nothing was done
            </Button>
          )}
        </Side>
        <Split {...split} />
        <section className="flex min-h-0 min-w-0 flex-col pl-1" aria-label={`${open.agent} on ${open.computer}`}>
          <div className="mb-3 flex min-h-9 items-center gap-3">
            <AgentLogo logo={agentLogoFor(open.agent)} size={34} className="flex-none" />
            <div className="min-w-0 flex-1">
              <h2 className="m-0 text-lg font-semibold">
                <Cut className="block truncate">{titleOf(open) || open.agent}</Cut>
              </h2>
              <p className="m-0 truncate text-sm text-muted-foreground">
                {titleOf(open) && <AgentName agent={open.agent} />}
                {projectOf(open) && `${home(open.folder)} on `}
                {open.computer}
              </p>
            </div>
            <Status r={open} />
          </div>
          {/* Another recording begins at its top. */}
          <Detail key={open.key} recording={open} looking={lookingIn(open, { did: didOf(picks.did), words })} go={go} />
        </section>
      </div>
    </motion.div>
  );
}

/**
 * The number beside the sidebar name: how many recordings the user has not opened yet that were changed after they were
 * written, or in which an agent read secrets or tried to (nothing when none).
 */
export function useCount(): number | undefined {
  const { data, again } = useRead(newestRecordings, NEWS);
  usePlan(again);
  const had = seenIn(useSyncExternalStore(onSeen, seen));
  return (data && conversationsOf(data).filter((r) => wrong(r) && !had.includes(wrong(r))).length) || undefined;
}

/** On top of every page but Recordings, which says it itself. */
export function Banner({ page }: { page: string }) {
  return page === "recordings" ? null : <Asks page={page} />;
}

function Asks({ page }: { page: string }) {
  const plan = useRead(entitled, [], PLAN_NOW);
  const here = useHere();
  // It stays while the user moves between pages, so it looks again on each.
  const { again } = here;
  useEffect(again, [page, again]);
  return plan.data === undefined ? null : <TopBanner here={here} free={!plan.data} />;
}

/** What agents did with secrets here in the last 30 days, for Home, which counts it. Null when nothing records them. */
export async function recorded(): Promise<Recorded[] | null> {
  const all = await call<Recorded[] | null>("plugin:recordings|recorded_here");
  return all && all.map((r) => ({ ...r, agent: called(r.agent) }));
}
