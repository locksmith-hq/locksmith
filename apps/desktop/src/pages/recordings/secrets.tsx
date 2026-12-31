// What happened with secrets in a recording, above everything else. First what the user has to do something about, one row
// for each secret by its name: what was sent out, and what is still in its file. The rest is one line for each kind, the
// worst first, which opens. The recording says only how a file was then, so each also says how it is now.
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import {
  AppWindow,
  Bot,
  ChevronDown,
  ChevronRight,
  FileText,
  KeyRound,
  Send,
  ShieldCheck,
  Terminal,
  type LucideIcon,
} from "lucide-react";
import { call, on } from "../../lib/bridge";
import { clock } from "../../lib/clock";
import { useRead } from "../../lib/read";
import { kindOf, linesText, lookOf } from "../findings/kind";
import { useFindings, type Finding } from "../findings/store";
import { Cut } from "./cut";
import { Unfolds } from "./moving";
import { names, plural } from "./recordings-moments";
import { EARLIER, otherOf, whereIs, type Deed, type Held } from "./recordings-model";
import { SECRETS, nameOf, type Others, type Secret } from "./recordings-state";
import { host, type Step } from "./recordings-steps";
import { inLines } from "./shell";

/** How a file is now, as `findings|states` says it (`src-tauri/src/findings/blocks.rs`). */
type Now = "exposed" | "moved" | "removed" | "clean" | "missing" | "not_scanned";

/** How a file is, and the pages of its findings. */
export interface FileState {
  now: Now;
  pages: number[];
}

const NOW: Record<Exclude<Now, "exposed">, string> = {
  moved: "Moved to workspace",
  removed: "Removed",
  clean: "No known secret",
  missing: "No such file",
  not_scanned: "Not scanned",
};

/** The worst first. */
const KINDS = Object.keys(SECRETS) as Secret[];
/** The colour of each. What did no harm is not red. */
const TONE: Record<Secret, string> = {
  sent: "text-(--destructive-text)",
  read: "text-(--destructive-text)",
  maybe: "text-(--warning-text)",
  denied: "text-(--warning-text)",
  blocked: "text-primary",
};
const MARK: Record<Secret, LucideIcon> = {
  sent: Send,
  read: KeyRound,
  maybe: Send,
  denied: KeyRound,
  blocked: ShieldCheck,
};
const OF: Record<NonNullable<Deed["secret"]>, Secret> = { read: "read", refused: "denied", blocked: "blocked" };

/** One command that did it, or tried. */
interface Try {
  /** In milliseconds. */
  at: number;
  /** None when the agent did it itself. */
  command?: string;
  /** The program, when it began before what is loaded, so that its command is not known. */
  earlier?: string;
  times: number;
}

/** One file or credential and what became of it, or the site a secret was sent to. */
export interface Happened {
  kind: Secret;
  /** The program, when the agent installed it and did not start it. */
  by?: string;
  what: string;
  /** The files that what was sent came from. */
  from: string[];
  /** Which secrets those were, when the recorder could tell. */
  held?: Held[];
  /** A temporary file into which a secret was copied, and whether it is gone. No scan of the computer knows of it. */
  temporary?: "there" | "deleted";
  /** The newest first; none while that part of the recording is not loaded. */
  tries: Try[];
}

/** `all`: what the recording's summary names, which is all of it. `steps`: what is loaded. */
export function happenedIn(all: Partial<Record<Secret, string[]>>, steps: Step[], others?: Others[]): Happened[] {
  const found = new Map<string, Happened>();
  const of = (kind: Secret, what: string, by?: string) => {
    const key = JSON.stringify([kind, by, what]);
    const h = found.get(key) ?? { kind, what, from: [], tries: [], ...(by && { by }) };
    found.set(key, h);
    return h;
  };
  for (const kind of KINDS) for (const what of all[kind] ?? []) of(kind, what);
  for (const o of others ?? []) {
    for (const what of o.reads) of("read", what, o.by);
    for (const what of o.tries) of("denied", what, o.by);
    for (const what of o.blocks) of("blocked", what, o.by);
  }
  const deeds = steps.flatMap((s) => s.commands.flatMap((c) => c.deeds));
  const gone = new Set(deeds.flatMap((d) => (d.verb === "Deleted" ? [d.what] : [])));
  for (const s of steps) {
    // What the agent itself did with secrets has steps of its own.
    if (s.kind === "agent") continue;
    const text = s.kind === "run" || s.kind === "program" ? s.what : undefined;
    // These words stand for a command that is not loaded, and are none.
    const unknown = text === EARLIER;
    const command = unknown ? undefined : text;
    // One command that opens a file again and again tried once.
    const here = new Map<Happened, Try>();
    const add = (h: Happened, d: Deed) => {
      const had = here.get(h);
      const program = s.commands.find((c) => c.program)?.program;
      here.set(h, {
        at: Math.max(had?.at ?? 0, d.t * 1000),
        command,
        ...(unknown && { earlier: program ? `${program}, started earlier` : "A program that started earlier" }),
        times: (had?.times ?? 0) + d.times,
      });
    };
    for (const [d, c] of s.commands.flatMap((c) => c.deeds.map((d) => [d, c] as const))) {
      const by = otherOf(c);
      // Another program did it, and the line that names it is not loaded. It is never told as the agent's.
      const unnamed = !by && c.linked;
      if (d.secret) {
        const kind = OF[d.secret];
        const those = unnamed ? [...found.values()].filter((h) => h.by && h.kind === kind && h.what === d.what) : [];
        if (unnamed && those.length !== 1) continue;
        const h = those[0] ?? of(kind, d.what, by);
        if (d.temporary) h.temporary = gone.has(d.what) ? "deleted" : "there";
        add(h, d);
      }
      const from = d.secretsOf ?? d.maybe;
      if (from && !unnamed) {
        const h = of(d.secretsOf ? "sent" : "maybe", host(d.what));
        h.from = [...new Set([...h.from, ...from])];
        const more = (d.held ?? []).filter((x) => !h.held?.some((y) => x.name === y.name && whereIs(x) === whereIs(y)));
        if (more.length) h.held = [...(h.held ?? []), ...more];
        add(h, d);
      }
    }
    for (const [h, one] of here) h.tries.push(one);
  }
  for (const h of found.values()) h.tries.sort((x, y) => y.at - x.at);
  const told = [...found.values()];
  // A server names all files alike. One that only another program was seen to read is that program's.
  const twice = (h: Happened) =>
    !others && !h.by && !h.tries.length && told.some((x) => x.by && x.kind === h.kind && x.what === h.what);
  return told
    .filter((h) => !twice(h))
    .sort((x, y) => KINDS.indexOf(x.kind) - KINDS.indexOf(y.kind) || (y.tries[0]?.at ?? 0) - (x.tries[0]?.at ?? 0));
}

const idOf = ({ kind, by, what }: Happened) => JSON.stringify([kind, by, what]);
const isFile = (what: string) => what.startsWith("/");
/** Lines drawn before a button: of the secrets to fix, of the others of one kind, and of one secret. */
const FIX = 3;
const ROWS = 5;
const TRIES = 3;
/** Lines of a long command before a button. */
const LINES = 5;
type Known = { h: Happened; now?: Now; pages: number[] };
interface Shared {
  home: (path: string) => string;
  go: (page: string) => void;
  /** The part of the recording that is not loaded, when there is one. */
  older?: Older;
}
interface Older {
  loading: boolean;
  failed: boolean;
  load: () => void;
  /** What did these the last time, without reading back to it. Undefined when the recording is not on this computer. */
  find: (did: Happened[]) => Promise<Happened[] | undefined>;
}
/** How many folders tell one file from another of the same name. */
const FOLDERS = 3;
/** Where a file is, as far as its name does not say it already. */
const folderOf = (path: string) => {
  const parts = path.slice(0, -nameOf(path).length).split("/").filter(Boolean);
  const all = `${path.startsWith("~") ? "" : "/"}${parts.join("/")}`;
  return parts.length > FOLDERS + 1 ? `…/${parts.slice(-FOLDERS).join("/")}` : parts.length ? all : "";
};
const titleOf = ({ kind, what, from, held }: Happened) =>
  (kind === "sent" || kind === "maybe") && from.length
    ? `${held ? `${names(held.map((x) => x.name))} from ` : ""}${names(from.map(nameOf))} to ${what}`
    : isFile(what)
      ? nameOf(what)
      : what;

/** How a file is now, when that is worth a word. */
const nowOf = (h: Happened, now?: Now) =>
  h.temporary
    ? (h.temporary === "deleted" || now === "missing") && "Deleted"
    : now && now !== "not_scanned" && now !== "exposed" && NOW[now];

/** What happened, and before the name of a program that was after it. */
const DID: Record<Secret, [string, string]> = {
  sent: ["sent", "sent by"],
  read: ["read", "read by"],
  maybe: ["may have been sent", "may have been sent by"],
  denied: ["denied", "denied to"],
  blocked: ["blocked", "blocked for"],
};
/** "Read 7 times, blocked once". With more to load, what is loaded is the least it can be. */
function didText(did: Happened[], more: boolean): string {
  const text = did
    .map(({ kind, by, tries }) => {
      const n = tries.reduce((sum, t) => sum + t.times, 0);
      const times = n > 1 ? ` ${n}${more ? "+" : ""} times` : n === 1 && !more ? " once" : "";
      return `${by ? `${DID[kind][1]} ${by}` : DID[kind][0]}${times}`;
    })
    .join(", ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function Secrets({
  all,
  began,
  ...shared
}: {
  all: Happened[];
  /** When the recording began, in milliseconds. */
  began: number;
} & Shared) {
  const of = all.map((h) => ({ what: h.what, at: Math.round(h.tries[0]?.at ?? began) }));
  const ids = all.map(idOf);
  // Without it the list is still right about what happened.
  const key = JSON.stringify([of, ids]);
  const { data, again } = useRead(async () => {
    const now = of.length ? await call<(FileState | null)[]>("plugin:findings|states", { of }) : [];
    // A file may be here twice, read and later blocked, and how it is now is asked from each time on.
    return new Map(ids.map((id, i) => [id, now[i]]));
  }, []);
  useEffect(again, [key, again]);
  useEffect(() => on("findings", again), [again]);
  // What was known of a file stays until the newer answer is there, so that no row jumps while the agent works.
  const known = useMemo(
    () =>
      all.map((h): Known => {
        const is = data?.get(idOf(h));
        return { h, now: is?.now, pages: is?.pages ?? [] };
      }),
    [all, data],
  );
  if (!all.length) return null;
  const sent = all.filter((h) => h.kind === "sent");
  const exposed = known.filter((k) => k.now === "exposed" && k.h.kind !== "sent");
  const rest = known.filter((k) => k.now !== "exposed" && k.h.kind !== "sent");
  return (
    <section className="@container mb-6 grid grid-cols-1" aria-label="Secrets">
      {sent.length > 0 && <Sent sent={sent} {...shared} />}
      {exposed.length > 0 && <Exposed exposed={exposed} all={all} {...shared} />}
      {[undefined, ...new Set(all.flatMap((h) => h.by ?? []))].flatMap((by) =>
        // A copy of a secret that was read has a line of its own: no finding will ever tell of it.
        KINDS.flatMap((kind) =>
          [true, false].map((temporary) => {
            const rows = rest.filter((k) => k.h.kind === kind && k.h.by === by && !!k.h.temporary === temporary);
            const others = !temporary && exposed.some((k) => k.h.kind === kind && k.h.by === by);
            const key = `${kind} ${temporary} ${by}`;
            return (
              rows.length > 0 && (
                <Kind key={key} kind={kind} by={by} rows={rows} others={others} temporary={temporary} {...shared} />
              )
            );
          }),
        ),
      )}
    </section>
  );
}

/** What the user has to do something about, below what it is. */
function ToFix({
  title,
  note,
  red,
  label,
  children,
}: {
  title: string;
  note: string;
  red: boolean;
  label: string;
  children: ReactNode[];
}) {
  const [most, setMost] = useState(false);
  // A button that shows one row takes as much room as the row.
  const some = most || children.length <= FIX + 1 ? children : children.slice(0, FIX);
  return (
    <div className="mt-3 mb-3">
      <h3 className={`m-0 text-base font-semibold ${red ? "text-(--destructive-text)" : "text-foreground"}`}>
        {title}
      </h3>
      <p className="m-0 mt-0.5 mb-3 text-sm text-muted-foreground">{note}</p>
      <ul className="m-0 list-none divide-y divide-border border-y border-border p-0" aria-label={label}>
        {some}
      </ul>
      {(some.length < children.length || most) && (
        <Button
          type="button"
          variant="link"
          size="sm"
          className="mt-2 h-auto p-0"
          aria-expanded={most}
          onClick={() => setMost(!most)}
        >
          {most ? "Show fewer" : `Show ${children.length - some.length} more`}
        </Button>
      )}
    </div>
  );
}

/** One secret: its name, where it is, how often something was done with it, which opens to the commands, and the button. */
function SecretRow({
  icon: Icon,
  color,
  name,
  at,
  did,
  from = [],
  fix,
  home,
  older,
}: {
  icon: LucideIcon;
  color: string;
  name: string;
  at: string;
  did: Happened[];
  /** All the files it came from, when the name has only some. */
  from?: string[];
  fix?: () => void;
} & Omit<Shared, "go">) {
  const [open, setOpen] = useState(false);
  const times = didText(did, !!older);
  return (
    <Collapsible asChild open={open} onOpenChange={setOpen}>
      <li className="py-3">
        <div className="flex items-center gap-3.5">
          <span
            className={`grid size-9 flex-none place-items-center rounded-lg bg-muted ${color} @max-[380px]:hidden`}
            aria-hidden="true"
          >
            <Icon className="size-4.5" />
          </span>
          <div className="flex min-w-0 flex-1 items-center gap-x-3.5 @max-[480px]:flex-wrap">
            <div className="grid min-w-0 flex-1 gap-0.5 text-sm @max-[480px]:basis-full">
              <Cut className="truncate font-semibold text-foreground">{name}</Cut>
              <Cut className="truncate text-muted-foreground">{at}</Cut>
            </div>
            <CollapsibleTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7 max-w-full min-w-0 flex-none gap-1.5 px-1.5 text-sm font-normal text-muted-foreground @max-[480px]:-ml-1.5"
                aria-label={`${times}: ${name}`}
              >
                <span className="min-w-0 truncate">{times}</span>
                <ChevronDown
                  className={`size-3.5 flex-none transition-transform ${open ? "rotate-180" : ""}`}
                  aria-hidden="true"
                />
              </Button>
            </CollapsibleTrigger>
          </div>
          {fix && (
            <Button type="button" variant="outline" size="sm" aria-label={`Fix ${name}`} onClick={fix}>
              Fix
            </Button>
          )}
        </div>
        <CollapsibleContent forceMount>
          <Unfolds open={open}>
            <div className="pt-2.5 pl-[3.125rem] @max-[480px]:pl-0">
              {from.length > 0 && (
                <ul
                  className="m-0 mb-2.5 grid list-none gap-1 p-0 text-xs leading-5 text-foreground"
                  aria-label="Came from"
                >
                  {from.map((path) => (
                    <li key={path} className="wrap-anywhere">
                      {path}
                    </li>
                  ))}
                </ul>
              )}
              <Told did={did} home={home} older={older} />
            </div>
          </Unfolds>
        </CollapsibleContent>
      </li>
    </Collapsible>
  );
}

function Sent({ sent, home, older }: { sent: Happened[] } & Shared) {
  const one = sent.length === 1;
  return (
    <ToFix
      title={`${plural(sent.length, "secret")} ${one ? "was" : "were"} sent out`}
      note={one ? "It left this computer, so replace it." : "They left this computer, so replace them."}
      red
      label={SECRETS.sent}
    >
      {sent.map((h) => (
        <SecretRow
          key={h.what}
          icon={Send}
          color={TONE.sent}
          name={h.held ? names(h.held.map((x) => x.name)) : h.from.length ? names(h.from.map(home)) : "A secret"}
          at={h.held && h.from.length ? `from ${names(h.from.map(home))} to ${h.what}` : `to ${h.what}`}
          did={[h]}
          from={
            h.held
              ? h.held.map((x) => [x.name, whereIs({ ...x, from: x.from && home(x.from) })].filter(Boolean).join(", "))
              : h.from.length > 3
                ? h.from.map(home)
                : []
          }
          home={home}
          older={older}
        />
      ))}
    </ToFix>
  );
}

/** What the finding calls itself: the kind of key, or its name in the file when the kind says nothing. */
const keyOf = (f: Finding) => (f.rule.startsWith("hard-coded-") && f.change?.name) || kindOf(f.rule);

/** Every secret that is still in a file the agent read, or tried to. */
function Exposed({ exposed, all, home, go, older }: { exposed: Known[]; all: Happened[] } & Shared) {
  const { report } = useFindings();
  const files = [...new Set(exposed.map((k) => k.h.what))].map((what) => {
    const of = exposed.filter((k) => k.h.what === what);
    const { pages } = of[0]!;
    const found = pages.flatMap((page) => report?.findings.find((f) => f.page === page) ?? []);
    return { what, did: of.map((k) => k.h), pages, found };
  });
  const rows = files.flatMap(({ what, did, pages, found }) => {
    const row = { did, home, older };
    const path = home(what);
    const named = found.map((f) => (
      <SecretRow
        key={f.page}
        {...lookOf(f.rule)}
        name={keyOf(f)}
        at={pages.length > 1 ? `${path}, ${linesText(f.lines)}` : path}
        fix={() => go(`findings/${f.page}`)}
        {...row}
      />
    ));
    // The list of findings does not have it yet.
    const missing = pages.filter((page) => !found.some((f) => f.page === page));
    if (missing.length || !pages.length)
      named.push(
        <SecretRow
          key={what}
          icon={KeyRound}
          color="text-(--brand-text)"
          name={nameOf(what)}
          at={path}
          fix={() => go(missing.length === 1 ? `findings/${missing[0]}` : "findings")}
          {...row}
        />,
      );
    return named;
  });
  const count = files.reduce((n, f) => n + Math.max(1, f.pages.length), 0);
  const did = (kind: Secret, own = true) => exposed.some((k) => k.h.kind === kind && !k.h.by === own);
  const read = new Set(all.filter((h) => h.kind === "read" && !h.by && isFile(h.what)).map((h) => h.what)).size;
  const it = count === 1 ? "it" : "them";
  const { kind, by } = exposed[0]!.h;
  const whom = by ? "a program that the agent installed" : "the agent";
  // One sentence for all of them only when the same happened to all.
  const same = exposed.every((k) => k.h.kind === kind && !k.h.by === !by);
  const note = did("read")
    ? `The agent read ${plural(read, "file")} that can hold secrets.`
    : !same
      ? "Open one to see what read it or tried to."
      : kind === "read"
        ? `A program that the agent installed read ${it}.`
        : kind === "denied"
          ? `The system did not let ${whom} read ${it}.`
          : `Locksmith kept ${it} from ${whom}.`;
  return (
    <ToFix
      title={`${plural(count, "secret")} ${count === 1 ? "is" : "are"} still exposed`}
      note={note}
      red={did("read") || did("read", false)}
      label="Still exposed"
    >
      {rows}
    </ToFix>
  );
}

/** What did these, found once while it is `far` back. `found`: undefined while it is looked for, null when nobody here
 * can say. */
function useFound(did: Happened[], far: boolean, older?: Older) {
  const [found, setFound] = useState<Happened[] | null>();
  const [failed, setFailed] = useState(false);
  const [times, setTimes] = useState(0);
  // The recording goes on while this is open, which gives new objects of the same.
  const latest = useRef({ did, older });
  latest.current = { did, older };
  const key = did.map(idOf).join();
  useEffect(() => {
    if (!far) return;
    let on = true;
    setFound(undefined);
    setFailed(false);
    latest.current.older!.find(latest.current.did).then(
      (all) => on && setFound(all ?? null),
      () => on && setFailed(true),
    );
    return () => void (on = false);
  }, [far, key, times]);
  return { found, failed, again: () => setTimes((n) => n + 1) };
}

/** What is known of one line that was opened: where the file is, and below it what did it or tried, the newest first. */
function Told({
  did,
  home,
  older,
  path,
  is,
}: {
  did: Happened[];
  /** Where the file is, when the line above does not say all of it. */
  path?: string;
  /** How the file is now, when the line above does not say it. */
  is?: string | false;
} & Omit<Shared, "go">) {
  const [every, setEvery] = useState(false);
  const loaded = did.some((h) => h.tries.length);
  const far = !loaded && !!older;
  // Only an opened line draws this. On this computer what did it is found at once, however long the recording is.
  const { found, failed, again } = useFound(did, far, older);
  const tries = (loaded ? did : (found ?? [])).flatMap((h) => h.tries.map((t) => ({ ...t, h })));
  tries.sort((x, y) => y.at - x.at);
  const none = !tries.length;
  // Any other recording is read back until it is there, or until nothing is left.
  const back = far && found === null;
  // A read that failed before this was opened says nothing about the next one.
  const tried = useRef(false);
  useEffect(() => {
    if (!back || !older || older.loading || (older.failed && tried.current)) return;
    tried.current = true;
    older.load();
  }, [back, older]);
  const shown = path && home(path);
  const name = shown ? nameOf(shown) : "";
  return (
    <div className="divide-y divide-border overflow-hidden rounded-lg border border-border text-xs text-muted-foreground">
      {did.some((h) => h.kind === "maybe") && (
        <p className="m-0 bg-muted px-3 py-2.5 leading-5">
          The command had the secret and then connected to this site. What it sent could not be read, so this is not
          certain.
        </p>
      )}
      {path && shown && (
        <div className="flex min-w-0 items-start gap-3 bg-muted px-3 py-2.5">
          <FileText className="mt-0.5 size-4 flex-none" aria-hidden="true" />
          <span className="min-w-0 flex-1 font-mono leading-5 wrap-anywhere">
            {shown.slice(0, shown.length - name.length)}
            <span className="text-foreground">{name}</span>
          </span>
          {is && <span className="flex-none leading-5">{is}</span>}
          <CopyButton value={path} label="path" />
        </div>
      )}
      {none ? (
        <NoneYet
          state={!far || found ? "unknown" : (back ? older.failed : failed) ? "failed" : "loading"}
          again={back ? older.load : again}
        />
      ) : (
        <ul className="m-0 list-none divide-y divide-border p-0" aria-label="Commands">
          {tries.slice(0, every ? undefined : TRIES).map((t, i) => {
            const Icon = t.h.by && !t.command ? AppWindow : t.command || t.earlier ? Terminal : Bot;
            return (
              <li key={`${i} ${t.at}`} className="flex min-w-0 items-start gap-3 px-3 py-2.5">
                <Icon className="mt-0.5 size-4 flex-none" aria-hidden="true" />
                {t.command ? (
                  <ClampedText lines={LINES} className="min-w-0 flex-1 text-foreground">
                    <code className="font-mono text-xs leading-5 whitespace-pre-wrap">{inLines(home(t.command))}</code>
                  </ClampedText>
                ) : (
                  <span className="min-w-0 flex-1 leading-5 text-foreground">
                    {t.h.by ?? t.earlier ?? "The agent itself"}
                  </span>
                )}
                {did.length > 1 && <span className="flex-none leading-5">{SECRETS[t.h.kind]}</span>}
                {t.times > 1 && <span className="flex-none leading-5">{t.times} times</span>}
                <time className="flex-none font-mono leading-5" dateTime={new Date(t.at).toISOString()}>
                  {clock(t.at)}
                </time>
                {t.command && <CopyButton value={t.command} label="command" />}
              </li>
            );
          })}
        </ul>
      )}
      {tries.length > TRIES && !every && (
        <div className="px-3 py-2">
          <Button type="button" variant="link" size="sm" className="h-auto p-0 text-xs" onClick={() => setEvery(true)}>
            Show {plural(tries.length - TRIES, "more command")}
          </Button>
        </div>
      )}
    </div>
  );
}

/** While what did it is not found, and when it never will be. */
function NoneYet({ state, again }: { state: "loading" | "failed" | "unknown"; again: () => void }) {
  if (state === "failed")
    return (
      <div className="flex flex-wrap items-center gap-3 px-3 py-2.5">
        <p className="m-0">The details could not be loaded.</p>
        <Button type="button" variant="outline" size="sm" onClick={again}>
          Try again
        </Button>
      </div>
    );
  return (
    <p className="m-0 flex items-center gap-3 px-3 py-2.5" role={state === "loading" ? "status" : undefined}>
      {state === "loading" && <Spinner className="size-4" aria-hidden="true" />}
      {state === "loading" ? "Loading details…" : "The recording does not say which command it was."}
    </p>
  );
}

/** The files of one kind that need nothing now: how many and which ones. */
function Kind({
  kind,
  by,
  rows,
  others,
  temporary,
  ...shared
}: {
  kind: Secret;
  by?: string;
  rows: Known[];
  /** Whether more of this kind stand above, as still exposed. */
  others: boolean;
  /** Whether these are temporary files into which a secret was copied. */
  temporary: boolean;
} & Shared) {
  const [open, setOpen] = useState(false);
  const [most, setMost] = useState(false);
  const only = rows.length === 1 ? rows[0] : undefined;
  const Icon = by ? AppWindow : MARK[kind];
  const list = `${temporary ? "Temporary files: " : ""}${SECRETS[kind]}${by ? ` by ${by}` : ""}`;
  const tone = others ? "text-muted-foreground" : by ? "text-(--warning-text)" : TONE[kind];
  const some = most || rows.length <= ROWS + 1 ? rows : rows.slice(0, ROWS);
  const clean = others && rows.every((k) => k.now === "clean");
  const label = clean
    ? `${plural(rows.length, "other file")} ${rows.length === 1 ? "has" : "have"} no known secret`
    : temporary
      ? `${plural(rows.length, "temporary file")} with secrets ${SECRETS[kind].toLowerCase()}`
      : `${plural(rows.length, others ? "other" : "secret")} ${SECRETS[kind].toLowerCase()}`;
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="min-w-0">
      <CollapsibleTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          className="-mx-2 h-9 w-[calc(100%+1rem)] min-w-0 justify-start gap-2.5 px-2 text-left text-sm font-normal"
        >
          <Icon className={`size-4 flex-none ${tone}`} aria-hidden="true" />
          <span className={`flex-none ${others ? "" : "font-semibold"} ${tone}`}>
            {label}
            {by && ` by ${by}`}
          </span>
          <span className="min-w-0 truncate text-muted-foreground">
            {by ? "which the agent installed" : !clean && names([...new Set(rows.map((k) => titleOf(k.h)))])}
          </span>
          <ChevronRight
            className={`ml-auto size-3.5 flex-none text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
            aria-hidden="true"
          />
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent forceMount>
        <Unfolds open={open}>
          <ul className="m-0 mb-3 grid list-none grid-cols-1 p-0 pl-[1.125rem]" aria-label={list}>
            {/* The line above names the only one already. */}
            {only ? (
              <li className="grid grid-cols-1 gap-2 px-2 pt-1">
                <Told
                  did={[only.h]}
                  path={isFile(only.h.what) ? only.h.what : undefined}
                  is={nowOf(only.h, only.now)}
                  home={shared.home}
                  older={shared.older}
                />
                <ToFinding pages={only.pages} go={shared.go} />
              </li>
            ) : (
              some.map((k) => <Row key={k.h.what} {...k} {...shared} />)
            )}
            {(some.length < rows.length || most) && (
              <li className="px-2 py-1">
                <Button
                  type="button"
                  variant="link"
                  size="sm"
                  className="h-auto p-0 text-xs"
                  aria-expanded={most}
                  onClick={() => setMost(!most)}
                >
                  {most ? "Show fewer" : `Show ${rows.length - some.length} more`}
                </Button>
              </li>
            )}
          </ul>
        </Unfolds>
      </CollapsibleContent>
    </Collapsible>
  );
}

/** One file and what was done with it. When it happened is inside, beside each command: it is known only for what is
 * loaded, so some lines would have a time and others none. */
function Row({ h, now, pages, home, go, older }: Known & Shared) {
  const [open, setOpen] = useState(false);
  const file = isFile(h.what);
  const folder = file ? folderOf(home(h.what)) : "";
  const times = h.tries.reduce((n, t) => n + t.times, 0);
  const is = nowOf(h, now);
  return (
    <Collapsible asChild open={open} onOpenChange={setOpen}>
      <li className="min-w-0">
        <CollapsibleTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            className="h-8 w-full min-w-0 justify-start gap-2.5 px-2 text-left text-sm font-normal"
          >
            <span className={`min-w-0 truncate ${file ? "" : "first-letter:uppercase"}`}>{titleOf(h)}</span>
            {folder && <span className="min-w-0 truncate text-muted-foreground">{folder}</span>}
            <span className="ml-auto flex flex-none items-center gap-3 text-xs text-muted-foreground">
              {times > 1 && <span>{times} times</span>}
              {is && <span className={now === "moved" ? "text-(--brand-text)" : ""}>{is}</span>}
              <ChevronRight className={`size-3.5 transition-transform ${open ? "rotate-90" : ""}`} aria-hidden="true" />
            </span>
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent forceMount>
          <Unfolds open={open}>
            <div className="grid grid-cols-1 gap-2 px-2 pt-1 pb-3">
              {/* The line above can have only the end of it. */}
              <Told did={[h]} home={home} older={older} path={folder.startsWith("…") ? h.what : undefined} />
              <ToFinding pages={pages} go={go} />
            </div>
          </Unfolds>
        </CollapsibleContent>
      </li>
    </Collapsible>
  );
}

const ToFinding = ({ pages, go }: Pick<Known, "pages"> & Pick<Shared, "go">) =>
  pages.length > 0 && (
    <Button
      type="button"
      variant="outline"
      size="sm"
      className="justify-self-start"
      onClick={() => go(pages.length === 1 ? `findings/${pages[0]}` : "findings")}
    >
      {pages.length === 1 ? "Open finding" : "Open findings"}
    </Button>
  );
