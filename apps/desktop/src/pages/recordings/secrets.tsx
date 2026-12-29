// What happened with secrets in a recording, above everything else: one line for each kind with its count, the worst first,
// and the rest on a click. The recording says only how a file was then, so each also says how it is now.
import { useEffect, useMemo, useState } from "react";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { ChevronRight, KeyRound, Send, ShieldCheck, type LucideIcon } from "lucide-react";
import { call, on } from "../../lib/bridge";
import { clock } from "../../lib/clock";
import { useRead } from "../../lib/read";
import { Unfolds } from "./moving";
import { names, plural } from "./recordings-moments";
import type { Deed } from "./recordings-model";
import { SECRETS, nameOf, type Secret } from "./recordings-state";
import { host, type Step } from "./recordings-steps";

/** How a file is now, as `findings|states` says it (`src-tauri/src/findings/blocks.rs`). */
export type Now = "exposed" | "moved" | "removed" | "clean" | "missing" | "not_scanned";

const NOW: Record<Now, string> = {
  exposed: "Still exposed",
  moved: "Moved to workspace",
  removed: "Removed",
  clean: "No known secret",
  missing: "No such file",
  not_scanned: "Not scanned",
};

/** The worst first. */
const KINDS = Object.keys(SECRETS) as Secret[];
/** The colour of each. What did no harm is not red. */
export const TONE: Record<Secret, string> = {
  sent: "text-(--destructive-text)",
  read: "text-(--destructive-text)",
  denied: "text-(--warning-text)",
  blocked: "text-primary",
};
export const MARK: Record<Secret, LucideIcon> = { sent: Send, read: KeyRound, denied: KeyRound, blocked: ShieldCheck };
const OF: Record<NonNullable<Deed["secret"]>, Secret> = { read: "read", refused: "denied", blocked: "blocked" };

/** One command that did it, or tried. */
interface Try {
  /** In milliseconds. */
  at: number;
  /** None when the agent did it itself. */
  command?: string;
  times: number;
}

/** One file or credential and what became of it, or the site a secret was sent to. */
export interface Happened {
  kind: Secret;
  what: string;
  /** The files that what was sent came from. */
  from: string[];
  /** The newest first; none while that part of the recording is not loaded. */
  tries: Try[];
}

/** `all`: what the recording's summary names, which is all of it. `steps`: what is loaded. */
export function happenedIn(all: Partial<Record<Secret, string[]>>, steps: Step[]): Happened[] {
  const found = new Map<string, Happened>();
  const of = (kind: Secret, what: string) => {
    const key = `${kind} ${what}`;
    const h = found.get(key) ?? { kind, what, from: [], tries: [] };
    found.set(key, h);
    return h;
  };
  for (const kind of KINDS) for (const what of all[kind] ?? []) of(kind, what);
  for (const s of steps) {
    // What the agent itself did with secrets has steps of its own.
    if (s.kind === "agent") continue;
    const command = s.kind === "run" || s.kind === "program" ? s.what : undefined;
    // One command that opens a file again and again tried once.
    const here = new Map<Happened, Try>();
    const add = (h: Happened, d: Deed) => {
      const had = here.get(h);
      here.set(h, { at: Math.max(had?.at ?? 0, d.t * 1000), command, times: (had?.times ?? 0) + d.times });
    };
    for (const d of s.commands.flatMap((c) => c.deeds)) {
      if (d.secret) add(of(OF[d.secret], d.what), d);
      if (d.secretsOf) {
        const h = of("sent", host(d.what));
        h.from = [...new Set([...h.from, ...d.secretsOf])];
        add(h, d);
      }
    }
    for (const [h, one] of here) h.tries.push(one);
  }
  for (const h of found.values()) h.tries.sort((x, y) => y.at - x.at);
  return [...found.values()].sort(
    (x, y) => KINDS.indexOf(x.kind) - KINDS.indexOf(y.kind) || (y.tries[0]?.at ?? 0) - (x.tries[0]?.at ?? 0),
  );
}

const isFile = (what: string) => what.startsWith("/");
/** Lines drawn before a button, of one kind and of one secret. */
const ROWS = 5;
const TRIES = 3;
type Known = { h: Happened; now?: Now };
interface Shared {
  home: (path: string) => string;
  go: (page: string) => void;
  /** Loads more of the recording, when there is more. */
  older?: () => void;
}
const titleOf = ({ kind, what, from }: Happened) =>
  kind === "sent" && from.length ? `${names(from.map(nameOf))} to ${what}` : isFile(what) ? nameOf(what) : what;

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
  // Without it the list is still right about what happened.
  const key = JSON.stringify(of);
  const { data, again } = useRead(
    async () => ({ key, now: of.length ? await call<(Now | null)[]>("plugin:findings|states", { of }) : [] }),
    [],
  );
  useEffect(again, [key, again]);
  useEffect(() => on("findings", again), [again]);
  const known = useMemo(() => {
    const now = data?.key === key ? data.now : undefined;
    return all.map((h, i): Known => ({ h, now: now?.[i] ?? undefined }));
  }, [all, data, key]);
  if (!all.length) return null;
  return (
    <section className="@container mb-5 grid grid-cols-1 gap-0.5" aria-label="Secrets">
      {KINDS.map((kind) => {
        // What is still exposed comes first.
        const rows = known
          .filter((k) => k.h.kind === kind)
          .sort((x, y) => Number(y.now === "exposed") - Number(x.now === "exposed"));
        return rows.length > 0 && <Kind key={kind} kind={kind} rows={rows} {...shared} />;
      })}
    </section>
  );
}

/** One kind: how many, which ones, and how many of them are still exposed. */
function Kind({ kind, rows, ...shared }: { kind: Secret; rows: Known[] } & Shared) {
  const [open, setOpen] = useState(false);
  const [most, setMost] = useState(false);
  const Icon = MARK[kind];
  const exposed = rows.filter((k) => k.now === "exposed").length;
  // A button that shows one line takes as much room as the line.
  const some = most || rows.length <= ROWS + 1 ? rows : rows.slice(0, ROWS);
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="min-w-0">
      <CollapsibleTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          className="-mx-2 h-8 w-[calc(100%+1rem)] min-w-0 justify-start gap-2 px-2 text-left text-sm font-normal"
        >
          <Icon className={`size-4 flex-none ${TONE[kind]}`} aria-hidden="true" />
          <span className={`flex-none font-semibold ${TONE[kind]}`}>
            {plural(rows.length, "secret")} {SECRETS[kind].toLowerCase()}
          </span>
          <span className="min-w-0 truncate text-muted-foreground">{names(rows.map((k) => titleOf(k.h)))}</span>
          {exposed > 0 && (
            <span className="ml-auto flex-none pl-2 text-xs text-(--destructive-text) @max-[440px]:hidden">
              {rows.length > 1 ? `${exposed} still exposed` : "Still exposed"}
            </span>
          )}
          <ChevronRight
            className={`size-3.5 flex-none text-muted-foreground transition-transform ${exposed > 0 ? "@max-[440px]:ml-auto" : "ml-auto"} ${open ? "rotate-90" : ""}`}
            aria-hidden="true"
          />
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent forceMount>
        <Unfolds open={open}>
          <ul
            className="m-0 mt-0.5 mb-2 ml-2 grid list-none grid-cols-1 border-l border-border p-0 pl-3"
            aria-label={SECRETS[kind]}
          >
            {some.map(({ h, now }) => (
              <Row key={h.what} h={h} now={now} alone={rows.length === 1} {...shared} />
            ))}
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

/** One secret and what was done with it. The only one of its kind is open with it. When it happened is inside, beside each
 * command: it is known only for what is loaded, so some lines would have a time and others none. */
function Row({ h, now, alone, home, go, older }: Known & { alone: boolean } & Shared) {
  const [open, setOpen] = useState(alone);
  const [every, setEvery] = useState(false);
  const { kind, what, from, tries } = h;
  const file = isFile(what);
  const times = tries.reduce((n, t) => n + t.times, 0);
  return (
    <Collapsible asChild open={open} onOpenChange={setOpen}>
      <li className="min-w-0">
        <CollapsibleTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            className="h-8 w-full min-w-0 justify-start gap-2.5 px-2 text-left text-sm font-normal"
          >
            <span className={`min-w-0 truncate font-medium ${file || kind === "sent" ? "" : "first-letter:uppercase"}`}>
              {titleOf(h)}
            </span>
            {times > 1 && <span className="flex-none text-xs text-muted-foreground">{times} times</span>}
            <span className="ml-auto flex flex-none items-center gap-2.5">
              {now && now !== "not_scanned" && (
                <Badge variant={now === "exposed" ? "destructive" : "secondary"}>{NOW[now]}</Badge>
              )}
              <ChevronRight
                className={`size-3.5 text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
                aria-hidden="true"
              />
            </span>
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent forceMount>
          <Unfolds open={open}>
            <div className="grid grid-cols-1 gap-2 px-2 pt-1 pb-3 text-xs text-muted-foreground">
              {(file ? [what] : from).map((path) => (
                <p key={path} className="m-0 font-mono wrap-anywhere">
                  {home(path)}
                </p>
              ))}
              {kind === "sent" && <p className="m-0">It left this computer, so replace it.</p>}
              {tries.length > 0 ? (
                <ul className="m-0 grid list-none grid-cols-1 gap-1.5 p-0" aria-label="Commands">
                  {tries.slice(0, every ? undefined : TRIES).map((t, i) => (
                    <li key={`${i} ${t.at}`} className="flex min-w-0 items-start gap-3">
                      <ClampedText lines={2} className="min-w-0 flex-1 text-foreground">
                        {t.command ? (
                          <code className="font-mono whitespace-pre-wrap">{home(t.command)}</code>
                        ) : (
                          "The agent itself"
                        )}
                      </ClampedText>
                      {t.times > 1 && <span className="flex-none">{t.times} times</span>}
                      <time className="flex-none font-mono" dateTime={new Date(t.at).toISOString()}>
                        {clock(t.at)}
                      </time>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="m-0">
                  {older
                    ? "It happened further back, which is not loaded yet."
                    : "The recording does not say which command it was."}
                </p>
              )}
              <div className="flex flex-wrap items-center gap-3 empty:hidden">
                {tries.length > TRIES && !every && (
                  <Button
                    type="button"
                    variant="link"
                    size="sm"
                    className="h-auto p-0 text-xs"
                    onClick={() => setEvery(true)}
                  >
                    Show {plural(tries.length - TRIES, "more command", "more commands")}
                  </Button>
                )}
                {tries.length === 0 && older && (
                  <Button type="button" variant="outline" size="sm" onClick={older}>
                    Load older actions
                  </Button>
                )}
                {now === "exposed" && (
                  <Button type="button" variant="outline" size="sm" onClick={() => go("findings")}>
                    Open findings
                  </Button>
                )}
              </div>
            </div>
          </Unfolds>
        </CollapsibleContent>
      </li>
    </Collapsible>
  );
}
