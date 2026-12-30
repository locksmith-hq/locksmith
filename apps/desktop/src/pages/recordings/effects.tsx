// What one step led to, as a small table: what happened stands first with its own icon and colour, then the file or site.
import { useState } from "react";
import {
  CircleAlert,
  FileMinus2,
  FilePen,
  FilePlus2,
  FileText,
  Globe,
  KeyRound,
  ShieldCheck,
  Terminal,
  type LucideIcon,
} from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Cut } from "./cut";
import { nameOf, plural } from "./recordings-moments";
import { BRIEF, STARTUP, type Effect } from "./recordings-steps";

/** Locksmith kept the secret from the agent, so nothing is wrong. */
export const stopped = (words: string) => words.startsWith("Blocked");

const RED = "border-(--destructive-border) bg-(--destructive-weak) text-(--destructive-text)";
const AMBER = "border-(--warning-border) bg-(--warning-weak) text-(--warning-text)";
const TEAL = "border-(--brand-border) bg-(--brand-weak) text-(--brand-text)";
const BLUE = "border-(--info-border) bg-(--info-weak) text-(--info-text)";
const GREY = "border-border bg-muted text-muted-foreground";

interface Look {
  label: string;
  icon: LucideIcon;
  tone: string;
}
function lookOf({ kind, verb }: Effect): Look {
  if (kind === "secret") {
    if (stopped(verb)) return { label: "Blocked", icon: ShieldCheck, tone: TEAL };
    if (verb.startsWith("Sent")) return { label: "Secret sent", icon: KeyRound, tone: RED };
    if (verb.startsWith("Tried")) return { label: "Read denied", icon: CircleAlert, tone: RED };
    return { label: "Secret read", icon: KeyRound, tone: RED };
  }
  if (kind === "network") return { label: verb, icon: Globe, tone: BLUE };
  if (kind === "process") return { label: verb, icon: Terminal, tone: GREY };
  if (kind === "read") return { label: verb, icon: FileText, tone: GREY };
  if (verb.startsWith("Created")) return { label: verb, icon: FilePlus2, tone: TEAL };
  if (verb === "Deleted") return { label: verb, icon: FileMinus2, tone: RED };
  return { label: verb, icon: FilePen, tone: verb === BRIEF ? GREY : AMBER };
}

/** "/private/tmp/a/b/tasks" is "/private/tmp/…/tasks": where a path starts and ends says the most. */
function middle(folder: string): string {
  const parts = folder.split("/");
  return folder.length > 40 && parts.length > 5 ? [...parts.slice(0, 3), "…", parts.at(-1)].join("/") : folder;
}

/** A path by its name, and the folder it is in. A new name keeps the old one beside it. */
function placeOf(path: string): { name: string; at?: string } {
  const [from, to] = path.split(" to ");
  if (from && to && /[\\/]/.test(from)) {
    const now = placeOf(to);
    return { ...now, name: `${nameOf(from)} to ${now.name}` };
  }
  const name = nameOf(path);
  const folder = path.replace(/[\\/]+$/, "").slice(0, -name.length - 1);
  return { name, ...(folder && { at: folder }) };
}

/** Rows before a button. */
const ROWS = 8;
/** More files than this that were only read, or gone again at once, are a number. */
const NAMED = 3;
const counted = (e: Effect) => (e.kind === "read" || e.verb === BRIEF) && e.names.length > NAMED;

/** What is told in the last line of the step, not in a row of its own. */
export function quietOf(effects: Effect[], short: (path: string) => string): string[] {
  const secrets = effects.some((e) => e.kind === "secret");
  return effects.flatMap((e) => {
    if (e.verb === STARTUP) return [`${STARTUP} ${e.names.map(short).join(" and ")}`];
    if (!counted(e)) return [];
    if (e.verb === BRIEF) return [`${plural(e.names.length, "file")} made and deleted`];
    return [`${plural(e.names.length, secrets ? "other file" : "file")} read`];
  });
}

export function Effects({ effects, short }: { effects: Effect[]; short: (path: string) => string }) {
  const [most, setMost] = useState(ROWS);
  const rows = effects
    .filter((e) => e.verb !== STARTUP && !counted(e))
    .flatMap((e) => {
      const from = /^Sent a secret from (.*) to$/.exec(e.verb)?.[1];
      return e.names.map((name) => ({
        key: `${e.kind} ${e.verb} ${name}`,
        look: lookOf(e),
        whole: name,
        ...(e.kind === "network" || e.kind === "process"
          ? { name }
          : from
            ? { name, at: `from ${short(from)}` }
            : placeOf(short(name))),
      }));
    });
  if (rows.length === 0) return null;
  return (
    <>
      <ul
        className="m-0 grid list-none grid-cols-[max-content_minmax(0,1fr)] gap-x-3 divide-y divide-border border-t border-border p-0"
        aria-label="What it did"
      >
        {rows.slice(0, most).map(({ key, look: { label, icon: Icon, tone }, name, at }) => (
          <li key={key} className="col-span-2 grid grid-cols-subgrid items-center px-3 py-2 text-sm">
            <span
              className={`inline-flex w-fit items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold ${tone}`}
            >
              <Icon className="size-3.5 flex-none" aria-hidden="true" />
              {label}
            </span>{" "}
            <span className="flex min-w-0 flex-wrap items-baseline gap-x-2.5">
              <Cut className="max-w-full truncate font-medium text-foreground">{name}</Cut>{" "}
              {at && <Cut className="max-w-full truncate font-mono text-xs text-muted-foreground">{middle(at)}</Cut>}
            </span>
          </li>
        ))}
      </ul>
      {rows.length > most && (
        <div className="border-t border-border px-3 py-2">
          <Button
            type="button"
            variant="link"
            size="sm"
            className="h-auto w-fit p-0 text-xs"
            onClick={() => setMost(most + 100)}
          >
            Show {Math.min(100, rows.length - most)} more
          </Button>
        </div>
      )}
    </>
  );
}
