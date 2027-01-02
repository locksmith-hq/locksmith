// Counts and outcomes of a recording.
import type { Command, Deed, Story } from "./types";
import { here, telling } from "./words";

export interface Counts {
  places: number;
  /** Secrets that were sent somewhere. */
  secrets: number;
  /** Files with secrets that were read. */
  secretsRead: number;
  /** Files with secrets that something tried to read and could not. */
  secretsRefused: number;
  /** Files with secrets, and credentials, that Locksmith kept from the agent. */
  secretsBlocked: number;
}

/** What came of a file: the last word on it, however often it was written. */
export interface Outcome {
  path: string;
  verb: string;
  /** It was made and is gone again, all by the same command: a file for a moment. */
  brief: boolean;
}

/** One outcome for each file. Git and editors write a new file and put it in the place of the old one. */
export function outcomes(deeds: Deed[]): Outcome[] {
  const all = new Map<string, string[]>();
  const did = (path: string, verb: string) => {
    const had = all.get(path);
    if (had) had.push(verb);
    else all.set(path, [verb]);
  };
  const files = deeds.filter((d) => d.kind === "file" && !d.secret);
  for (const d of [...files].sort((a, b) => a.t - b.t)) {
    // What was changed about it stands behind the name.
    if (d.verb === "Changed") did(d.what.replace(/ \([^()]*\)$/, ""), d.verb);
    else if (d.verb === "Renamed") {
      const [from, to] = d.what.split(" to ") as [string, string | undefined];
      if (to && MADE.test(all.get(from)?.[0] ?? "")) {
        all.delete(from);
        did(to, "Wrote");
      } else did(d.what, d.verb);
    } else did(d.what, d.verb);
  }
  return [...all].map(([path, verbs]) => {
    const [made, gone] = [MADE.test(verbs[0]!), verbs.at(-1)!.startsWith("Deleted")];
    const verb = made ? verbs[0]! : gone ? verbs.at(-1)! : new Set(verbs).size === 1 ? verbs[0]! : "Changed";
    return { path, verb, brief: made && gone };
  });
}
const MADE = /^(Created|Linked)/;

/** Git's own files, which say nothing one by one. */
export const GIT = /([\\/]\.git)([\\/].*)?$/;

const deedsOf = (s: Story) => s.commands.flatMap((c) => (dull(c) ? [] : c.deeds.filter((x) => !x.own)));

/** The sites and addresses that were reached, the most frequent first. */
export function placesOf(s: Story): string[] {
  const places = new Map<string, number>();
  for (const d of deedsOf(s)) {
    if (d.kind !== "network" || ["Looked up", "Listened on"].includes(d.verb) || here(d.what)) continue;
    const name = d.what.split(" (")[0]!;
    places.set(name, (places.get(name) ?? 0) + d.times);
  }
  return [...places].sort(([a, m], [b, n]) => n - m || (a < b ? -1 : 1)).map(([name]) => name);
}

/** The figures over the list. A place is a site or an address, however often it was reached. */
export function count(s: Story): Counts {
  const read = new Set<string>();
  const refused = new Set<string>();
  const blocked = new Set<string>();
  let secrets = 0;
  for (const d of deedsOf(s)) {
    if (d.secretsOf) secrets++;
    if (d.secret) ({ read, refused, blocked })[d.secret].add(d.what);
  }
  return {
    places: placesOf(s).length,
    secrets,
    secretsRead: read.size,
    secretsRefused: refused.size,
    secretsBlocked: blocked.size,
  };
}

/** What led to a command, the nearest first: the commands that started it, up to the agent. */
export function because(c: Command): Command[] {
  const up: Command[] = [];
  for (let p = c.parent; p && !up.includes(p); p = p.parent) up.push(p);
  return up;
}

/** The agent's own files, and what programs only read. */
const minor = (d: Deed) =>
  d.own ||
  d.kind === "read" ||
  d.verb === "Looked up" ||
  // What git keeps for itself, but not its hooks and settings, which make it run other things.
  /[\\/]\.git([\\/](objects|refs|logs|index|cline)\b.*|[\\/](HEAD|ORIG_HEAD|FETCH_HEAD|COMMIT_EDITMSG)(\.lock)?)?$/.test(
    d.what,
  );

/** What a user calls a program: an app by its name, anything else by its file. As `called` of `local.rs`. */
export const calledBy = (path: string): string =>
  /([^/]+)\.app(\/|$)/.exec(path)?.[1] ?? path.split(/[\\/]/).at(-1) ?? path;

/** The program that the agent installed and did not start, when this is what it did. */
export function otherOf(c: Command): string | undefined {
  const other = [c, ...because(c)].find((x) => x.through);
  return other && calledBy(other.through!);
}

/** Whether a command is the agent's housekeeping and did nothing that a person must see. */
export const dull = (c: Command): boolean => !!c.upkeep && !c.through && c.deeds.every((d) => minor(d) && !telling(d));
