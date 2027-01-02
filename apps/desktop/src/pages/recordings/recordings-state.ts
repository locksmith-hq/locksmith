// What the lists say of a recording, in the console and in the desktop app: what became of the agent's run, whether the
// recording can be trusted, and what happened with secrets.

import { plain } from "./recordings-model";
import { home } from "./recordings-moments";

export type State = "changed" | "stopped" | "complete" | "recording" | "idle" | "cut";

/** What a program did with secrets that the agent installed and did not start: an app that was opened later, a script that a
 * schedule runs. */
export interface Others {
  by: string;
  reads: string[];
  tries: string[];
  blocks: string[];
}

/** A file whose secrets left the computer, and the sites they went to. */
export interface Sent {
  from: string;
  to: string[];
}

/** What a state is read from. */
interface Of {
  ended: boolean;
  changed_at: string | null;
  cut_at: string | null;
  /** When the last thing happened, by the computer's clock. */
  last_at: string;
  /** Whether the recorder on this computer still writes it, so the agent is open. Not known of other computers. */
  open?: boolean | null;
  /** Whether the agent works on what the user asked, by what it says itself. Not every agent does. */
  working?: boolean | null;
  /** How many milliseconds later than it happens the recorder hears of what it does. On a busy Mac that is minutes. */
  behind?: number | null;
  secret_reads: string[];
  secret_tries: string[];
  secret_blocks: string[];
  secret_sent_to: string[];
  secret_temporary?: string[];
  secret_sent?: Sent[];
  /** The sites that secrets may have been sent to. The list says nothing of it: it is no proof. */
  secret_maybe?: string[];
  secret_others?: Others[];
}

/** What came of it, in a few words, or in fewer for a column. The number of events says nothing: one build makes thousands. */
export function activityOf(r: { files: number; sites: number; commands?: number | null }, short = false): string {
  const parts = [
    !!r.commands && `${r.commands.toLocaleString()} ${r.commands === 1 ? "command" : "commands"}${short ? "" : " run"}`,
    r.files > 0 && `${r.files.toLocaleString()} ${r.files === 1 ? "file" : "files"}${short ? "" : " changed"}`,
    r.sites > 0 && `${r.sites.toLocaleString()} ${r.sites === 1 ? "site" : "sites"}${short ? "" : " reached"}`,
  ].filter(Boolean);
  return parts.join(", ") || "No changes";
}

/** What an agent does shows at once, so one that does not say whether it works is idle after a minute of nothing. */
const STILL = 60_000;
/** Nobody knows of one that is not on this computer whether it is open. */
const QUIET = 10 * 60_000;
/** One that said it works, and then nothing for this long, was stopped in a way that it did not write down. */
const STUCK = 30 * 60_000;

/** `now` in seconds. */
export function stateOf(
  r: Pick<Of, "ended" | "changed_at" | "cut_at" | "last_at" | "open" | "working" | "behind">,
  now = Date.now() / 1000,
): State {
  if (r.changed_at) return "changed";
  if (r.cut_at) return "stopped";
  if (r.ended) return "complete";
  const quiet = now * 1000 - Date.parse(r.last_at);
  const open = r.open ?? quiet < QUIET;
  if (!open) return "cut";
  if (typeof r.working === "boolean") return r.working && quiet < STUCK ? "recording" : "idle";
  // What it did since then is not known yet, so that time was not quiet.
  return quiet - (r.behind ?? 0) < STILL ? "recording" : "idle";
}

/** An agent that was only opened: no question, no tool, no file, no secret. One that is open still can wait for its first
 * question for hours. */
export const isIdle = (r: Of & { calls?: number; files: number; worked: number; conversation?: object | null }) =>
  r.calls === 0 &&
  r.files === 0 &&
  (stateOf(r) === "idle" ? !r.conversation : stateOf(r) !== "recording" && r.worked < 60_000) &&
  secretsOf(r).length === 0;

export const STATUS: Record<State, { label: string; variant: "default" | "destructive" | "secondary" | "outline" }> = {
  changed: { label: "Tampered", variant: "destructive" },
  stopped: { label: "Recording interrupted", variant: "destructive" },
  complete: { label: "Finished", variant: "secondary" },
  recording: { label: "Running", variant: "default" },
  idle: { label: "Idle", variant: "secondary" },
  cut: { label: "Inactive", variant: "outline" },
};

/** Whether its status is one of these, named as the list names them. */
export const isIn = (r: Parameters<typeof stateOf>[0], picked: string[], now?: number) =>
  picked.includes(STATUS[stateOf(r, now)].label);

export type Secret = "sent" | "read" | "maybe" | "denied" | "blocked";
/** As a filter names them, the worst first. */
export const SECRETS: Record<Secret, string> = {
  sent: "Sent out",
  read: "Read",
  maybe: "May have been sent",
  denied: "Denied by system",
  blocked: "Blocked",
};

/** One secret, or another thing with a name, in the tooltip of an amount. */
export interface SecretLine {
  /** The file, or the name of a credential. Empty when only the site is known. */
  name: string;
  /** The folder of the file, which tells one `.env` from another. */
  folder: string;
  /** The sites it was sent to. */
  to?: string[];
  /** Which program had it: "read by Shop". */
  note?: string;
}

/** What the Secrets column says of one kind: an icon with `count`, and the rest in its tooltip. */
export interface SecretAmount {
  kind: Exclude<Secret, "maybe"> | "temporary" | "others" | "unknown";
  /** What came of the secrets of `others`. */
  of?: Secret[];
  /** None when nobody knows. */
  count: number | null;
  /** The header of the tooltip: "2 secrets sent out". */
  title: string;
  lines: SecretLine[];
}

/** Whether one of these, named as a filter names them, came of a secret. */
export const isAmong = (r: Of, picked: string[]) =>
  secretsOf(r).some(({ kind, of = [] }) =>
    (kind === "others" ? of : kind === "unknown" || kind === "temporary" ? [] : [kind]).some((k) =>
      picked.includes(SECRETS[k]),
    ),
  );

/** Whether a secret got to the agent or out of the computer. What was denied or blocked did not. */
export const isExposed = (r: Pick<Of, "secret_reads" | "secret_sent_to">) =>
  r.secret_reads.length > 0 || r.secret_sent_to.length > 0;

/** A file by its name, with the folder where that is what tells it: `.env`, `.aws/credentials`. */
const nameOf = (path: string) => {
  const [folder = "", name = path] = path.split(/[\\/]/).filter(Boolean).slice(-2);
  if (!path.replace(/^[\\/]/, "").match(/[\\/]/)) return path.replace(/^[\\/]/, "");
  return folder.startsWith(".") ? `${folder}/${name}` : name;
};

/** Its name and, apart from that, its folder. */
export function lineOf(path: string, more: Pick<SecretLine, "to" | "note"> = {}): SecretLine {
  const name = nameOf(path);
  const folder = home(path.slice(0, -name.length)).replace(/[\\/]$/, "");
  // What is right in the home folder says so in its name.
  return folder === "~"
    ? { name: plain(`~/${name}`), folder: "", ...more }
    : { name: plain(name), folder: plain(folder), ...more };
}

/** A long file name without its middle: its beginning says what it is, and its end which kind. */
export function shortName(name: string, most = 38): string {
  const all = [...name];
  const end = Math.floor(most * 0.4);
  return all.length > most ? `${all.slice(0, most - end - 1).join("")}…${all.slice(-end).join("")}` : name;
}

/** The last folders of a path, as many as fit: "…/packages/seal/src". */
export function endOf(folder: string, most: number): string {
  if (folder.length <= most) return folder;
  // As many whole folders as fit, or the end of the last one when that alone is too long.
  const cut = folder.slice(1 - most);
  const whole = cut.search(/[\\/]/);
  return `…${whole < 0 ? cut : cut.slice(whole)}`;
}

/** What becomes of a secret that a program the agent installed is after, the worst first. */
const OTHERS = [
  ["reads", "read", "read by"],
  ["tries", "denied", "denied to"],
  ["blocks", "blocked", "blocked for"],
] as const satisfies [keyof Others, Secret, string][];

const some = (n: number, noun = "secret") => `${n.toLocaleString()} ${noun}${n === 1 ? "" : "s"}`;

/** What happened with how many secrets, the worst first. A recording that cannot be trusted never looks clean. */
export function secretsOf(r: Of): SecretAmount[] {
  const all: SecretAmount[] = [];
  const add = (kind: SecretAmount["kind"], names: string[], title: string) => {
    if (names.length) all.push({ kind, count: names.length, title, lines: names.map((n) => lineOf(n)) });
  };
  const to = r.secret_sent_to;
  if (to.length) {
    // A server knows where a secret went, and not how many went there.
    const sent = r.secret_sent ?? [];
    all.push({
      kind: "sent",
      count: sent.length || to.length,
      title: sent.length ? `${some(sent.length)} sent out` : `Secrets sent to ${some(to.length, "site")}`,
      lines: sent.length
        ? sent.map((s) => lineOf(s.from, { to: s.to.map(plain) }))
        : to.map((site) => ({ name: plain(site), folder: "" })),
    });
  }
  const { secret_reads: read, secret_temporary: gone = [], secret_tries: denied, secret_blocks: blocked } = r;
  add("read", read, `${some(read.length)} read by the agent`);
  add("temporary", gone, `${some(gone.length, "temporary file")} with secrets, deleted since`);
  add("denied", denied, `${some(denied.length)} denied by the system`);
  add("blocked", blocked, `${some(blocked.length)} blocked by Locksmith`);
  // What came of the secrets of programs that the agent installed, and who they were.
  const others = r.secret_others ?? [];
  const did = OTHERS.filter(([key]) => others.some((o) => o[key].length));
  if (did.length) {
    const names = new Set(others.flatMap((o) => did.flatMap(([key]) => o[key])));
    all.push({
      kind: "others",
      of: did.map(([, kind]) => kind),
      count: names.size,
      title: `${some(names.size)} used by programs the agent installed`,
      lines: others.flatMap((o) =>
        did.flatMap(([key, , verb]) => o[key].map((n) => lineOf(n, { note: plain(`${verb} ${o.by}`) }))),
      ),
    });
  }
  if (!all.length && (r.changed_at || r.cut_at))
    all.push({
      kind: "unknown",
      count: null,
      title: "The recording is not complete, so a secret may have been read without showing here.",
      lines: [],
    });
  return all;
}
