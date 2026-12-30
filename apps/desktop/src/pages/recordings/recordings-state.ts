// What the lists say of a recording, in the console and in the desktop app: what became of the agent's run, whether the
// recording can be trusted, and what happened with secrets.

import { plain } from "./recordings-model";

export type State = "changed" | "stopped" | "complete" | "recording" | "idle" | "cut";

/** What a program did with secrets that the agent installed and did not start: an app that was opened later, a script that a
 * schedule runs. */
export interface Others {
  by: string;
  reads: string[];
  tries: string[];
  blocks: string[];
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
  secret_reads: string[];
  secret_tries: string[];
  secret_blocks: string[];
  secret_sent_to: string[];
  secret_others?: Others[];
}

/** What came of it, in a few words, or in fewer for a column. The number of events says nothing: one build makes thousands. */
export function activityOf(r: { files: number; sites: number }, short = false): string {
  const parts = [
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
  r: Pick<Of, "ended" | "changed_at" | "cut_at" | "last_at" | "open" | "working">,
  now = Date.now() / 1000,
): State {
  if (r.changed_at) return "changed";
  if (r.cut_at) return "stopped";
  if (r.ended) return "complete";
  const quiet = now * 1000 - Date.parse(r.last_at);
  const open = r.open ?? quiet < QUIET;
  if (!open) return "cut";
  return r.working !== false && quiet < (r.working ? STUCK : STILL) ? "recording" : "idle";
}

/** A short start and nothing else: no question, no tool, no file, no secret. */
export const isIdle = (r: Of & { calls?: number; files: number; worked: number }) =>
  r.calls === 0 &&
  r.files === 0 &&
  r.worked < 60_000 &&
  !["recording", "idle"].includes(stateOf(r)) &&
  secretsOf(r).length === 0;

export const STATUS: Record<State, { label: string; variant: "default" | "destructive" | "secondary" | "outline" }> = {
  changed: { label: "Tampered", variant: "destructive" },
  stopped: { label: "Recording interrupted", variant: "destructive" },
  complete: { label: "Finished", variant: "secondary" },
  recording: { label: "Running", variant: "default" },
  idle: { label: "Idle", variant: "secondary" },
  cut: { label: "Inactive", variant: "outline" },
};

export type Secret = "sent" | "read" | "denied" | "blocked";
/** As a filter names them, the worst first. */
export const SECRETS: Record<Secret, string> = {
  sent: "Sent out",
  read: "Read",
  denied: "Denied by system",
  blocked: "Blocked",
};

/** What the Secrets column shows. What did no harm is not red. */
export interface SecretBadge {
  kind: Secret | "others" | "unknown";
  /** What came of the secrets of `others`. */
  of?: Secret[];
  label: string;
  /** Everything it stands for, in full. */
  title: string;
  /** How many files, credentials or sites it is about. */
  names: number;
  variant: "default" | "destructive" | "outline";
  className?: string;
}

/** Whether one of these, named as a filter names them, came of a secret. */
export const isAmong = (r: Of, picked: string[]) =>
  secretsOf(r).some(({ kind, of = [] }) =>
    (kind === "others" ? of : kind === "unknown" ? [] : [kind]).some((k) => picked.includes(SECRETS[k])),
  );

/** Whether a secret got to the agent or out of the computer. What was denied or blocked did not. */
export const isExposed = (r: Pick<Of, "secret_reads" | "secret_sent_to">) =>
  r.secret_reads.length > 0 || r.secret_sent_to.length > 0;

/** A file by its name, with the folder where that is what tells it: `.env`, `.aws/credentials`. */
export const nameOf = (path: string) => {
  const [folder = "", name = path] = path.split(/[\\/]/).filter(Boolean).slice(-2);
  if (!path.replace(/^[\\/]/, "").match(/[\\/]/)) return path.replace(/^[\\/]/, "");
  return folder.startsWith(".") ? `${folder}/${name}` : name;
};
const first = (names: string[]) => names[0] + (names.length > 1 ? ` +${names.length - 1}` : "");

/** What becomes of a secret that a program the agent installed is after, the worst first. */
const OTHERS = [
  ["reads", "read", "Read by"],
  ["tries", "denied", "Denied to"],
  ["blocks", "blocked", "Blocked for"],
] as const satisfies [keyof Others, Secret, string][];

/** What happened with which secrets, the worst first. A recording that cannot be trusted never looks clean. */
export function secretsOf(r: Of): SecretBadge[] {
  const all: SecretBadge[] = [];
  const add = (names: string[], badge: Omit<SecretBadge, "label" | "title" | "names">, verb: string, long: string) => {
    if (names.length)
      all.push({
        ...badge,
        label: plain(`${verb} ${first(names)}`),
        title: plain(`${long}: ${names.join(", ")}`),
        names: names.length,
      });
  };
  add(r.secret_sent_to, { kind: "sent", variant: "destructive" }, "Sent to", "A secret was sent to");
  add(r.secret_reads.map(nameOf), { kind: "read", variant: "destructive" }, "Read", "Read by the agent");
  add(
    r.secret_tries.map(nameOf),
    { kind: "denied", variant: "outline", className: "text-(--warning-text)" },
    "Denied",
    "Denied by the system",
  );
  add(r.secret_blocks.map(nameOf), { kind: "blocked", variant: "default" }, "Blocked", "Blocked by Locksmith");
  // The worst that came of the secrets of programs the agent installed, and who they were.
  const others = r.secret_others ?? [];
  const did = OTHERS.filter(([key]) => others.some((o) => o[key].length));
  if (did.length) {
    const [key, , verb] = did[0]!;
    const those = did.flatMap(([k]) => others.flatMap((o) => o[k]));
    all.push({
      kind: "others",
      of: did.map(([, kind]) => kind),
      label: plain(`${verb} ${first(others.filter((o) => o[key].length).map((o) => o.by))}`),
      title: others
        .flatMap((o) =>
          did
            .filter(([k]) => o[k].length)
            .map(([k, , v]) =>
              plain(`${o[k].length.toLocaleString()} ${v.toLowerCase()} ${o.by}, which the agent installed`),
            ),
        )
        .join("\n"),
      names: new Set(those).size,
      variant: "outline",
      className: "text-(--warning-text)",
    });
  }
  if (!all.length && (r.changed_at || r.cut_at))
    all.push({
      kind: "unknown",
      label: "Unknown",
      title: "The recording is not complete, so a secret may have been read without showing here.",
      names: 0,
      variant: "outline",
    });
  return all;
}
