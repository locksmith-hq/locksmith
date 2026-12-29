// What the lists say of a recording, in the console and in the desktop app: what became of the agent's run, whether the
// recording can be trusted, and what happened with secrets.

import { plain } from "./recordings-model";

export type State = "changed" | "stopped" | "complete" | "recording" | "cut";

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

/** An agent that waits for its user writes nothing, and neither does a computer that is asleep or off. */
const QUIET = 10 * 60_000;

/** `now` in seconds. */
export function stateOf(r: Of, now = Date.now() / 1000): State {
  if (r.changed_at) return "changed";
  if (r.cut_at) return "stopped";
  if (r.ended) return "complete";
  return now * 1000 - Date.parse(r.last_at) < QUIET ? "recording" : "cut";
}

/** A short start and nothing else: no question, no tool, no file, no secret. */
export const isIdle = (r: Of & { calls?: number; files: number; worked: number }) =>
  r.calls === 0 && r.files === 0 && r.worked < 60_000 && stateOf(r) !== "recording" && secretsOf(r).length === 0;

export const STATUS: Record<State, { label: string; variant: "default" | "destructive" | "secondary" | "outline" }> = {
  changed: { label: "Tampered", variant: "destructive" },
  stopped: { label: "Recording interrupted", variant: "destructive" },
  complete: { label: "Finished", variant: "secondary" },
  recording: { label: "Running", variant: "default" },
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
  label: string;
  /** Everything it stands for, in full. */
  title: string;
  /** How many files, credentials or sites it is about. */
  names: number;
  variant: "default" | "destructive" | "outline";
  className?: string;
}

/** A file by its name, with the folder where that is what tells it: `.env`, `.aws/credentials`. */
export const nameOf = (path: string) => {
  const [folder = "", name = path] = path.split(/[\\/]/).filter(Boolean).slice(-2);
  if (!path.replace(/^[\\/]/, "").match(/[\\/]/)) return path.replace(/^[\\/]/, "");
  return folder.startsWith(".") ? `${folder}/${name}` : name;
};
const first = (names: string[]) => names[0] + (names.length > 1 ? ` +${names.length - 1}` : "");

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
  const others = (r.secret_others ?? []).filter((o) => o.reads.length || o.tries.length);
  const readers = others.filter((o) => o.reads.length);
  if (others.length)
    all.push({
      kind: "others",
      label: plain(
        readers.length ? `Read by ${first(readers.map((o) => o.by))}` : `Denied to ${first(others.map((o) => o.by))}`,
      ),
      title: others
        .flatMap(({ by, reads, tries }) => [
          ...(reads.length ? [plain(`${reads.length.toLocaleString()} read by ${by}, which the agent installed`)] : []),
          ...(tries.length
            ? [plain(`${tries.length.toLocaleString()} denied to ${by}, which the agent installed`)]
            : []),
        ])
        .join("\n"),
      names: new Set(others.flatMap((o) => [...o.reads, ...o.tries])).size,
      variant: "outline",
      className: "text-(--warning-text)",
    });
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
