// What the search and the filters over all recordings look for. The server searches the names it keeps of each recording,
// and so does the app for those on this computer (`agent-audit-core/src/names.rs`); this finds the same things again in one
// that is open. No React in here.
import { plain, type Deed } from "./recordings-model";
import { find, type Show, type Step } from "./recordings-steps";

/** What an agent can have done, as the server calls it, and the words of the Action filter. */
export const ACTIONS = {
  site: "Reached a site",
  file: "Changed a file",
  command: "Ran a command",
  secret: "Read secrets",
  sent: "Sent a secret",
  failed: "Failed",
} as const;
export type Did = keyof typeof ACTIONS;

/** One name that a search found in a recording. */
export interface Match {
  kind: Did;
  body: string;
  times: number;
  /** Only a list of the recording names it: no action of its own shows it. */
  listed?: boolean;
}

/** What is looked for: things done, any of them, with these words in a name. */
export interface Looking {
  did: Did[];
  words: string;
}

/** The parts of a recording that a search needs. */
interface Found {
  folder: string;
  title?: string | null;
  matches?: Match[];
}

export const didOf = (labels: string[] = []): Did[] =>
  (Object.keys(ACTIONS) as Did[]).filter((k) => labels.includes(ACTIONS[k]));

/** Claude Code starts one ahead of time in a folder of its own, which says nothing of the work. */
const SPARE = /^spare-[\w-]+$/;

/** The project of a recording: the last part of the folder its agent was started in. Empty when that is none. */
export const projectOf = (r: Pick<Found, "folder">) => {
  const name = r.folder
    .replace(/[\\/]+$/, "")
    .split(/[\\/]/)
    .at(-1)!;
  return SPARE.test(name) ? "" : name;
};

/** What a recording is called: as its agent calls the conversation, or else by the project. Empty when neither is known. */
export const titleOf = (r: Pick<Found, "folder" | "title">) => plain(r.title ?? "").trim() || projectOf(r);

const TURNED = /[\p{Script=Hebrew}\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}]/u;

/** Which way words of the user or of an agent read: a title, a request. From right to left when they begin so, as a browser
 * has it with `dir="auto"`, and also when most of the words are such: Hebrew about code often begins with an English name. */
export function readsFrom(text: string): "ltr" | "rtl" {
  const turned = (text.match(/\p{L}+/gu) ?? []).map((word) => TURNED.test(word));
  return turned[0] || turned.filter(Boolean).length * 2 > turned.length ? "rtl" : "ltr";
}

/** "github.com, 2 times" */
export const timesOf = (n: number) => (n === 1 ? "once" : `${n.toLocaleString("en-US")} times`);

export const WHEN = ["Today", "Last 7 days", "Last 30 days"];
/** When that began, for the server. */
export function sinceOf(when: string | undefined, now = new Date()): string | undefined {
  if (!when) return undefined;
  const from = new Date(now);
  if (when === WHEN[0]) from.setHours(0, 0, 0, 0);
  else from.setDate(from.getDate() - (when === WHEN[1] ? 7 : 30));
  return from.toISOString();
}

/** What to show of a recording that was found, or nothing when that is all of it: only its name or project had the words. */
export function lookingIn(r: Pick<Found, "matches">, l: Looking): Looking | undefined {
  // The whole recording, when none of the actions has the words.
  const words = r.matches?.some((m) => !m.listed) ? l.words.trim() : "";
  return words || l.did.length > 0 ? { did: l.did, words } : undefined;
}

const IS: Record<Exclude<Did, "command" | "failed">, (d: Deed) => boolean> = {
  site: (d) => d.kind === "network" && (d.verb === "Connected to" || d.verb === "Sent to"),
  file: (d) => d.kind === "file",
  secret: (d) => !!d.secret,
  sent: (d) => !!d.secretsOf,
};

/** The steps in which that was done. */
export function matching(steps: Step[], { did, words }: Looking): Step[] {
  if (did.length === 0) return find(steps, "all", words).map((f) => f.step);
  const w = words.toLowerCase();
  const has = (text: string) => text.toLowerCase().includes(w);
  return steps.filter((s) =>
    did.some((k) => {
      if (k === "failed") return find([s], "failed", words).length > 0;
      if (k === "command") return s.commands.some((c) => !c.inside && !c.agent && (has(c.text) || has(c.ran ?? "")));
      return s.commands.some((c) => c.deeds.some((d) => !d.own && IS[k](d) && has(d.what)));
    }),
  );
}

/** The closest choice above the timeline of the console's page of one recording. */
export function showOf(did: Did[]): Show {
  const all = new Set(
    did.map((d): Show => (d === "site" ? "network" : d === "sent" ? "secret" : d === "command" ? "all" : d)),
  );
  return all.size === 1 ? [...all][0]! : "all";
}
