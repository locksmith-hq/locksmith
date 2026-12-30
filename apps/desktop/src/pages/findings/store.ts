// The last scan of this computer. The page and the number beside its name read the same one.
import { useEffect, useSyncExternalStore } from "react";
import { call, messageOf, on } from "../../lib/bridge";

/** What moving a key does to its file (`src-tauri/src/findings/mod.rs`). The key itself is masked. */
export interface Change {
  name: string;
  /** One for each place the key stands in. */
  edits: {
    before: string;
    /** What is left of the line; null when all of it goes. */
    after: string | null;
  }[];
}

/** Which reads of its file by agents are recorded: all, all but those of programs that sign in with it, or none. */
type Watched = "yes" | "not_sign_in" | "no";

export interface Finding {
  id: number;
  /** Names its page (`findings/<page>`), which stays when it is resolved. */
  page: number;
  file: string;
  /** Every line the key starts on. */
  lines: number[];
  rule: string;
  /** Only that kind of key has this format; else it looks like a secret and stands beside a name that says so. */
  sure: boolean;
  /** When the file was last changed. */
  modified: number | null;
  /** When the app found it. */
  since: number | null;
  /** The line that hides it, and the file to add it to. */
  ignore: { file: string; line: string } | null;
  repository: string | null;
  /** Null when the key cannot be moved. */
  change: Change | null;
  /** How many lines go when it is removed; null when the user has to do that. */
  removes: number | null;
  /** The last time an agent was refused its file, and how often that happened. */
  blocked: { agent: string; at: number; times: number } | null;
  watched: Watched;
}

export interface Report {
  at: number;
  files: number;
  /** Folders that are scanned only when the user adds them. */
  folders: { name: string; added: boolean }[];
  findings: Finding[];
  /** What was moved or removed in the last 30 days, the newest first. */
  resolved: Resolved[];
}

/** A finding that is none any more. */
export interface Resolved {
  page: number;
  file: string;
  rule: string;
  /** The name it had in the file, where that is known. */
  name: string | null;
  how: "moved" | "removed";
  at: number;
  watched: Watched;
}

export type Outcome = "moved" | "waits_for_approval" | "still_in_file";

interface State {
  report?: Report;
  error?: string;
  scanning: boolean;
}

let state: State = { scanning: false };
const listeners = new Set<() => void>();

function put(next: State) {
  state = next;
  for (const l of listeners) l();
}

/** Reads the last scan; Rust makes a new one when there is none, it is old, or `again`. */
export async function scan(again: boolean) {
  if (state.scanning) return;
  put({ ...state, scanning: true });
  await read(again);
}

/** Reads the list again without the button showing work. */
export async function refresh() {
  if (state.scanning) late = true;
  else await read(false);
}

// The list changed while it was being read.
let late = false;

async function read(again: boolean) {
  try {
    put({ report: await call<Report>("plugin:findings|found", { again }), scanning: false });
  } catch (e) {
    put({ ...state, error: messageOf(e), scanning: false });
  }
  if (late) {
    late = false;
    await read(false);
  }
}

/** Moves a key to a new secret. The list changes only when the window that shows the outcome closes. */
export const moveKey = (id: number, project: string, environment: string, name: string) =>
  call<{ outcome: Outcome; report: Report }>("plugin:findings|move_key", { id, project, environment, name });

/** A file that still has its keys, and why. */
export interface Kept {
  file: string | null;
  why: string;
}

/** Takes keys out of their files for good. Says which files could not be changed. */
export async function removeKeys(ids: number[]): Promise<Kept[]> {
  const { kept, report } = await call<{ kept: Kept[]; report: Report }>("plugin:findings|remove_keys", { ids });
  show(report);
  return kept;
}

/** Opens the finding's file in the user's text editor. */
export const openFile = (id: number) => call<void>("plugin:findings|open_file", { id });

/** A line of a finding's file. Rust masks every secret on it: the finding's own is `key`, any other `hidden`. */
export interface Line {
  number: number;
  parts: ({ text: string } | "key" | "hidden")[];
}

/** The lines around a finding's key, as its file is now. */
export const linesAround = (id: number) => call<Line[]>("plugin:findings|lines_around", { id });

/** Adds a folder to the scan, or takes it out again. The system may ask the user first. */
export const addFolder = async (name: string, on: boolean) =>
  show(await call<Report>("plugin:findings|add_folder", { name, on }));

export const show = (report: Report) => put({ ...state, report, error: undefined });

const onFocus = () => void scan(false);

let stop: (() => void) | undefined;

function subscribe(l: () => void) {
  if (!listeners.size) {
    window.addEventListener("focus", onFocus);
    stop = on("findings", () => void refresh());
  }
  listeners.add(l);
  return () => {
    listeners.delete(l);
    if (!listeners.size) {
      window.removeEventListener("focus", onFocus);
      stop?.();
    }
  };
}

export function useFindings(): State {
  const now = useSyncExternalStore(subscribe, () => state);
  useEffect(() => void scan(false), []);
  return now;
}
