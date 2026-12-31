// The secrets that agents left in temporary files on this computer, as the recorder here told of them
// (`src-tauri/src/recordings/temporary.rs`). Never a value.
import { call } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { called } from "../recordings";
import { home, nameOf } from "../recordings/recordings-moments";
import { plain } from "../recordings/recordings-model";
import { agentOf, brief } from "../recordings/recordings-table";
import { projectOf, titleOf } from "../recordings/recordings-search";
import { kindOf, lookOf } from "./kind";

/** One secret in one temporary file. Times are milliseconds since 1970. */
export interface Saved {
  key: string;
  /** As it is called in the file it came from. This, `kind` and `from` are empty when nobody could tell. */
  name: string;
  /** What its format says it is, as a rule of the scanner. */
  kind: string;
  /** The file it was copied from. */
  from: string;
  path: string;
  at: number;
  state: "there" | "deleted" | "moved";
  /** When it was deleted or moved, if that was seen. */
  gone_at: number | null;
  moved_to: string | null;
  program: string;
  agent: string;
  folder: string;
  recording: string;
  title: string | null;
  dismissed: boolean;
}

export interface About {
  size: number | null;
  /** How the file begins, without its secrets. */
  text: string | null;
  events: {
    at: number;
    did: "created" | "written" | "read" | "renamed" | "deleted";
    other: string | null;
    program: string;
    command: string;
  }[];
}

/** None when nothing records this computer. */
export const useTemporary = () =>
  useRead(() => call<Saved[] | null>("plugin:recordings|temporary_here"), ["recordings"], "temporary");
export const about = (key: string) => call<About>("plugin:recordings|temporary_file", { key });
/** In the user's text editor. */
export const open = (key: string) => call<void>("plugin:recordings|temporary_open", { key });
export const dismiss = (all: Saved[], on: boolean) =>
  call<void>("plugin:recordings|temporary_dismiss", { keys: all.map((s) => s.key), on });

/** macOS has its temporary folders twice. */
export const pathOf = (path: string) => home(plain(path)).replace(/^\/private(?=\/(tmp|var)\/)/, "");
export const secretOf = (s: Saved) =>
  plain(s.name) || (s.kind ? kindOf(s.kind) : s.from ? plain(nameOf(s.from)) : "Unknown secret");
export const lookOfSecret = (s: Saved) => lookOf(s.kind || s.name.toLowerCase().replaceAll("_", "-"));
export const runOf = (s: Saved) => {
  const agent = called(agentOf(s));
  const project = plain(projectOf(s));
  return { agent, project, title: titleOf(s) || agent, by: project ? `${agent} in ${project}` : agent };
};
export function goneOf(s: Saved): string {
  if (s.state === "there") return "Still there";
  if (s.state === "moved") return "Moved";
  return s.gone_at === null ? "Deleted" : `Deleted after ${brief((s.gone_at - s.at) / 1000)}`;
}
