// The secrets that agents left in temporary files on this computer, as the recorder here told of them
// (`src-tauri/src/recordings/temporary.rs`). Never a value.
import { call } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { called } from "../recordings/list";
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
  /** `removed`: the file is there without the secret. */
  state: "there" | "removed" | "deleted" | "moved";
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
/** Takes the secret out of the file for good. */
export const takeOut = (key: string) => call<void>("plugin:recordings|temporary_remove", { key });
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
export const STATES: Record<Saved["state"], string> = {
  there: "Still there",
  removed: "Removed",
  deleted: "Deleted",
  moved: "Moved",
};
/** The secret can still be read somewhere. */
export const isLeft = (s: Saved) => s.state === "there" || s.state === "moved";
/** How long the file was there, or where it is now; empty when that is not known. */
export function moreOf(s: Saved): string {
  if (s.state === "moved") return s.moved_to ? `to ${partsOf(s.moved_to).name}` : "";
  return s.state === "there" || s.gone_at === null ? "" : `after ${brief((s.gone_at - s.at) / 1000)}`;
}
/** Both in a line. */
export const goneOf = (s: Saved) => [STATES[s.state], s.state === "deleted" ? moreOf(s) : ""].filter(Boolean).join(" ");
/** The name of a file, and the folder it is in. */
export function partsOf(path: string): { name: string; folder: string } {
  const all = pathOf(path);
  const at = Math.max(all.lastIndexOf("/"), all.lastIndexOf("\\")) + 1;
  return { name: all.slice(at) || all, folder: all.slice(0, at).replace(/(?<=.)[\\/]$/, "") };
}
