// How the lines of a recording become the commands and steps that the timeline shows.
import type { Row, Story } from "./recordings-model";
import { filesChanged, stepsOf } from "./recordings-steps";

let t = 1_798_000_000e9;
export const row = (pid: number, what: string, more: Record<string, unknown> = {}): Row => ({
  t: (t += 1e9),
  pid,
  do: what,
  ...more,
});
/** Lets time pass before the next row. */
export const later = (ns = 1e9) => void (t += ns);
export const agent = () => row(1, "recording", { agent: "Codex", platform: "linux", version: "1" });
export const recording = (over: object = {}) => ({
  secret_reads: [],
  secret_tries: [],
  secret_blocks: [],
  secret_sent_to: [],
  ended: true,
  changed_at: null,
  cut_at: null,
  last_at: "2026-12-25T08:51:21Z",
  ...over,
});
export const filesOf = (s: Story) => filesChanged(stepsOf(s), "", false);
