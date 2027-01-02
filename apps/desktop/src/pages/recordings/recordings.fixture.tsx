import type { Others } from "./recordings-state";
import type { Here } from "./this-computer";
import type { FileState } from "./recording-findings";
import { afterEach, beforeEach } from "vitest";
import { mockApp } from "../../app-mock";
import { told } from "./sample";
import { cleanup, render, screen, within } from "@testing-library/react";
import { clearMocks } from "@tauri-apps/api/mocks";
import { useState } from "react";
import { Item, Page } from "./";
import userEvent from "@testing-library/user-event";

export const jsonl = (rows: unknown[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

/** A short recording: a few actions, two of which say nothing on their own. */
export const body = jsonl([
  { t: 500_000, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
  { t: 600_000, pid: 1, do: "start", child: 5 },
  { t: 1_000_000, pid: 5, do: "args", args: ["make", "build"] },
  { t: 2_000_000, pid: 5, do: "open_write", path: "/p/out.txt" },
  {
    t: 3_000_000,
    pid: 5,
    do: "content",
    of: "sent",
    name: "api.test:443",
    bytes: 12,
    text: "hi",
    holds: ["/p/.env"],
    secrets: [{ name: "DB_PASSWORD", from: "/p/.env", line: 3 }],
  },
  { t: 4_000_000, pid: 5, do: "read", path: "/usr/lib/x" },
  { t: 5_000_000, pid: 5, do: "end", code: 0, signal: 0 },
]);

/** The first line of every long recording here. */
export const begin = jsonl([{ t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" }]);

/** Only rows that say nothing on their own, so the detail shows its empty state. */
export const silent = jsonl([{ t: 1_000_000, pid: 1, do: "summary", rows: 1 }]);

export const complete = {
  id: "rec_1",
  name: "a.jsonl",
  agent: "Codex",
  computer: "dev-laptop",
  folder: "/home/dana/invoices",
  lines: 5,
  files: 1,
  sites: 0,
  ended: true,
  changed_at: null as string | null,
  cut_at: null as string | null,
  secret_reads: [] as string[],
  secret_tries: [] as string[],
  secret_blocks: [] as string[],
  secret_sent_to: [] as string[],
  secret_temporary: undefined as string[] | undefined,
  secret_sent: undefined as { from: string; to: string[] }[] | undefined,
  computer_id: "rcc_1",
  conversation: null as { body: string; count: number } | null,
  began_at: "2026-12-26T10:00:00Z",
  last_at: "2026-12-26T10:35:12Z",
};
export const changed = {
  ...complete,
  id: "rec_2",
  name: "b.jsonl",
  agent: "Claude Code",
  folder: "",
  changed_at: "2026-12-26T11:00:00Z",
};
export const cut = { ...complete, id: "rec_3", name: "c.jsonl", cut_at: "2026-12-26T11:30:00Z" };
export const running = { ...complete, id: "rec_4", name: "d.jsonl", ended: false };

/** What the mocked app and server answer; each test starts from the same. */
interface World {
  features: string[];
  recordings: Array<
    typeof complete & {
      secret_others?: Others[];
      secret_maybe?: string[];
      calls?: number;
      open?: boolean;
      behind?: number;
      working?: boolean;
      title?: string | null;
      matches?: { kind: string; body: string; times: number }[];
      site_names?: string[];
    }
  >;
  /** Each recording's body, split into the pages the server would send; the default is one page. */
  bodies: Record<string, string[]>;
  listFails: boolean;
  olderFails: boolean;
  /** The other runs of a conversation cannot be read. */
  runsFail: boolean;
  /** What the list answers, when that is not all of `recordings`, and the answer that the page said it has each time. */
  answer: object | undefined;
  had: unknown[];
  /** What the computer knows of a secret, by recording. */
  about: (id: string, secret: object) => unknown;
  /** From where older pages were asked for. */
  readBack: number[];
  here: Here | null;
  /** By how many minutes the recorder is late; undefined for one from before it could say. */
  late: number | null | undefined;
  /** How the files an agent was blocked from are now, by path. */
  states: Record<string, FileState>;
  findings: object | undefined;
  /** Whether each list was asked of this computer only. */
  free: boolean[];
  /** Whether each was asked because of the recorder's news only. */
  news: boolean[];
  offline: boolean;
  pageFails: boolean;
  /** What was written since, by recording, and where each was read on from. */
  since: Record<string, { body: string; next: number | null; end: number } | undefined>;
  readOn: [string, number][];
  /** How often the server was asked for the plan. */
  plans: number;
  /** After which recordings older ones were asked for. */
  asked: string[];
  /** What was searched for, in order, and what the server answers to a search. */
  /** What the app keeps of the recordings that were looked at. */
  marks: string[];
  marksFail: boolean;
  looked: Record<string, string>[];
  /** When nothing was recorded. */
  pauses: { from: number; to: number }[];
  found: Array<typeof complete & { matches?: { kind: string; body: string; times: number }[] }> | undefined;
}
export const world = {} as World;

beforeEach(() => {
  world.features = ["security_watch"];
  world.recordings = [complete, changed];
  world.bodies = {};
  world.listFails = false;
  world.olderFails = false;
  world.runsFail = false;
  world.answer = undefined;
  world.had = [];
  world.about = () => null;
  world.readBack = [];
  world.here = null;
  world.states = {};
  world.findings = undefined;
  world.free = [];
  world.news = [];
  world.offline = false;
  world.pageFails = false;
  world.since = {};
  world.readOn = [];
  world.plans = 0;
  world.late = 0;
  world.asked = [];
  world.looked = [];
  world.found = undefined;
  world.pauses = [];
  localStorage.clear();
  world.marks = [];
  world.marksFail = false;
  mockApp((command: string, args?: unknown) => {
    if (command === "plugin:recordings|recordings_list") {
      if (world.listFails) throw new Error("the recorder is unreachable");
      const { before: last, looking } = args as { before?: { id: string }; looking?: Record<string, string> };
      const before = last?.id;
      if (before && world.olderFails) throw new Error("the recorder is unreachable");
      world.free.push((args as { free: boolean }).free);
      world.news.push((args as { local: boolean }).local);
      if (before) world.asked.push(before);
      world.had.push((args as { had?: string }).had);
      if (world.answer) return world.answer;
      if (looking) {
        world.looked.push(looking);
        if (looking.conversation && world.runsFail) throw new Error("the recorder is unreachable");
        return told(
          world.found ?? world.recordings.filter((r) => !looking.agent || looking.agent.split("\n").includes(r.agent)),
        );
      }
      // Two hundred at a time, as the server.
      const from = before ? world.recordings.findIndex((r) => r.id === before) + 1 : 0;
      return told(world.recordings.slice(from, from + 200));
    }
    if (command === "plugin:recordings|recorder_here") return world.here;
    if (command === "plugin:recordings|recorder_pauses") return world.pauses;
    if (command === "plugin:recordings|recorder_late") {
      if (world.late === undefined) throw new Error("no such command");
      return world.late;
    }
    if (command === "plugin:recordings|recordings_looked") return world.marks;
    if (command === "plugin:recordings|recordings_look") {
      if (world.marksFail) throw new Error("the disk is full");
      world.marks = [...(args as { marks: string[] }).marks, ...world.marks];
      return null;
    }
    if (command === "plugin:findings|found") return world.findings;
    if (command === "plugin:findings|states")
      return (args as { of: { what: string; at: number }[] }).of.map(
        (f) => world.states[`${f.what} ${f.at}`] ?? world.states[f.what] ?? null,
      );
    if (command === "plugin:recordings|recording_about") {
      const { id, secret } = args as { id: string; secret: object };
      return world.about(id, secret);
    }
    if (command === "plugin:recordings|recording_page") {
      const { id, before, after } = args as { id: string; before?: number; after?: number };
      if (after !== undefined) {
        world.readOn.push([id, after]);
        if (world.pageFails) throw new Error("the recorder is busy");
        return world.since[id];
      }
      if (before) world.readBack.push(before);
      if (world.pageFails && before) throw new Error("the server is busy");
      const pages = world.bodies[id] ?? [body];
      // From the end back, and with the newest page how the recording began.
      const at = Math.min(before ?? pages.length, pages.length) - 1;
      return { body: pages[at], next: at || null, end: 100, ...(!before && at > 0 && { start: { body: begin } }) };
    }
    if (command === "api") {
      const { path } = args as { path: string };
      if (world.offline) throw { kind: "unavailable", message: "The server could not be reached." };
      if (path.startsWith("/v1/entitlements")) world.plans++;
      if (path.startsWith("/v1/entitlements"))
        return { status: 200, body: JSON.stringify({ features: world.features }) };
      return { status: 204, body: "" };
    }
    return undefined;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  clearMocks();
});

/** The window with this page in it: the list, or the recording that `at` names. `go` hears of every way out of either. */
export function Window({ at = "recordings", go }: { at?: string; go?: (page: string) => void }) {
  const [route, setRoute] = useState(at);
  const to = (next: string) => {
    go?.(next);
    if (next.startsWith("recordings")) setRoute(next);
  };
  const item = route.slice("recordings/".length);
  return <main>{item ? <Item key={item} item={item} go={to} /> : <Page go={to} />}</main>;
}
/** The rows of the list. */
export const cards = async () => {
  const table = await screen.findByRole("table", { name: "Recordings" });
  return [...table.querySelectorAll<HTMLElement>("tbody > tr")];
};
/** The cells of a row, by the name of their column. */
export const cell = (row: HTMLElement, column: string) => {
  const at = [...row.closest("table")!.querySelectorAll("th")].findIndex((h) => h.textContent === column);
  return row.children[at] as HTMLElement;
};
/** What the icons with a number stand for. */
export const amounts = (row: HTMLElement) =>
  within(cell(row, "Secrets"))
    .queryAllByRole("button")
    .map((b) => b.getAttribute("aria-label"));
export const openRow = async (i: number) => userEvent.click((await cards())[i]!.querySelector("button")!);
export const back = () => userEvent.click(screen.getByRole("button", { name: "Recordings" }));
/** The page of the first recording of the list. */
export const show = async (go?: (page: string) => void) => {
  const shown = render(<Window go={go} />);
  await openRow(0);
  return shown;
};
/** Opens what the whole recording did, in the side panel. */
const whole = async () => {
  if (!screen.queryByRole("dialog"))
    await userEvent.click(within(await screen.findByRole("group", { name: "Summary" })).getAllByRole("button")[0]!);
  return screen.findByRole("dialog", { name: "Session activity" });
};
/** Everything that an open recording did. */
export const did = async () => {
  const list = () => screen.queryByRole("list", { name: "What the agent did" });
  if (!list()) await userEvent.click(within(await whole()).getByRole("button", { name: /^Commands and tool calls/ }));
  return list()!;
};
/** A line of the commands and tool calls. */
export const ran = async (name: string) => {
  await did();
  return screen.findByRole("button", { name });
};
/** The first is on the page, and the panel has its own. */
export const loadMore = async () => userEvent.click((await screen.findAllByRole("button", { name: "Load more" }))[0]!);
/** The recording findings of an open recording. */
export const findingsOf = async () => within(await whole()).findByRole("region", { name: "Recording findings" });
/** Loads what is behind the list, found by its text: a search by role reads the style of every element in it. */
export const loadOlder = async () => userEvent.click(await screen.findByText("Load older recordings"));
