// The list of recordings: its rows, their order, and what shows when there are none.
import { expect, test, vi } from "vitest";
import {
  Window,
  amounts,
  back,
  begin,
  cards,
  cell,
  changed,
  complete,
  cut,
  did,
  jsonl,
  openRow,
  running,
  world,
} from "./recordings.fixture";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { Page } from "./";
import { tell } from "../../app-mock";
import userEvent from "@testing-library/user-event";

test("on Free the recordings of this computer show, and the server is not asked for any", async () => {
  world.features = [];
  world.here = { state: "on", current: true, id: null, sends: false, blocks: null };
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  expect(screen.getByText("This computer is recorded. Recordings stay on this computer.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Connect" })).not.toBeInTheDocument();
  expect(world.free).toEqual([true]);
});

test("without the server it goes by the plan it last heard of", async () => {
  world.offline = true;
  const { unmount } = render(<Page go={() => {}} />);
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  unmount();
  localStorage.setItem("locksmith.recordings.plan", "computer");
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  expect(world.free).toEqual([true]);
});

test("with no recordings it says how to start", async () => {
  world.recordings = [];
  render(<Page go={() => {}} />);
  expect(await screen.findByText("No recordings yet")).toBeInTheDocument();
});

test.each([
  ["no recordings", []],
  ["recordings", [complete]],
])("with %s it always says what Agent Audit still needs", async (_, some) => {
  world.recordings = some;
  world.here = { state: "needs_access", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await screen.findByText("Agent Audit needs Full Disk Access")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Open System Settings" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Close" })).not.toBeInTheDocument();
});

test("when the recordings cannot be loaded it shows the error", async () => {
  world.listFails = true;
  render(<Page go={() => {}} />);
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
});

test("each recording is a row with its name, how long it is, its state and what it changed", async () => {
  const now = new Date().toISOString();
  world.recordings = [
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
    world.recordings = [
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
  world.recordings = [
    { ...complete, ...talk, id: "rec_b", began_at: "2026-12-27T09:00:00Z", last_at: "2026-12-27T09:00:05Z" },
    changed,
    { ...complete, ...talk, id: "rec_a", secret_reads: ["/p/.env"] },
  ];
  world.bodies = { rec_a: [run(1, "ls")], rec_b: [run(9, "make")] };
  render(<Window />);
  const items = await cards();
  expect(items).toHaveLength(2);
  // Both runs, and not the day between them.
  expect(cell(items[0]!, "Duration")).toHaveTextContent("35m");
  expect(amounts(items[0]!)).toEqual(["1 secret read by the agent"]);
  await openRow(1);
  await did();
  await back();
  await openRow(0);
  const timeline = await did();
  await waitFor(() => expect(within(timeline).getAllByRole("button").length).toBeGreaterThan(3));
  expect(
    within(timeline)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Ran make", "Codex started", "Ran ls", "Codex started"]);
  expect(world.looked.at(-1)).toEqual({ conversation: "019b" });
});

test("the last active is on top, also among the conversations of an agent that stayed open", async () => {
  const talk = (body: string, last_at: string) => ({
    ...complete,
    conversation: { body, count: 3 },
    folder: `/p/${body}`,
    last_at,
  });
  world.recordings = [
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
  world.recordings = [talk("one", "2026-12-28T09:03:00Z"), talk("two", "2026-12-28T09:02:00Z")];
  const { unmount } = render(<Page go={() => {}} />);
  await waitFor(async () => expect(await names()).toEqual(["one", "two"]));
  world.recordings = [talk("two", "2026-12-28T09:05:00Z", 88), talk("one", "2026-12-28T09:04:00Z")];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect((await cards())[1]).toHaveTextContent("88"));
  expect(await names()).toEqual(["one", "two"]);
  world.recordings = [talk("new", "2026-12-28T09:06:00Z"), ...world.recordings];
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
  world.recordings = [one("a", "2026-12-28T09:03:00Z"), one("b", "2026-12-28T09:02:00Z")];
  render(<Page go={() => {}} />);
  const [first] = await cards();
  expect(screen.queryByRole("button", { name: "Sort by latest" })).not.toBeInTheDocument();
  fireEvent.pointerMove(first!, { pointerType: "mouse" });
  const late = "2026-12-28T09:09:00Z";
  world.recordings = [one("c", "2026-12-28T09:08:00Z"), one("b", late), one("a", "2026-12-28T09:03:00Z")];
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
    world.recordings = [complete, cut];
    render(<Page go={() => {}} />);
    await waitFor(async () => expect(await cards()).toHaveLength(2));
    world.recordings = [
      { ...complete, files: 71 },
      { ...cut, last_at: "2026-12-26T10:36:00Z" },
    ];
    await tell("live", ["recordings"]);
    await waitFor(() => expect(lit).toEqual([complete.id]));
    world.recordings = [{ ...complete, files: 72 }, cut];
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
    world.recordings = [{ ...running, last_at: now, open: true, working: true }, complete];
    render(<Page go={() => {}} />);
    await waitFor(async () => expect(await cards()).toHaveLength(2));
    await userEvent.click(screen.getByRole("button", { name: /^Filter/ }));
    await userEvent.click(await screen.findByRole("checkbox", { name: "Running" }));
    await waitFor(async () => expect(await cards()).toHaveLength(1));
    expect(world.looked).toEqual([]);
    // It goes when it gets quiet, though nothing tells of that.
    vi.setSystemTime(Date.now() + 40 * 60_000);
    await act(() => vi.advanceTimersByTimeAsync(16_000));
    expect(screen.queryByRole("table", { name: "Recordings" })).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("what the user reads further down stays where it is when more comes in above it", async () => {
  world.recordings = [complete, cut];
  render(<Window />);
  const row = (await cards())[1]!;
  const main = row.closest("main")!;
  let top = 40;
  row.getBoundingClientRect = () => ({ top, bottom: top + 20 }) as DOMRect;
  main.scrollTop = 300;
  fireEvent.scroll(main);
  top = 140;
  world.recordings = [{ ...changed, last_at: "2026-12-26T12:00:00Z" }, ...world.recordings];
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
  world.recordings = [
    complete,
    { ...changed, last_at: "2026-12-24T12:00:00Z" },
    { ...cut, last_at: "2026-12-23T12:00:00Z" },
  ];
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
  world.recordings = world.recordings.map((r) => (r.id === changed.id ? { ...r, ...again } : r));
  await tell("live", ["recordings"]);
  await screen.findByRole("button", { name: "1 new" });
  expect((await cards())[1]).toBe(read);
  expect(main.scrollTop).toBe(300);
});

test("the next answer has only the rows that changed, and the others stay", async () => {
  world.recordings = [complete, changed, cut];
  render(<Window />);
  await waitFor(async () => expect(await cards()).toHaveLength(3));
  world.had = [];
  // The second one is told anew, the first is gone, and one began.
  const now = { ...changed, last_at: "2026-12-30T12:00:00Z", files: 77 };
  world.answer = {
    token: "2",
    order: ["3", "1", "2"],
    rows: { "1": now, "3": { ...complete, id: "rec_new", name: "new.jsonl" } },
  };
  await tell("live", ["recordings"]);
  await waitFor(() => expect(world.had).toEqual(["1"]));
  await waitFor(async () => expect((await cards()).some((c) => c.textContent!.includes("77"))).toBe(true));
  expect(await cards()).toHaveLength(3);
  world.answer = { token: "3", order: ["1", "2"], rows: {} };
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(2));
  expect(world.had).toEqual(["1", "2"]);
});

test("the older runs of a conversation are asked for again when they could not be read", async () => {
  const talk = { conversation: { body: "talk", count: 2 }, computer_id: "rcc_1", user: "dana" };
  const newest = { ...complete, ...talk };
  world.recordings = [newest];
  world.runsFail = true;
  const first = render(<Window at="recordings/rec_1" />);
  expect(await screen.findByText("Created")).toBeVisible();
  expect(await screen.findByText("the recorder is unreachable")).toBeVisible();
  first.unmount();
  world.runsFail = false;
  world.looked = [];
  render(<Window at="recordings/rec_1" />);
  await waitFor(() => expect(world.looked).toContainEqual({ conversation: "talk" }));
});
