// Opening a recording, and what its page says of it.
import { expect, test, vi } from "vitest";
import {
  Window,
  begin,
  cards,
  cell,
  changed,
  complete,
  did,
  findingsOf,
  jsonl,
  loadMore,
  openRow,
  running,
  show,
  world,
} from "./recordings.fixture";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { Page } from "./";
import userEvent from "@testing-library/user-event";
import { many } from "./recordings.live.test";
import { tell } from "../../app-mock";

const listed = [
  { t: 100e9, pid: 1, do: "start", child: 5 },
  { t: 100e9, pid: 5, do: "args", args: ["ls"] },
  { t: 100e9, pid: 5, do: "open_write", path: "/p/a" },
  { t: 100e9, pid: 5, do: "connect", to: "127.0.0.1:3199", proto: "tcp" },
];
test("while older actions are not loaded, the figures are those of the whole recording", async () => {
  world.recordings = [Object.assign({ ...complete, files: 87, files_read: 1204, sites: 4 }, { lost: 12 })];
  // The older page cannot be read now.
  world.bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(listed)] };
  world.pageFails = true;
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
  world.recordings = [Object.assign({ ...complete, files: 87, sites: 4 }, { commands: 1204 })];
  world.bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(listed)] };
  world.pageFails = true;
  render(<Window />);
  expect(cell((await cards())[0]!, "Activity")).toHaveTextContent(/^1,204 commands87 files, 4 sites$/);
  await openRow(0);
  expect(await screen.findByRole("group", { name: "Summary" })).toHaveTextContent("1,204 commands");
});

test("this computer is not among the sites that were reached", async () => {
  world.recordings = [complete];
  world.bodies = { rec_1: [jsonl([JSON.parse(begin), ...listed])] };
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
  world.recordings = [
    { ...complete, ...talk, id: "rec_b", began_at: "2026-12-26T10:35:12Z", last_at: "2026-12-26T10:36:00Z" },
    { ...complete, ...talk, id: "rec_a" },
  ];
  world.bodies = {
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
  const timeline = await did();
  await waitFor(() => expect(within(timeline).getAllByText("Codex started")).toHaveLength(2));
  expect(within(timeline).getByText("Ran make all")).toBeInTheDocument();
  expect(timeline).not.toHaveTextContent("Used Bash");
});

test("an agent that was only opened is not in the list until it is asked for", async () => {
  const opened = { ...complete, files: 0, calls: 0, last_at: "2026-12-26T10:00:04Z" };
  world.recordings = [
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
  world.recordings = [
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
  world.recordings = [complete];
  world.bodies = { rec_1: [jsonl([JSON.parse(begin)]), jsonl(some)] };
  world.pageFails = true;
  await show();
  const summary = await screen.findByRole("group", { name: "Summary" });
  expect(summary).not.toHaveTextContent("read");
  world.pageFails = false;
  await loadMore();
  await waitFor(() => expect(summary).toHaveTextContent("2 files read"));
});

test("a key that the list does not have leads to the list", async () => {
  const go = vi.fn();
  world.recordings = [{ ...complete, id: "rec_b", secret_blocks: ["/p/.env"] }];
  world.states = { "/p/.env": { now: "exposed", pages: [8, 9] } };
  world.findings = { folders: [], findings: [], resolved: [] };
  await show(go);
  const box = await findingsOf();
  await userEvent.click(await within(box).findByRole("button", { name: "Open the finding of .env" }));
  expect(go).toHaveBeenCalledWith("findings");
});

test("another page leads to one recording, also when it is far down the list", async () => {
  world.recordings = many(250);
  world.olderFails = true;
  const { unmount } = render(<Window at="recordings/rec_n230" />);
  expect(await screen.findByText("That recording could not be loaded")).toBeVisible();
  world.olderFails = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "work-230" })).toBeVisible();
  expect(world.asked).toEqual(["rec_n199"]);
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
    world.recordings = [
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
  world.late = 4;
  world.recordings = [{ ...running, open: true }, complete];
  world.here = { state: "on", current: true, id: null, sends: false, blocks: null };
  const { unmount } = render(<Page go={() => {}} />);
  const note = async () => (await screen.findByText(/^This computer is overloaded/)).closest('[role="status"]');
  expect(await note()).toHaveTextContent("This computer is overloaded, so updates arrive about 4 minutes late.");
  world.late = 1;
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await note()).toHaveTextContent("arrive about a minute late."));
  world.late = 0;
  await tell("live", ["recordings"]);
  await waitFor(() => expect(screen.queryByText(/^This computer is overloaded/)).not.toBeInTheDocument());
  unmount();

  world.late = 4;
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
    world.late = 4;
    world.recordings = [{ ...running, open: true }];
    const open = render(<Window at="recordings/rec_4" />);
    expect(await screen.findByText(text)).toBeVisible();
    // It was stopped, which the app tells.
    world.late = null;
    await tell("live", ["recordings"]);
    await waitFor(() => expect(screen.queryByText(text)).not.toBeInTheDocument());
    open.unmount();

    // It is off, whatever was heard last.
    world.late = 4;
    world.here = { state: "off", current: true, id: null, sends: null, blocks: null };
    render(<Page go={() => {}} />);
    await screen.findByText("Allow Agent Audit to record this computer");
    expect(screen.queryByText(text)).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("a recorder from before it could say how late it is shows no note", async () => {
  world.late = undefined;
  render(<Page go={() => {}} />);
  await cards();
  expect(screen.queryByText(/^This computer is overloaded/)).not.toBeInTheDocument();
});

test("a Hebrew title and request read from right to left, and what is around them does not", async () => {
  const title = "מיקום Argo תחת pi api";
  const request = "תבדוק למה ה-build נכשל";
  world.recordings = [{ ...complete, title }, changed];
  world.bodies = {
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
  world.listFails = true;
  render(<Window at="recordings/rec_1" />);
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
});

test("a press anywhere on a row opens it, but not on what does something of its own", async () => {
  world.recordings = [complete];
  const go = vi.fn();
  render(<Page go={go} />);
  const [row] = await cards();
  await userEvent.click(cell(row!, "Last update").querySelector("button")!);
  expect(go).not.toHaveBeenCalled();
  await userEvent.click(cell(row!, "Status"));
  expect(go.mock.calls).toEqual([["recordings/rec_1"]]);
});

test("a recording that began since the last visit is opened too", async () => {
  world.recordings = [complete];
  const { unmount } = render(<Page go={() => {}} />);
  await cards();
  unmount();
  world.recordings = [{ ...complete, id: "rec_new", folder: "/home/dana/new" }, complete];
  render(<Window at="recordings/rec_new" />);
  expect(await screen.findByRole("heading", { level: 1, name: "new" })).toBeVisible();
});
