// Reading a recording in parts, and keeping up with one that goes on.
import {
  Window,
  back,
  begin,
  cards,
  complete,
  did,
  findingsOf,
  jsonl,
  loadMore,
  loadOlder,
  openRow,
  ran,
  running,
  show,
  world,
} from "./recordings.fixture";
import { expect, test } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { tell } from "../../app-mock";
import { Page, useCount } from "./";
import { isMore, readNew, readOn as goOn, type Part } from "./recordings-conversations";
import { withOlder } from "./recordings-model";

export const step = (t: number, what: string, pad = "") =>
  jsonl([
    { t: t * 1e9, pid: t, do: "args", args: [what] },
    { t: t * 1e9, pid: 1, do: "summary", rows: 1, pad },
  ]);
export const long = "x".repeat(6_000_000);

test("the newest is on top, also when the server sends the recording in parts", async () => {
  world.recordings = [{ ...complete, id: "rec_p" }];
  const asked = jsonl([
    { t: 1e9, pid: 1, do: "recording", agent: "Codex", platform: "linux", version: "0" },
    { t: 1e9, pid: 1, do: "args", args: ["codex", "-p", "Fix the test please"] },
  ]);
  world.bodies = { rec_p: [asked, jsonl([{ t: 2e9, pid: 1, do: "start", child: 3 }]), step(3, "ls")] };
  await show();
  const timeline = await did();
  expect(screen.getByText("Newest first")).toBeInTheDocument();
  const text = timeline.textContent!;
  expect(text).toContain("Ran ls");
  expect(text.indexOf("Ran ls")).toBeLessThan(text.indexOf("Fix the test please"));
  expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
});

test("a very long recording opens at its newest actions, and loads older ones at the bottom", async () => {
  world.recordings = [{ ...complete, id: "rec_p" }];
  world.bodies = { rec_p: [step(1, "one"), step(2, "two"), step(3, "three", long)] };
  await show();
  const newest = await ran("Ran three");
  expect(screen.getByRole("group", { name: "Summary" })).not.toHaveTextContent("Since");
  expect(screen.getAllByText("Older actions are not loaded yet.")[0]).toBeInTheDocument();
  const more = screen.getAllByRole("button", { name: "Load more" }).at(-1)!;
  expect(newest.compareDocumentPosition(more) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await userEvent.click(more);
  await ran("Ran two and three");
  await loadMore();
  await userEvent.click(await ran("Ran 3 commands"));
  const steps = [...screen.getByRole("list", { name: "Ran 3 commands" }).children];
  expect(steps.map((s) => s.querySelector("code")!.textContent)).toEqual(["three", "two", "one"]);
  expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
});

test("what an agent does shows by itself in what is open", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 2 }];
  world.bodies = { rec_p: [step(1, "one")] };
  await show();
  await ran("Ran one");
  world.recordings = [
    { ...running, id: "rec_p", lines: 4, last_at: "2026-12-26T10:36:00Z", secret_blocks: ["/p/.env"] },
  ];
  world.since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  expect(await ran("Ran one and two")).toBeInTheDocument();
  expect(await findingsOf()).toHaveTextContent(/Blocked by Locksmith1\.env/);
  // It goes on after what it has, and only when there is more.
  expect(world.readOn).toEqual([["rec_p", 100]]);
  await tell("live", ["recordings"]);
  await waitFor(() => expect(world.free.length).toBeGreaterThan(2));
  expect(world.readOn).toHaveLength(1);
});

test("a response has its place from the prompt on, shows what the agent does, and then what it answered", async () => {
  const began = Date.now() - 65_000;
  const at = (s: number, more: object) => jsonl([{ t: (began + s * 1000) * 1e6, pid: 1, ...more }]);
  const word = { agent: "claude", session: "s" };
  const live = (lines: number, working: boolean) => [
    { ...running, id: "rec_p", lines, working, open: true, last_at: new Date().toISOString() },
  ];
  const wrote = async (lines: number, working: boolean, ...rows: string[]) => {
    world.recordings = live(lines, working);
    world.since = { rec_p: { body: rows.map((r) => `${r}\n`).join(""), next: null, end: lines * 100 } };
    await tell("live", ["recordings"]);
  };
  world.features = [];
  world.recordings = live(2, true);
  const start = { do: "recording", agent: "Claude Code", platform: "macos", version: "0" };
  world.bodies = { rec_p: [[at(-5, start), at(0, { do: "prompt", ...word, text: "Fix it" })].join("\n")] };
  await show();
  const response = () => within(screen.getByRole("list", { name: "Conversation" })).getByRole("article");
  await waitFor(() => expect(response()).toHaveTextContent(/^No activity yet1m \d+s.*Working$/));
  await userEvent.click(response());
  const panel = within(screen.getByRole("dialog", { name: "Response activity" }));
  expect(panel.getByText(/^Response time/)).toHaveTextContent(/^Response time 1m \d+s$/);
  expect(panel.getByText(/^Since /)).toBeVisible();

  await wrote(3, true, at(10, { do: "call", ...word, id: "1", tool: "Bash", asks: ["npm test"] }));
  await waitFor(() => expect(response()).toHaveTextContent(/npm test.*Working/));
  expect(response()).not.toHaveTextContent("No activity yet");

  await wrote(4, false, at(42, { do: "reply", ...word, text: "It is fixed." }));
  await waitFor(() => expect(response()).toHaveTextContent(/^It is fixed\.42s/));
  expect(within(response()).queryByRole("status")).toBeNull();
  expect(panel.getByText(/^Response time/)).toHaveTextContent("Response time 42s");
  expect(panel.queryByText(/^Since /)).toBeNull();
});

test("news from this computer asks the server for nothing", async () => {
  world.features = [];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  const before = world.plans;
  world.recordings = [complete];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(1));
  expect(world.plans).toBe(before);
});

export const many = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ ...complete, id: `rec_n${i}`, folder: `/p/work-${i}` }));

test("a recording that a new one pushes off the first page stays, once more is shown", async () => {
  world.features = [];
  world.recordings = many(203);
  render(<Page go={() => {}} />);
  await loadOlder();
  await screen.findByText("of 203 recordings");
  const last_at = "2026-12-26T12:10:00Z";
  world.recordings = [{ ...running, id: "rec_new", began_at: "2026-12-26T12:00:00Z", last_at }, ...world.recordings];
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
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 3, secret_reads: ["/p/.env"] }];
  const secret = { t: 1_100_000, pid: 5, do: "secret_read", path: "/p/.env", program: "node" };
  const beginning = [begin, step(2, "one"), JSON.stringify(secret), heavy(1, 7)].join("\n");
  world.bodies = { rec_p: [beginning] };
  await show();
  await did();
  await waitFor(() => expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("one"));
  const goesOn = async (n: number, name: string, millions: number, from: number) => {
    world.recordings = [{ ...world.recordings[0]!, lines: 3 + n, last_at: `2026-12-26T10:36:0${n}Z` }];
    world.since = { rec_p: { body: `${step(n, name)}\n${heavy(n, millions)}\n`, next: null, end: from } };
    await tell("live", ["recordings"]);
  };
  await goesOn(3, "two", 3, 1);
  expect(await ran("Ran two")).toBeInTheDocument();
  expect(screen.getAllByText("Older actions are not loaded yet.")[0]).toBeInTheDocument();
  expect(screen.getByRole("list", { name: "What the agent did" })).not.toHaveTextContent("one");
  expect(screen.getAllByText(/\.env/).length).toBeGreaterThan(0);
  // The page before is the one that was there.
  await loadMore();
  await waitFor(() => expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("one"));
  expect(screen.queryByText("Older actions are not loaded yet.")).not.toBeInTheDocument();
  // They were asked for, so now they stay.
  await goesOn(4, "three", 3, 2);
  await waitFor(() => expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("three"));
  expect(screen.getByRole("list", { name: "What the agent did" })).toHaveTextContent("one");
});

test("what cannot be read now is read with the next news", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 2 }];
  world.bodies = { rec_p: [step(1, "one")] };
  await show();
  await ran("Ran one");
  world.pageFails = true;
  world.recordings = [{ ...running, id: "rec_p", lines: 4 }];
  world.since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  await waitFor(() => expect(world.readOn).toHaveLength(1));
  expect(screen.getByRole("button", { name: "Ran one" })).toBeInTheDocument();
  world.pageFails = false;
  await tell("live", ["recordings"]);
  expect(await ran("Ran one and two")).toBeInTheDocument();
});

test("a recording that was open before shows at once, and goes on from there", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 2 }];
  world.bodies = { rec_p: [step(1, "one")] };
  const first = await show();
  await ran("Ran one");
  first.unmount();
  // Were it read from the start, this is what it would say.
  world.bodies = { rec_p: [step(1, "anew")] };
  world.recordings = [{ ...running, id: "rec_p", lines: 4 }];
  world.since = { rec_p: { body: `${step(2, "two")}\n`, next: null, end: 160 } };
  render(<Window at="recordings/rec_p" />);
  expect(await screen.findByText("Ran one")).toBeInTheDocument();
  expect(await ran("Ran one and two")).toBeInTheDocument();
  expect(world.readOn).toEqual([["rec_p", 100]]);
});

test("a recording of which much was missed is read anew from its end", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 2 }];
  world.bodies = { rec_p: [step(1, "one")] };
  const first = await show();
  await ran("Ran one");
  first.unmount();
  world.bodies = { rec_p: [step(9, "nine")] };
  world.recordings = [{ ...running, id: "rec_p", lines: 9000 }];
  await show();
  expect(await ran("Ran nine")).toBeInTheDocument();
  expect(world.readOn).toEqual([]);
});

test("one that could not be read anew is tried with the next news, though that says nothing of it", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 2 }];
  world.bodies = { rec_p: [step(1, "one")] };
  await show();
  await ran("Ran one");
  world.bodies = {
    get rec_p(): string[] {
      throw new Error("the recorder is busy");
    },
  };
  world.recordings = [{ ...running, id: "rec_p", lines: 9000 }];
  await tell("live", ["recordings"]);
  expect(await screen.findByText(/the recorder is busy/)).toBeInTheDocument();
  world.bodies = { rec_p: [step(9, "nine")] };
  await tell("live", ["recordings"]);
  expect(await ran("Ran nine")).toBeInTheDocument();
});

test("the plan that is known is used at once, and a new one brings its own list", async () => {
  world.features = [];
  const first = render(<Page go={() => {}} />);
  await cards();
  first.unmount();
  world.free = [];
  world.features = ["security_watch"];
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  await waitFor(() => expect(world.free.at(-1)).toBe(false));
  expect(world.free[0]).toBe(true);
});

test("the page and the number in the sidebar ask for the list together", async () => {
  world.features = [];
  const Both = () => {
    useCount();
    return <Page go={() => {}} />;
  };
  render(<Both />);
  await cards();
  const before = world.free.length;
  await tell("live", ["recordings"]);
  await waitFor(() => expect(world.free.length).toBeGreaterThan(before));
  await new Promise((r) => setTimeout(r, 50));
  expect(world.free).toHaveLength(before + 1);
});

test("another agent that begins comes on top of the list, and what is open stays open", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p" }];
  world.bodies = { rec_p: [step(1, "one")], rec_n: [step(9, "nine")] };
  await show();
  await ran("Ran one");
  const times = { began_at: "2026-12-26T12:00:00Z", last_at: "2026-12-26T12:10:00Z" };
  world.recordings = [{ ...running, id: "rec_n", folder: "/home/dana/shop", ...times }, ...world.recordings];
  await tell("live", ["recordings"]);
  await waitFor(() => expect(world.free.length).toBeGreaterThan(2));
  expect(screen.getByRole("button", { name: "Ran one" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Ran nine" })).not.toBeInTheDocument();
  await back();
  await waitFor(async () => expect(await cards()).toHaveLength(2));
  expect((await cards())[0]).toHaveTextContent("shop");
});

test("on every plan news is what this computer wrote, and the part that reads hears that it is only that", async () => {
  world.here = { state: "on", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await cards()).toHaveLength(2);
  expect(world.news.at(-1)).toBe(false);
  world.recordings = [complete];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await cards()).toHaveLength(1));
  expect(world.news.at(-1)).toBe(true);
  expect(world.free.at(-1)).toBe(false);
});

test("one that was changed here while it was open is read again at the server", async () => {
  const mine = { ...running, name: "2026-1.jsonl", conversation: { body: "talk", count: 1 } };
  world.recordings = [{ ...mine, id: "2026-1" }];
  world.bodies = { "2026-1": [step(1, "altered")], rec_1: [step(1, "original")] };
  await show();
  await ran("Ran altered");
  world.recordings = [{ ...mine, id: "rec_1", changed_at: "2026-12-26T11:00:00Z" }];
  await tell("live", ["recordings"]);
  expect(await ran("Ran original")).toBeInTheDocument();
  expect(screen.getByText(/was changed on the computer/)).toBeInTheDocument();
});

test("one that was found changed while it opens shows what the server has", async () => {
  const mine = { ...running, name: "2026-1.jsonl", conversation: { body: "talk", count: 1 } };
  world.recordings = [{ ...mine, id: "2026-1" }];
  world.found = [{ ...mine, id: "rec_1", changed_at: "2026-12-26T11:00:00Z" }];
  world.bodies = { "2026-1": [step(1, "altered")], rec_1: [step(1, "original")] };
  await show();
  expect(await ran("Ran original")).toBeInTheDocument();
  expect(screen.getByText(/was changed on the computer/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Ran altered" })).not.toBeInTheDocument();
});

test("one that was found changed after older ones were loaded is listed once", async () => {
  world.recordings = many(205).map((r, i) => ({ ...r, name: `2026-${i}.jsonl` }));
  render(<Page go={() => {}} />);
  await loadOlder();
  await screen.findByText("of 205 recordings");
  world.recordings = world.recordings.map((r, i) =>
    i === 3 ? { ...r, id: "rec_3", changed_at: "2026-12-26T11:00:00Z" } : r,
  );
  await tell("live", ["recordings"]);
  await waitFor(async () => expect((await cards())[3]).toHaveTextContent("Tampered"));
  expect(screen.getByText("of 205 recordings")).toBeInTheDocument();
});

test("a failure loading older actions is shown, and what was loaded stays", async () => {
  world.pageFails = true;
  world.recordings = [{ ...complete, id: "rec_p" }];
  world.bodies = { rec_p: [step(1, "one"), step(2, "two", long)] };
  await show();
  await loadMore();
  expect(await screen.findByText("the server is busy")).toBeInTheDocument();
  expect(await ran("Ran two")).toBeInTheDocument();
  world.pageFails = false;
  await loadMore();
  expect(await ran("Ran one and two")).toBeInTheDocument();
  expect(screen.queryByText("the server is busy")).not.toBeInTheDocument();
});

test("a long list has pages, and what is not loaded yet is behind a button", async () => {
  world.recordings = many(205);
  const { unmount } = render(<Window />);
  expect(await cards()).toHaveLength(25);
  expect(screen.getByText("The newest 200 recordings are loaded.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect((await cards())[0]).toHaveTextContent("work-25");
  expect(world.asked).toEqual([]);
  await loadOlder();
  await screen.findByText("of 205 recordings");
  expect(world.asked).toEqual(["rec_n199"]);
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
  world.recordings = many(205);
  render(<Page go={() => {}} />);
  await cards();
  world.listFails = true;
  await loadOlder();
  expect(await screen.findByText("the recorder is unreachable")).toBeInTheDocument();
  expect(screen.getByText("of 200 recordings")).toBeInTheDocument();
});

test("a computer that was set up elsewhere says why nothing is here", async () => {
  world.recordings = [];
  world.here = { state: "on", current: true, id: null, sends: true, blocks: null };
  render(<Page go={() => {}} />);
  expect(await screen.findByText(/set up from another workspace or by an administrator/)).toBeInTheDocument();
});
