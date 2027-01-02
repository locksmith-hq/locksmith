// The names of agents, programs and sites, and the details of a secret.
import { expect, test, vi } from "vitest";
import {
  Window,
  begin,
  body,
  cards,
  cell,
  complete,
  findingsOf,
  jsonl,
  loadMore,
  openRow,
  ran,
  running,
  show,
  world,
} from "./recordings.fixture";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { long, step } from "./recordings.live.test";
import { tell } from "../../app-mock";
import { Page } from "./";

test("a recording is called what the agent calls the conversation, and the agent is told by its icon", async () => {
  const talk = { body: "c1", count: 1 };
  world.recordings = [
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
  world.bodies.rec_1 = [`${body}\n${jsonl([to("a.test"), to("b.test"), to("b.test", 8)])}`];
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
  world.recordings = [{ ...complete, sites: 5, site_names: ["far.test", "near.test"] }];
  world.bodies.rec_1 = [begin, ...Array.from({ length: 3 }, () => body)];
  world.olderFails = false;
  world.pageFails = true;
  await show();
  const summary = within(await screen.findByRole("group", { name: "Summary" }));
  act(() => summary.getByRole("button", { name: "5 sites reached" }).focus());
  expect(await screen.findByRole("tooltip")).toHaveTextContent("far.testnear.testand 3 more");
});

test("a secret read from a temporary file is told, also when the file is gone, and leads to no finding", async () => {
  const tmp = "/tmp/tmp.k3Jx81";
  world.recordings = [{ ...complete, secret_reads: [tmp, "/tmp/tmp.b"] }];
  const read = { pid: 5, do: "secret_read", program: "grep", temporary: true };
  world.bodies.rec_1 = [
    jsonl([
      { t: 1_000_000, pid: 1, do: "start", child: 5 },
      { t: 1_000_000, pid: 5, do: "args", args: ["grep", "KEY", tmp] },
      { t: 2_000_000, ...read, path: tmp },
      { t: 2_000_000, ...read, path: "/tmp/tmp.b" },
      { t: 3_000_000, pid: 5, do: "delete", path: tmp },
    ]),
  ];
  await show();
  const box = within(await findingsOf());
  expect(box.getAllByRole("listitem").map((l) => l.textContent)).toEqual([
    "tmp.k3Jx81File deletedgrepLocal",
    "tmp.b/tmp/tmp.bgrepLocal",
  ]);
  expect(box.queryByRole("button", { name: /^Open/ })).toBeNull();
});

test("on this computer the details of a secret are found at once, without reading back to them", async () => {
  world.recordings = [{ ...complete, id: "rec_p", secret_reads: ["/p/.env", "/p/lost"] }];
  world.bodies = { rec_p: [step(1, "one"), step(2, "two"), step(3, "three", long)] };
  const read = { t: 2.1e9, pid: 2, do: "secret_read", path: "/p/.env", program: "node" };
  const asked: object[] = [];
  let answers = 0;
  world.about = (_, secret) => {
    asked.push(secret);
    if (++answers === 2) throw new Error("the recorder is busy");
    return { body: `${step(2, "node read.js")}\n${JSON.stringify(read)}\n`, next: 1, end: 9, start: { body: begin } };
  };
  await show();
  const box = within(await findingsOf());
  expect(await box.findByText("node read.js")).toBeInTheDocument();
  expect(asked[0]).toEqual({ kind: "read", what: "/p/.env" });
  // The other could not be looked up, and is there all the same.
  expect(await box.findByText("Unknown program")).toBeInTheDocument();
  expect(world.readBack).toEqual([]);
});

test("older actions that were asked for stay, however much a busy agent adds", async () => {
  world.features = [];
  world.recordings = [{ ...running, id: "rec_p", lines: 3 }];
  world.bodies = { rec_p: [step(1, "one"), step(2, "two", long)] };
  await show();
  await ran("Ran two");
  await loadMore();
  await ran("Ran one and two");
  world.recordings = [{ ...running, id: "rec_p", lines: 9000, last_at: "2026-12-26T10:36:00Z" }];
  world.since = { rec_p: { body: `${step(3, "three")}\n`, next: null, end: 160 } };
  await tell("live", ["recordings"]);
  expect(await ran("Ran 3 commands")).toBeInTheDocument();
  expect(world.readOn).toEqual([["rec_p", 100]]);
});

test("a program that the page does not name is never told as the agent, nor the agent as that program", async () => {
  const file = "/p/.env";
  world.recordings = [
    {
      ...complete,
      id: "rec_p",
      secret_reads: [file],
      secret_others: [{ by: "Shop", reads: [file], tries: [], blocks: [] }],
    },
  ];
  world.bodies = { rec_p: [step(1, "one"), step(9, "nine", long)] };
  // `picked_up`, which names Shop, came before this page.
  world.about = () => ({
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
  const box = within(await findingsOf());
  await box.findByText("cat");
  expect(
    box
      .getAllByRole("listitem")
      .map((l) => l.textContent)
      .sort(),
  ).toEqual([".env/p/.envShopLocal", ".env/p/.envcatLocal"]);
  expect(world.readBack).toEqual([]);
});

test("a program that began before the page goes by its name, and is no command to copy", async () => {
  world.recordings = [{ ...complete, id: "rec_p", secret_reads: ["/p/.env"] }];
  world.bodies = { rec_p: [step(1, "one"), step(9, "nine", long)] };
  const read = { t: 3e9, pid: 7, do: "secret_read", path: "/p/.env", program: "node" };
  world.about = () => ({
    body: `${step(2, "two")}\n${JSON.stringify(read)}\n`,
    next: 1,
    end: 9,
    start: { body: begin },
  });
  await show();
  const box = within(await findingsOf());
  await userEvent.click(await box.findByText("node"));
  const facts = screen.getByRole("region", { name: "Selected item" });
  expect(facts).toHaveTextContent("Accessed bynode");
  expect(within(facts).queryByRole("button", { name: /Copy command/ })).not.toBeInTheDocument();
});

test("tells between which recordings nothing was recorded, and not in what a search found", async () => {
  world.recordings = [
    { ...complete, id: "rec_new", last_at: "2026-05-12T12:00:00Z" },
    { ...complete, id: "rec_old", last_at: "2026-05-12T08:00:00Z" },
  ];
  const ms = (time: string) => Date.parse(`2026-05-12T${time}Z`);
  world.pauses = [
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

test("the summary of a recording without a finding shows only numbers, and still opens with the keyboard", async () => {
  const args = (t: number, child: number, ...args: string[]) => [
    { t: t * 1e6, pid: 1, do: "start", child },
    { t: t * 1e6 + 1, pid: child, do: "args", args },
  ];
  world.bodies.rec_1 = [`${begin}\n${jsonl(args(1, 5, "make", "build"))}`];
  await show();
  const summary = within(await screen.findByRole("group", { name: "Summary" }));
  const opens = summary.getByRole("button", { name: "Session activity" });
  expect(opens).toHaveClass("sr-only");
  act(() => opens.focus());
  await userEvent.keyboard("{Enter}");
  const panel = within(await screen.findByRole("dialog", { name: "Session activity" }));
  // The name of the panel is for screen readers too.
  expect(panel.getByText("Session activity")).toHaveClass("sr-only");
});
