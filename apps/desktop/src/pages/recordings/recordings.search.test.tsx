// The number in the sidebar, the search and the filters.
import { expect, test } from "vitest";
import {
  Window,
  back,
  begin,
  cards,
  changed,
  complete,
  cut,
  did,
  jsonl,
  openRow,
  ran,
  world,
} from "./recordings.fixture";
import { render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { Page, recorded, useCount } from "./";
import userEvent from "@testing-library/user-event";
import { long, step } from "./recordings.live.test";
import { mockApp } from "../../app-mock";

test("the sidebar number counts what needs a look, until it was opened", async () => {
  world.recordings = [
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
  world.recordings = world.recordings.map((r) =>
    r.id === "rec_r" ? { ...r, secret_reads: ["/p/.env", "/p/key.pem"] } : r,
  );
  window.dispatchEvent(new Event("focus"));
  await waitFor(() => expect(result.current).toBe(3));
});

test("what was looked at before the app had a database stays looked at", async () => {
  world.recordings = [changed, { ...complete, id: "rec_r", secret_reads: ["/p/.env"] }];
  const { unmount } = render(<Window />);
  await openRow(1);
  await waitFor(() => expect(world.marks).toHaveLength(1));
  unmount();
  localStorage.setItem("locksmith.recordings.seen", JSON.stringify(world.marks));
  world.marks = [];
  world.marksFail = true;
  const { result } = renderHook(() => useCount());
  await new Promise((r) => setTimeout(r, 10));
  // They stay where they are until they are saved.
  expect(localStorage.getItem("locksmith.recordings.seen")).not.toBeNull();
  world.marksFail = false;
  window.dispatchEvent(new Event("focus"));
  await waitFor(() => expect(result.current).toBe(1));
  expect(world.marks).toHaveLength(1);
  expect(localStorage.getItem("locksmith.recordings.seen")).toBeNull();
});

test("the sidebar shows no number when nothing was changed", async () => {
  world.recordings = [complete];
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
  world.bodies = {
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
  world.found = [
    { ...complete, matches: [site("github.com", 2), site("api.github.com", 1)] },
    { ...cut, matches: [site("api.github.com", 1)] },
  ];
  await search("github");
  expect(await screen.findByText("2 recordings match")).toBeInTheDocument();
  // Asked once, not for every letter.
  expect(world.looked).toEqual([{ q: "github" }]);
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
  await did();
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
  world.found = [];
  await userEvent.click(screen.getByRole("button", { name: /^Filter/ }));
  for (const box of ["Reached a site", "Failed", "Codex", "invoices"])
    await userEvent.click(await screen.findByRole("checkbox", { name: box }));
  await userEvent.click(screen.getByRole("radio", { name: "Last 7 days" }));
  expect(await screen.findByText("No recording matches")).toBeInTheDocument();
  await waitFor(() =>
    expect(world.looked.at(-1)).toMatchObject({ did: "site,failed", agent: "Codex", project: "invoices" }),
  );
  const days = (Date.now() - Date.parse(world.looked.at(-1)!.since!)) / 86_400_000;
  expect(Math.round(days)).toBe(7);
  await userEvent.keyboard("{Escape}");
  await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  await waitFor(async () => expect(await cards()).toHaveLength(2));
});

test("what matches further back is loaded by itself, and a project's name shows all of its recording", async () => {
  world.bodies = { rec_1: [step(1, "one"), step(2, "two"), step(3, "three", long)], rec_3: [step(1, "one")] };
  render(<Window />);
  await cards();
  world.found = [{ ...complete, matches: [{ kind: "command", body: "one", times: 1 }] }, { ...cut }];
  await search("one");
  await screen.findByText("2 recordings match");
  await openRow(0);
  expect(await screen.findByText("Ran one")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /three/ })).not.toBeInTheDocument();
  await back();
  await openRow(1);
  await ran("Ran one");
  expect(screen.queryByRole("button", { name: "Show everything" })).not.toBeInTheDocument();
});

test("when the timeline has nothing that matches it says so, with a way to everything", async () => {
  render(<Window />);
  await cards();
  world.found = [{ ...complete, matches: [site("gone.test", 1)] }];
  await search("gone");
  await screen.findByText("1 recording matches");
  await openRow(0);
  expect(await screen.findByText("Nothing in the timeline matches.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Show everything" }));
  expect(await did()).toHaveTextContent("Codex started");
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
