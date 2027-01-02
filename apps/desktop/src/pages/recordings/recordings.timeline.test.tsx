// What an agent did, as the timeline of an opened recording tells it.
import { expect, test, vi } from "vitest";
import {
  Window,
  back,
  begin,
  cards,
  changed,
  complete,
  cut,
  did,
  findingsOf,
  jsonl,
  openRow,
  show,
  silent,
  world,
} from "./recordings.fixture";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clock } from "../../lib/clock";
import { deflateRawSync } from "node:zlib";
import { OfAgent } from "./opened";
import { Page } from "./";

test("a file that a search found is shown by its name", async () => {
  const body = `/home/dana/${"deep/".repeat(20)}invoice.ts`;
  world.recordings = [{ ...complete, matches: [{ kind: "file", body, times: 2 }] }];
  render(<Window />);
  const [row] = await cards();
  expect(within(row!).getByTitle(body).textContent).toBe("invoice.ts, 2 times");
});

test("a long command is cut, and the whole of it is in a tooltip", async () => {
  const long = `cd /p; ${"gh api repos/x/y | tail -3; ".repeat(40)}echo end`;
  world.bodies = {
    rec_1: [
      jsonl([
        JSON.parse(begin),
        { t: 2e9, pid: 1, do: "start", child: 5 },
        { t: 2e9, pid: 5, do: "args", args: ["bash", "-c", long] },
      ]),
    ],
  };
  world.recordings = [complete];
  const tall = vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(0);
  await show();
  await did();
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
  world.bodies = {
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
  world.recordings = [complete];
  await show();
  const timeline = await did();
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
  world.bodies = {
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
  world.recordings = [complete];
  await show();
  const timeline = await did();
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
  world.recordings = [complete];
  await show();
  const timeline = await did();
  expect(timeline).toHaveTextContent("Codex started");
  expect(await findingsOf()).toHaveTextContent("Transmitted1DB_PASSWORD/p/.envmake buildapi.test");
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
  world.recordings = [{ ...complete, id: "rec_f" }];
  const s = 1e9;
  const many = Array.from({ length: 15 }, (_, i) => ({ t: 3 * s + i, pid: 5, do: "create", path: `/p/f${i}` }));
  world.bodies = {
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
  const timeline = await did();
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
  const rows = within(timeline).getByRole("list", { name: "What it did" });
  expect(within(rows).getAllByRole("listitem")).toHaveLength(8);
  expect(rows).toHaveTextContent("Created f0");
  await userEvent.click(within(timeline).getByRole("button", { name: "Show 9 more" }));
  expect(within(rows).getAllByRole("listitem")).toHaveLength(17);
  expect(rows).toHaveTextContent("Reached b.test");
  await userEvent.click(within(timeline).getByRole("button", { name: "Show every action" }));
  const actions = within(timeline).getByRole("list", { name: "Every action" });
  expect(within(actions).getAllByRole("listitem")).toHaveLength(12);
  await userEvent.click(within(timeline).getByRole("button", { name: "Show 5 more actions" }));
  expect(within(actions).getAllByRole("listitem")).toHaveLength(17);
});

test("an agent leads to its own recordings on this computer", async () => {
  world.recordings = [complete, changed, { ...cut, id: "rec_5", agent: "Codex CLI", folder: "/home/dana/shop" }];
  world.here = { state: "on", current: true, id: "rcc_1", sends: true, blocks: null };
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
  world.here = { state: "needs_access", current: true, id: "rcc_1", sends: true, blocks: null };
  render(<OfAgent agent={{ name: "Claude Code", since: 1 }} go={() => {}} />);
  await userEvent.hover(await screen.findByRole("button", { name: "Recordings of Claude Code" }));
  expect(await screen.findByRole("tooltip")).toHaveTextContent(/^Recordings$/);
});

test("a recording with no meaningful actions shows an empty detail", async () => {
  world.recordings = [{ ...complete, id: "rec_s" }];
  world.bodies = { rec_s: [silent] };
  await show();
  expect(await screen.findByText("Nothing to show")).toBeInTheDocument();
});

test("a changed recording warns when opened, and notes a cut recorder", async () => {
  world.recordings = [complete, changed, cut];
  render(<Window />);
  await openRow(1);
  expect(await screen.findByText(/changed on the computer after it was written/)).toBeInTheDocument();
  await back();
  await openRow(2);
  expect(await screen.findByText(/The recorder was stopped while the agent worked/)).toBeInTheDocument();
});
