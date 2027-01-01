import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp, tell } from "../../app-mock";
import { AgentRow, countOf, type Agent } from "./computer";
import * as page from ".";

const now = () => Math.floor(Date.now() / 1000);
const agent = (id: string, name: string, rest: Partial<Agent> = {}): Agent => ({
  id,
  name,
  protected: "yes",
  folders: [],
  open: 1,
  since: null,
  seen: null,
  problem: null,
  ...rest,
});

let agents: Agent[] | null;
let failed: string;
let hooks: boolean;
let refused: string;
/** What the recorder has of open agents. */
let recorded: object[] | null;
const go = vi.fn();

beforeEach(() => {
  agents = [];
  failed = "";
  hooks = true;
  refused = "";
  recorded = null;
  mockApp((command, args) => {
    if (command === "plugin:recordings|working_here") return recorded;
    if (command === "plugin:agents|hooks") return { on: hooks, kept_by: null };
    if (command === "plugin:agents|set_hooks") {
      if (refused) throw { kind: "unavailable", message: refused };
      hooks = (args as { on: boolean }).on;
      return null;
    }
    if (failed) throw { kind: "unavailable", message: failed };
    return agents;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const row = async (name: string) => (await screen.findByText(name)).closest<HTMLElement>("[role=listitem]")!;
const Count = () => <output>{String(page.useCount())}</output>;

test("an open agent runs while it works, and is idle while it waits for the user", async () => {
  const one = { ended: false, changed_at: null, cut_at: null, open: true, last_at: new Date().toISOString() };
  recorded = [
    { ...one, agent: "Codex", working: true },
    { ...one, agent: "Codex", working: false },
    { ...one, agent: "Cursor", working: false },
  ];
  agents = [
    agent("codex", "Codex", { since: now() - 300, open: 2 }),
    agent("cursor", "Cursor", { since: now() - 300 }),
    // Opened before the recorder was on.
    agent("kiro", "Kiro", { since: now() - 300 }),
  ];
  render(<page.Page go={go} />);
  await screen.findByText("Codex");
  await waitFor(async () => expect(await row("Cursor")).toHaveTextContent(/Idle$/));
  expect(await row("Codex")).toHaveTextContent(/2 open, 1 running.*Running$/);
  expect(await row("Kiro")).toHaveTextContent(/Running$/);
  expect(countOf([])).toEqual({ running: 0, idle: 0 });
  recorded = [{ ...one, agent: "Codex", working: false }];
  await tell("live", ["recordings"]);
  await waitFor(async () => expect(await row("Codex")).toHaveTextContent(/Idle$/));
});

test("one that is open, and that nobody wrote to, is not counted", async () => {
  const one = { ended: false, changed_at: null, cut_at: null, open: true, last_at: new Date().toISOString() };
  recorded = [
    { ...one, agent: "Codex", working: true, used: true },
    { ...one, agent: "Codex", working: false, used: true },
    { ...one, agent: "Codex", working: false, used: false },
  ];
  agents = [agent("codex", "Codex", { since: now() - 300, open: 3 })];
  render(<page.Page go={go} />);
  await waitFor(async () => expect(await row("Codex")).toHaveTextContent(/2 open, 1 running/));
  const it = agent("codex", "Codex", { since: 1, open: 3, working: 0, unused: 1 });
  expect(countOf([it])).toEqual({ running: 0, idle: 2 });
});

test("an agent shows by itself, with where it works and whether it is protected", async () => {
  agents = null;
  render(<page.Page go={go} />);
  expect(await screen.findByText("Looking for agents")).toBeVisible();
  agents = [];
  await tell("agents");
  expect(await screen.findByText("No agents yet")).toBeVisible();
  agents = [
    agent("claude-code", "Claude Code", { since: now() - 300, open: 2, folders: ["api", "web"] }),
    agent("codex", "Codex", { seen: now() - 7200, folders: ["a", "b", "c", "d"] }),
    agent("cursor", "Cursor"),
  ];
  await tell("agents");
  const working = await screen.findByRole("region", { name: "Open now" });
  expect(within(working).getAllByRole("listitem")).toHaveLength(1);
  expect(await row("Claude Code")).toHaveTextContent("2 open. In api and web, started 5m agoRunning");
  expect(await row("Codex")).toHaveTextContent("In a, b and 2 more, last seen 2h agoNot running");
  expect(await row("Cursor")).toHaveTextContent("Not seen running yet");
  expect(screen.queryByRole("button", { name: /connect|register|add/i })).toBeNull();
});

test("says what is missing, and counts only what the user can do something about", async () => {
  agents = [
    agent("a", "Codex", { protected: "after_review" }),
    agent("b", "Claude Code", { protected: "after_restart", since: now() }),
    agent("c", "Gemini CLI", { protected: "hooks_off" }),
    agent("d", "Kiro", { protected: "unconfirmed" }),
    agent("e", "Cursor", { protected: "no", problem: "~/.cursor/hooks.json: it is not valid JSON" }),
    agent("f", "Cline"),
  ];
  render(
    <>
      <page.Page go={go} />
      <Count />
    </>,
  );
  expect(await row("Codex")).toHaveTextContent("Until then it can read secret files.Setup needed");
  expect(await row("Claude Code")).toHaveTextContent(
    "Close Claude Code and open it again. Until then it can read secret files.",
  );
  expect(await row("Gemini CLI")).toHaveTextContent("Hooks are switched off");
  expect(await row("Kiro")).toHaveTextContent("Not verified");
  expect(await row("Cursor")).toHaveTextContent("Unprotected");
  expect(await row("Cursor")).toHaveTextContent("~/.cursor/hooks.json: it is not valid JSON");
  const needsYou = screen.getByRole("region", { name: "Needs you" });
  expect(within(needsYou).getAllByRole("listitem")).toHaveLength(3);
  expect(screen.getByRole("status")).toHaveTextContent("3");
});

test("a list that cannot be read says why", async () => {
  failed = "The app could not finish that.";
  render(<page.Page go={go} />);
  expect(await screen.findByRole("alert")).toHaveTextContent(failed);
  expect(screen.queryByText("Looking for agents")).toBeNull();
});

test("each agent leads to its recordings, except where no page can be opened", async () => {
  agents = [agent("codex", "Codex")];
  render(<page.Page go={go} />);
  await userEvent.click(await screen.findByRole("button", { name: "Recordings of Codex" }));
  expect(go).toHaveBeenCalledWith("recordings");
  cleanup();
  render(<AgentRow agent={agents[0]!} />);
  expect(screen.getByText("Codex")).toBeVisible();
  expect(screen.queryByRole("button")).toBeNull();
});

test("agents are left as they are until the user turns the hooks on", async () => {
  hooks = false;
  agents = [agent("codex", "Codex", { protected: "off", since: now() })];
  refused = "Locksmith could not save that choice.";
  render(
    <>
      <page.Page go={go} />
      <Count />
    </>,
  );
  const turnOn = await screen.findByRole("button", { name: "Turn on" });
  expect(screen.getByText("Agent hooks are off")).toBeVisible();
  // Said once, not as something that each agent needs.
  expect(await row("Codex")).toHaveTextContent(/Unprotected$/);
  expect(screen.queryByRole("region", { name: "Needs you" })).toBeNull();
  await userEvent.click(turnOn);
  expect(await screen.findByText(refused)).toBeVisible();
  refused = "";
  await userEvent.click(turnOn);
  await waitFor(() => expect(screen.queryByRole("button", { name: "Turn on" })).toBeNull());
  expect(hooks).toBe(true);
});
