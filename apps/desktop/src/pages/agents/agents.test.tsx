import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { Bot } from "lucide-react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp, tell } from "../../app-mock";
import * as home from "../home";
import { registerPaid } from "../../paid";
import { AgentRow, type Agent } from "./computer";
import * as page from ".";

const now = () => Math.floor(Date.now() / 1000);
const agent = (id: string, name: string, rest: Partial<Agent> = {}): Agent => ({
  id,
  name,
  protected: "yes",
  folders: [],
  since: null,
  seen: null,
  put_back: null,
  problem: null,
  ...rest,
});

let agents: Agent[] | null;
let failed: string;
const go = vi.fn();
let approvals: { status: number; body: unknown };

beforeEach(() => {
  agents = [];
  failed = "";
  approvals = { status: 200, body: { items: [] } };
  mockApp((command) => {
    if (command === "api") return { status: approvals.status, body: JSON.stringify(approvals.body) };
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

test("an agent shows by itself, with where it works and whether it is protected", async () => {
  agents = null;
  render(<page.Page go={go} />);
  expect(await screen.findByText("Looking for agents")).toBeVisible();
  agents = [];
  await tell("agents");
  expect(await screen.findByText("No agents yet")).toBeVisible();
  agents = [
    agent("claude-code", "Claude Code", { since: now() - 300, folders: ["api", "web"] }),
    agent("codex", "Codex", { seen: now() - 7200, folders: ["a", "b", "c", "d"] }),
    agent("cursor", "Cursor"),
  ];
  await tell("agents");
  const working = await screen.findByRole("region", { name: "Running now" });
  expect(within(working).getAllByRole("listitem")).toHaveLength(1);
  expect(await row("Claude Code")).toHaveTextContent("In api and web, started 5m agoActive");
  expect(await row("Codex")).toHaveTextContent("In a, b and 2 more, last seen 2h agoIdle");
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
  expect(await row("Cursor")).toHaveTextContent("Can read secrets");
  expect(await row("Cursor")).toHaveTextContent("~/.cursor/hooks.json: it is not valid JSON");
  const needsYou = screen.getByRole("region", { name: "Needs you" });
  expect(within(needsYou).getAllByRole("listitem")).toHaveLength(3);
  expect(screen.getByRole("status")).toHaveTextContent("3");
});

test("a list that cannot be read says why, on both pages", async () => {
  failed = "The app could not finish that.";
  render(<page.Page go={go} />);
  expect(await screen.findByRole("alert")).toHaveTextContent(failed);
  cleanup();
  render(<home.Page go={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent(failed);
  expect(screen.queryByText("Looking for agents")).toBeNull();
});

test("Home starts with what waits for the user", async () => {
  const waits = (n: number) => ({
    id: `apv_${n}`,
    agent_name: `Agent ${n}`,
    preview: { method: "POST", host: "api.example.com" },
  });
  approvals.body = { items: [1, 2, 3, 4].map(waits) };
  agents = [
    agent("cursor", "Cursor", { since: now() - 60, put_back: now() - 120 }),
    agent("codex", "Codex", { protected: "after_review", put_back: now() - 3 * 86_400 }),
  ];
  const go = vi.fn();
  render(<home.Page go={go} />);
  const list = await screen.findByRole("region", { name: "For you" });
  expect(await within(list).findByText("Agent 1 waits for your answer")).toBeVisible();
  expect(within(list).getAllByText("POST api.example.com")).toHaveLength(3);
  expect(await within(list).findByText(/The hook of Cursor was removed/)).toBeVisible();
  expect(within(list).queryByText(/The hook of Codex/)).toBeNull(); // old news
  await userEvent.click(within(list).getAllByRole("button", { name: "Review" })[0]!);
  await userEvent.click(within(list).getByRole("button", { name: "See all 4 approvals" }));
  expect(go.mock.calls).toEqual([["approvals"], ["approvals"]]);
  expect(await row("2 agents found")).toHaveTextContent("Secret files are blocked for 1, 1 needs something from you");
  await userEvent.click(screen.getByRole("button", { name: "See agents" }));
  expect(go).toHaveBeenLastCalledWith("agents");
});

test("Home without agents or approvals says so, and a failed read of approvals does not hide the agents", async () => {
  render(<home.Page go={() => {}} />);
  expect(await screen.findByText("No agents yet")).toBeVisible();
  cleanup();
  approvals = { status: 503, body: { title: "Locksmith is starting" } };
  agents = [agent("cursor", "Cursor", { since: now() })];
  render(<home.Page go={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Locksmith is starting");
  expect(await screen.findByText("1 agent found")).toBeVisible();
  expect(home.useCount()).toBeUndefined();
});

test("a paid page adds its button to each agent, except where no page can be opened", async () => {
  registerPaid({
    id: "extra",
    name: "Extra",
    icon: Bot,
    Page: () => null,
    useCount: () => undefined,
    OfAgent: ({ agent: a, go: to }) => (
      <button type="button" onClick={() => to("extra")}>
        More of {a.name}
      </button>
    ),
  });
  agents = [agent("codex", "Codex")];
  render(<page.Page go={go} />);
  await userEvent.click(await screen.findByRole("button", { name: "More of Codex" }));
  expect(go).toHaveBeenCalledWith("extra");
  cleanup();
  render(<AgentRow agent={agents[0]!} />);
  expect(screen.getByText("Codex")).toBeVisible();
  expect(screen.queryByRole("button")).toBeNull();
});
