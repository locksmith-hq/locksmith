// The recording view as the user has it: the conversation, the side panel, and its two graphs that show the same thing.
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp } from "../../app-mock";
import findings from "../findings/sample";
import { Item } from ".";
import { ExecutionTimeline } from "./execution-timeline";
import type { Run } from "./execution";
import { RunFacts } from "./picked-facts";
import sample from "./sample";

const samples: Record<string, unknown> = { ...findings, ...sample };

// jsdom lays nothing out, and lists that draw only what is in sight need a height.
beforeEach(() => {
  vi.spyOn(Element.prototype, "clientHeight", "get").mockReturnValue(600);
  vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(900);
  mockApp((command, args) => {
    if (command === "api") return { status: 200, body: JSON.stringify({ features: [] }) };
    const answer = samples[command];
    return typeof answer === "function" ? answer(args ?? {}) : answer;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r));
  vi.restoreAllMocks();
  clearMocks();
});

const go = vi.fn();
const open = async () => {
  render(<Item item="c24" go={go} />);
  const talk = within(await screen.findByRole("list", { name: "Conversation" }));
  // A long recording is told a part at a time.
  await talk.findByText(/^The payment webhook fails on staging/);
  return talk;
};
const panel = () => within(screen.getByRole("dialog"));
const region = (name: string) => within(panel().getByRole("region", { name }));
/** The box with what is known of what is picked. */
const facts = () => panel().getByRole("region", { name: "Selected item" });

test("it is a conversation, the newest exchange last", async () => {
  const talk = await open();
  const all = talk.getAllByRole("listitem").filter((l) => within(l).queryByRole("article"));
  expect(all).toHaveLength(5);
  expect(all[4]).toHaveTextContent(/^Fix that too/);
  // No response yet, so what the agent did last stands in its place.
  expect(all[4]).toHaveTextContent("Edited compose.yml");
  expect(within(all[4]!).getByRole("status")).toHaveTextContent("Working");
  expect(all[3]).toHaveTextContent("The build is green.");
  expect(within(all[3]!).queryByRole("status")).toBeNull();
  expect(all[0]).toHaveTextContent(/^The payment webhook fails on staging/);
});

test("the conversation scrolls under what the recording is, and opens at its end", async () => {
  const tall = vi.spyOn(Element.prototype, "scrollHeight", "get").mockReturnValue(5000);
  await open();
  const scrolls = screen.getByRole("list", { name: "Conversation" }).closest<HTMLElement>("[data-scrolls]")!;
  expect(scrolls).not.toContainElement(screen.getByRole("heading", { level: 1 }));
  expect(scrolls).not.toContainElement(screen.getByRole("group", { name: "Summary" }));
  expect(scrolls.scrollTop).toBe(5000);
  const latest = () => screen.queryByRole("button", { name: "Latest" });
  expect(latest()).toBeNull();
  // Back to what came before, it stays there, and a button leads to the end again.
  scrolls.scrollTop = 1000;
  fireEvent.scroll(scrolls);
  tall.mockReturnValue(6000);
  await userEvent.click(latest()!);
  expect(scrolls.scrollTop).toBe(6000);
  expect(latest()).toBeNull();
});

test("the icons of a response count what it did, and name it in a tooltip", async () => {
  const talk = await open();
  const pr = talk.getAllByRole("article")[2]!;
  const icons = within(within(pr).getByRole("group", { name: "Activity" })).getAllByRole("button");
  expect(icons.map((b) => b.getAttribute("aria-label"))).toEqual([
    "1 secret potentially transmitted",
    "2 secrets accessed",
    "2 commands",
    "2 files read",
    "1 file changed",
    "2 sites reached",
  ]);
  await userEvent.hover(icons[5]!);
  expect(await screen.findByRole("tooltip")).toHaveTextContent(/2 sites reached.*github\.com.*api\.github\.com/);
  // The key says which secret, where it is, what read it and where it went. A press still opens the activity.
  await userEvent.hover(icons[0]!);
  await waitFor(() =>
    expect(screen.getByRole("tooltip")).toHaveTextContent(/1 secret potentially transmitted.*read by.*github\.com/),
  );
  await userEvent.click(icons[0]!);
  expect(screen.getByRole("dialog", { name: "Response activity" })).toBeVisible();
});

test("a click anywhere on a response opens its activity, and another one takes its place", async () => {
  const talk = await open();
  expect(screen.queryByRole("dialog")).toBeNull();
  // A prompt is only read.
  await userEvent.click(talk.getByText("Open a pull request for this"));
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.click(talk.getByText(/Opened pull request #482/));
  expect(screen.getByRole("dialog", { name: "Response activity" })).toBeVisible();
  const response = talk.getAllByRole("article")[2]!;
  expect(response).toHaveAttribute("aria-current", "true");
  expect(region("Recording findings").getByText("oauth_token")).toBeVisible();
  await userEvent.click(talk.getByText(/The build is green/));
  expect(response).not.toHaveAttribute("aria-current");
  expect(region("Recording findings").queryByText("oauth_token")).toBeNull();
  await userEvent.click(panel().getByRole("button", { name: /Close/ }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});

test("a response shows its agent as an icon, with the name only for screen readers", async () => {
  const talk = await open();
  const names = talk.getAllByText("Claude Code");
  expect(names).toHaveLength(talk.getAllByRole("article").length);
  for (const name of names) expect(name).toHaveClass("sr-only");
});

test("a long text is unfolded in its place, and that does not open the panel", async () => {
  vi.spyOn(Element.prototype, "scrollHeight", "get").mockReturnValue(5000);
  const talk = await open();
  const response = within(talk.getAllByRole("article")[3]!);
  await userEvent.click(response.getByRole("button", { name: "Show more" }));
  expect(response.getByRole("button", { name: "Show less" })).toBeVisible();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.querySelector("button button")).toBeNull();
  // The keyboard opens it too.
  response.getByRole("button", { name: "Open the activity of this response" }).focus();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("dialog", { name: "Response activity" })).toBeVisible();
});

test("the panel goes from one response to the entire session and back", async () => {
  const talk = await open();
  await userEvent.click(talk.getByText("Edited compose.yml"));
  expect(region("Recording findings").getAllByRole("listitem")).toHaveLength(2);
  await userEvent.click(panel().getByRole("radio", { name: "Entire session" }));
  expect(screen.getByRole("dialog", { name: "Session activity" })).toBeVisible();
  expect(region("Recording findings").getAllByRole("listitem").length).toBeGreaterThan(8);
  await userEvent.click(panel().getByRole("radio", { name: "This response" }));
  expect(region("Recording findings").getAllByRole("listitem")).toHaveLength(2);
});

test("the panel says how long the response took, as the conversation does, and not that of a session", async () => {
  const talk = await open();
  const response = talk.getAllByRole("article")[0]!;
  const took = /(\d+[hms] ?)+/.exec(within(response).getByText(/^(\d+[hms] ?)+$/).textContent!)![0];
  await userEvent.click(within(response).getByRole("button", { name: "Open the activity of this response" }));
  expect(panel().getByText(/^Response time/)).toHaveTextContent(`Response time ${took}`);
  await userEvent.click(panel().getByRole("radio", { name: "Entire session" }));
  expect(panel().queryByText(/^Response time/)).toBeNull();
});

test("an icon opens the panel with only what it counts", async () => {
  const talk = await open();
  const icon = (at: number, name: string) => within(talk.getAllByRole("article")[at]!).getByRole("button", { name });
  await userEvent.click(icon(4, "1 file changed"));
  const commands = region("Commands and tool calls");
  expect(commands.getByRole("list", { name: "What the agent did" })).toHaveTextContent("Edited compose.yml");
  expect(commands.queryByText(/Ran cargo test/)).toBeNull();
  await userEvent.click(commands.getByRole("button", { name: "Show all" }));
  await userEvent.click(region("Commands and tool calls").getByRole("button", { name: /^Commands and tool calls/ }));
  expect(region("Commands and tool calls").getByText(/Ran cargo test/)).toBeInTheDocument();
  // Of secrets, the findings are what it narrows.
  await userEvent.click(icon(2, "1 secret potentially transmitted"));
  expect(region("Recording findings").getAllByRole("listitem")).toHaveLength(1);
  await userEvent.click(region("Recording findings").getByRole("button", { name: "Show all" }));
  expect(region("Recording findings").getAllByRole("listitem")).toHaveLength(3);
});

test("a finding that is picked is the same one in both graphs", async () => {
  const talk = await open();
  await userEvent.click(talk.getAllByRole("article")[1]!);
  await userEvent.click(region("Recording findings").getByText("hooks.example.net"));
  expect(facts()).toHaveTextContent("Potentially transmitted");
  expect(facts()).toHaveTextContent("Destinationhooks.example.net");
  const graph = within(panel().getByRole("group", { name: "Secret path" }));
  // The other way fades, and this one does not.
  const part = (name: RegExp) => graph.getByRole("button", { name });
  expect(part(/hooks\.example\.net/)).not.toHaveClass("opacity-20");
  expect(part(/staging\.acme\.example/)).toHaveClass("opacity-20");

  await userEvent.click(panel().getByRole("radio", { name: "Execution timeline" }));
  const time = within(panel().getByRole("group", { name: "Execution timeline" }));
  const line = time.getByRole("button", { name: /python3 .*send_test_event/ });
  expect(line).toHaveAttribute("aria-pressed", "true");
  // What every shell read at its start is a finding of each command.
  await userEvent.click(time.getByRole("button", { name: /^npm test/ }));
  expect(facts()).toHaveTextContent("Accessed byShell profile");
});

test("a part of the path tells how many findings lead through it, and other connections can be shown", async () => {
  await open();
  await userEvent.click(screen.getByRole("button", { name: /recording findings$/ }));
  const graph = within(panel().getByRole("group", { name: "Secret path" }));
  fireEvent.click(graph.getByRole("button", { name: /^Claude Code/ }));
  expect(facts()).toHaveTextContent(/^AgentClaude Code.*recording findings/);
  expect(graph.queryByRole("button", { name: /docs\.rs/ })).toBeNull();
  await userEvent.click(panel().getByRole("button", { name: /other connections$/ }));
  const site = graph.getByRole("button", { name: /docs\.rs/ });
  fireEvent.mouseEnter(site.closest(".react-flow__node")!);
  expect(graph.getByRole("button", { name: /oauth_token/ })).toHaveClass("opacity-20");
  fireEvent.mouseLeave(site.closest(".react-flow__node")!);
  fireEvent.click(site);
  expect(facts()).toHaveTextContent("None observed on this connection");
  for (const name of ["Zoom in", "Zoom out", "Fit"]) await userEvent.click(panel().getByRole("button", { name }));
});

test("the timeline opens commands to their programs, and is searched and zoomed", async () => {
  await open();
  await userEvent.click(screen.getByRole("button", { name: /recording findings$/ }));
  await userEvent.click(panel().getByRole("radio", { name: "Execution timeline" }));
  const time = within(panel().getByRole("group", { name: "Execution timeline" }));
  const lines = () => within(time.getByRole("list", { name: "Commands by time" })).getAllByRole("listitem");
  const folded = lines().length;
  await userEvent.click(panel().getByRole("button", { name: "Expand all" }));
  expect(lines().length).toBeGreaterThan(folded);
  await userEvent.click(panel().getByRole("button", { name: "Collapse all" }));
  expect(lines()).toHaveLength(folded);
  const search = panel().getByRole("searchbox", { name: "Search programs and hosts" });
  await userEvent.type(search, "vitest");
  expect(time.getByText("2 shown")).toBeInTheDocument();
  await userEvent.type(search, " no such");
  expect(time.getByText("No program matches.")).toBeInTheDocument();
  await userEvent.clear(search);
  const ends = () => lines()[0]!.innerHTML;
  const whole = ends();
  await userEvent.click(panel().getByRole("button", { name: "Zoom in" }));
  expect(ends()).not.toBe(whole);
  await userEvent.click(panel().getByRole("button", { name: "Fit" }));
  expect(ends()).toBe(whole);
  // Two fingers sideways move it, once it is zoomed.
  await userEvent.click(panel().getByRole("button", { name: "Zoom in" }));
  const zoomed = ends();
  const scroll = time.getByRole("list", { name: "Commands by time" }).parentElement!.parentElement!;
  fireEvent.wheel(scroll, { deltaX: 90, deltaY: 0 });
  expect(ends()).not.toBe(zoomed);
  await userEvent.click(panel().getByRole("button", { name: "Zoom out" }));
});

test("a group of findings folds and unfolds", async () => {
  await open();
  await userEvent.click(screen.getByRole("button", { name: /recording findings$/ }));
  const group = within(region("Recording findings").getByRole("region", { name: "Potentially transmitted" }));
  const head = group.getByRole("button", { name: /^Potentially transmitted/ });
  expect(group.getByText("oauth_token")).toBeVisible();
  await userEvent.click(head);
  expect(head).toHaveAttribute("aria-expanded", "false");
  await waitFor(() => expect(group.queryByText("oauth_token")).toBeNull());
  expect(region("Recording findings").getByText("id_ed25519")).toBeVisible();
  await userEvent.click(head);
  expect(group.getByText("oauth_token")).toBeInTheDocument();
});

test("the graph opens large, with what is picked, and closes without the panel", async () => {
  await open();
  await userEvent.click(screen.getByRole("button", { name: /recording findings$/ }));
  await userEvent.click(region("Recording findings").getByText("hooks.example.net"));
  await userEvent.click(panel().getByRole("button", { name: "Enlarge" }));
  // What is under it is not there for now.
  const large = within(screen.getByRole("dialog", { name: "Session activity" }));
  expect(large.queryByRole("region", { name: "Recording findings" })).toBeNull();
  expect(large.getByRole("region", { name: "Selected item" })).toHaveTextContent("Destinationhooks.example.net");
  const path = within(large.getByRole("group", { name: "Secret path" }));
  expect(path.getByRole("button", { name: /staging\.acme\.example/ })).toHaveClass("opacity-20");
  await userEvent.click(large.getByRole("radio", { name: "Execution timeline" }));
  expect(large.getByRole("button", { name: /python3 .*send_test_event/ })).toHaveAttribute("aria-pressed", "true");
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(region("Recording findings").getByText("hooks.example.net")).toBeVisible());
  expect(panel().getByRole("group", { name: "Execution timeline" })).toBeVisible();
});

test("a finding leads to its page", async () => {
  await open();
  await userEvent.click(screen.getByRole("button", { name: /recording findings$/ }));
  await userEvent.click((await panel().findAllByRole("button", { name: "Open the finding of STRIPE_KEY" }))[0]!);
  expect(go).toHaveBeenLastCalledWith("findings/4");
});

test("a command whose end is not known runs only while the recording goes on", () => {
  const step = { id: "1", kind: "run", verb: "Ran", what: "make", t: 1, commands: [], effects: [] };
  const run = {
    id: "1",
    command: "1",
    step,
    title: "make",
    t: 1,
    until: 5,
    ended: false,
    hosts: [],
    marks: [],
    runs: [],
  };
  const both = (working: boolean) => (
    <>
      <ExecutionTimeline runs={[run as never as Run]} rows={[]} working={working} onPick={go} />
      <RunFacts run={run as never as Run} working={working} short={(p) => p} />
    </>
  );
  const { rerender } = render(both(true));
  expect(screen.getByRole("listitem")).toHaveTextContent(/Running$/);
  expect(screen.getByRole("region", { name: "Selected item" })).toHaveTextContent("DurationStill running");
  rerender(both(false));
  expect(screen.getByRole("listitem")).toHaveTextContent(/–$/);
  expect(screen.getByRole("region", { name: "Selected item" })).toHaveTextContent("DurationUnknown");
});

test("a response counts its sub-agents, and each thing that one did has its name", async () => {
  const talk = await open();
  const icon = talk.getByRole("button", { name: "2 sub-agents" });
  await userEvent.hover(icon);
  const card = await screen.findByRole("tooltip");
  expect(card).toHaveTextContent(/Explore 1.*2 secrets accessed.*Explore 2/);
  await userEvent.click(icon);
  const lines = within(await panel().findByRole("list", { name: "What the agent did" }));
  expect(lines.getByText("Started 2 sub-agents")).toBeInTheDocument();
  expect(lines.getAllByText("Explore 1").length).toBeGreaterThan(0);
  expect(lines.queryByText("Read payments.ts")).toBeNull();
  // The findings, and the box of one that is picked.
  const row = region("Accessed locally").getAllByText("Explore 1")[0]!.closest("li")!;
  await userEvent.click(row);
  expect(facts()).toHaveTextContent("Sub-agentExplore 1");
  await userEvent.click(panel().getByRole("radio", { name: "Execution timeline" }));
  expect(within(panel().getByRole("list", { name: "Commands by time" })).getAllByText("Explore 2")).toHaveLength(3);
});
