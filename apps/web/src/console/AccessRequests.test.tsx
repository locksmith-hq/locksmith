import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import type { AccessRequest } from "@locksmith/control-plane-client";
import { AccessRequests, matching, whatLine } from "./AccessRequests";
import { lasting, lengthsUpTo } from "./AskForAccess";
import { account, projects, secrets } from "./data";
import { refreshNow } from "./live-updates";
import { sampleRequests } from "./sampleRequests";

const api = vi.hoisted(() => ({
  getAccessRequest: vi.fn(),
  askForAccess: vi.fn(),
  sendAccessRequest: vi.fn(),
  answerAccessRequest: vi.fn(),
  withdrawAccessRequest: vi.fn(),
  askForMoreTime: vi.fn(),
  endRequestedAccess: vi.fn(),
}));
vi.mock("./live", async (original) => ({
  ...(await original<typeof import("./live")>()),
  send: (call: (r: typeof api) => Promise<unknown>) => call(api),
}));
const warned = vi.hoisted(() => vi.fn());
vi.mock("./kit", async (original) => ({ ...(await original<typeof import("./kit")>()), warn: warned }));

beforeEach(() => {
  for (const f of [...Object.values(api), warned]) f.mockReset();
});

const [dana, agents, mine, github] = sampleRequests() as [AccessRequest, AccessRequest, AccessRequest, AccessRequest];
const say = vi.fn();
const show = (rows: AccessRequest[], over: Partial<Parameters<typeof AccessRequests>[0]> = {}) => {
  const load = vi.fn(async () => rows);
  const view = render(<AccessRequests say={say} projects={projects} secrets={secrets} load={load} {...over} />);
  return { load, ...view };
};
const press = (name: string, at: HTMLElement = document.body) =>
  fireEvent.click(within(at).getByRole("button", { name }));
const choose = async (label: string, option: string) => {
  fireEvent.click(screen.getByRole("combobox", { name: label }));
  fireEvent.click(await screen.findByRole("option", { name: option }));
};

test("lengths and what is asked for read as people say them", () => {
  expect([30, 60, 90, 480, 1440, 4320].map(lasting)).toEqual([
    "30 minutes",
    "1 hour",
    "90 minutes",
    "8 hours",
    "1 day",
    "3 days",
  ]);
  expect(lengthsUpTo(1440)).toEqual([60, 240, 480, 1440]);
  expect(lengthsUpTo(90, 90)).toEqual([60, 90]);
  expect(lengthsUpTo(30, 30)).toEqual([30]);
  const items = ["A", "B", "C"].map((name) => ({ id: name, name }));
  expect([0, 1, 2, 3].map((n) => whatLine({ items: items.slice(0, n) }))).toEqual([
    "Every secret",
    "A",
    "A and B",
    "A and 2 more",
  ]);
  expect(matching([dana, agents], "claude stripe").map((r) => r.id)).toEqual([agents.id]);
  expect(matching([dana, agents], "failed ORDERS").map((r) => r.id)).toEqual([dana.id]);
});

test("an approver gives the access for less time than was asked, and the row says so", async () => {
  const asked = { ...dana, minutes: 480, longest_minutes: 480 };
  show([asked]);
  press("Approve", await screen.findByRole("listitem"));
  const window = screen.getByRole("dialog", { name: "Give Dana Cohen access?" });
  expect(within(window).getByText("Check the failed orders of last night")).toBeVisible();
  expect(within(window).getByText("DATABASE_URL")).toBeVisible();
  fireEvent.click(within(window).getByRole("radio", { name: "1 hour" }));
  expect(within(window).getByText(/^Ends by itself/)).toBeVisible();
  fireEvent.change(screen.getByLabelText("Note"), { target: { value: " ok, one hour " } });
  api.answerAccessRequest.mockResolvedValue({ ...asked, state: "active", can_approve: false, can_deny: false });
  press("Approve", screen.getByRole("dialog"));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Dana Cohen has access"));
  expect(api.answerAccessRequest).toHaveBeenCalledWith(dana.id, {
    decision: "approve",
    minutes: 60,
    note: "ok, one hour",
  });
  expect(screen.getByText("Has access")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
});

test("an approver sees how many of a server's tools a yes opens", async () => {
  show([github]);
  const row = await screen.findByRole("listitem");
  expect(within(row).getByText("GitHub")).toBeVisible();
  expect(within(row).getByText("Queries and mutations")).toBeVisible();
  press("Approve", row);
  const window = screen.getByRole("dialog", { name: "Give release-notes access?" });
  expect(window).toHaveTextContent("Opens 2 tools; 2 stay closed");
  api.answerAccessRequest.mockResolvedValue({ ...github, state: "active", basis: "steward", can_approve: false });
  press("Approve", window);
  await waitFor(() => expect(say).toHaveBeenCalledWith("release-notes has access"));
  expect(api.answerAccessRequest).toHaveBeenCalledWith(github.id, { decision: "approve", minutes: 480 });
});

test("a server that is not there, or would open nothing, is said so and only denied", async () => {
  const server = github.server!;
  const no = { can_approve: false, can_deny: true };
  show([
    { ...github, ...no, id: "gone", server: { ...server, id: null, name: "Payroll", opens: null } },
    { ...github, ...no, id: "shut", server: { ...server, opens: 0, stays_closed: 4 } },
  ]);
  const [gone, shut] = await screen.findAllByRole("listitem");
  expect(gone).toHaveTextContent("This workspace has no MCP server called Payroll");
  expect(shut).toHaveTextContent("It would open no more tools");
  for (const row of [gone!, shut!]) expect(within(row).queryByRole("button", { name: "Approve" })).toBeNull();
  press("Deny", gone);
  expect(screen.getByRole("dialog")).toHaveTextContent("This workspace has no MCP server called Payroll.");
});

test("a user asks for an MCP server, and tools that delete are given for a day at most", async () => {
  show([], { ask: { server: "srv-github" } });
  const form = await screen.findByRole("form", { name: "Ask for access" });
  expect(await within(form).findByRole("combobox", { name: "Server" })).toHaveTextContent("GitHub");
  expect(within(form).getByRole("radio", { name: /Queries only/ })).toBeChecked();
  expect(within(form).queryByLabelText("Search secrets")).toBeNull();
  press("Next");
  await choose("For how long", "3 days");
  press("Back");
  fireEvent.click(within(form).getByRole("radio", { name: /including deletes/ }));
  press("Next");
  expect(screen.getByRole("combobox", { name: "For how long" })).toHaveTextContent("1 day");
  expect(screen.getByText("Tools that delete are given for a day at most.")).toBeVisible();
  expect(screen.queryByRole("radio", { name: /Use and change/ })).toBeNull();
  fireEvent.change(screen.getByLabelText("Why"), { target: { value: "clean up" } });
  api.askForAccess.mockResolvedValue({ ...github, id: "acr_new", can_approve: false });
  press("Ask");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Asked for access"));
  expect(api.askForAccess).toHaveBeenCalledWith({
    server_id: "srv-github",
    risk_max: "destructive",
    minutes: 1440,
    reason: "clean up",
  });
});

test("a refused answer stays in its window with the reason", async () => {
  show([dana]);
  press("Deny", await screen.findByRole("listitem"));
  api.answerAccessRequest.mockRejectedValue(new Error("This request was already answered."));
  press("Deny", screen.getByRole("dialog"));
  expect(await screen.findByText("This request was already answered.")).toBeVisible();
  expect(api.answerAccessRequest).toHaveBeenCalledWith(dana.id, { decision: "deny" });
  expect(screen.getByRole("dialog", { name: "Deny Dana Cohen's request?" })).toBeVisible();
});

test("an agent's request is sent on by its user, who does not have the access", async () => {
  show([agents]);
  const row = await screen.findByRole("listitem");
  expect(within(row).getByText(/You don't have this access/)).toBeVisible();
  expect(within(row).queryByRole("button", { name: "Approve" })).toBeNull();
  api.sendAccessRequest.mockResolvedValue({ ...agents, state: "open", can_send: false, can_deny: false });
  press("Send", row);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Sent to those who can approve it"));
  expect(api.sendAccessRequest).toHaveBeenCalledWith(agents.id);
  expect(screen.getByText(/Waits for an admin/)).toBeVisible();
  // Until someone answers it can be taken back, from its details.
  fireEvent.click(screen.getByRole("button", { name: /claude-laptop/ }));
  press("Take back");
  api.withdrawAccessRequest.mockResolvedValue({ ...agents, state: "withdrawn", can_withdraw: false });
  press("Take back", screen.getByRole("alertdialog"));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Request taken back"));
  // It is over, so the list of what waits and works no longer shows it.
  expect(screen.queryByRole("listitem")).toBeNull();
});

test("a failed send says why and leaves the request", async () => {
  show([agents]);
  api.sendAccessRequest.mockRejectedValue(new Error("Approve it for your agent."));
  press("Send", await screen.findByRole("listitem"));
  await waitFor(() => expect(warned).toHaveBeenCalledWith("Approve it for your agent."));
  expect(screen.getByRole("button", { name: "Send" })).toBeEnabled();
});

test("access that runs is extended by a new request, or ended now", async () => {
  show([mine]);
  fireEvent.click(await screen.findByRole("button", { name: /Set up the new checkout/ }));
  expect(screen.getByText("As an admin of the project")).toBeVisible();
  press("Ask for more time");
  fireEvent.change(screen.getByLabelText("Why"), { target: { value: "not done yet" } });
  await choose("For how long, from the approval", "3 days");
  api.askForMoreTime.mockResolvedValue({ ...mine, id: "acr_new", state: "open", extends_id: mine.id });
  press("Ask");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Asked for more time"));
  expect(api.askForMoreTime).toHaveBeenCalledWith(mine.id, { minutes: 4320, reason: "not done yet" });
  expect(screen.getAllByRole("listitem")).toHaveLength(2);

  fireEvent.click(within(screen.getByRole("region", { name: "Has access now" })).getByRole("button"));
  press("End access now");
  api.endRequestedAccess.mockRejectedValueOnce(new Error("Try again."));
  press("End access", screen.getByRole("alertdialog"));
  await waitFor(() => expect(warned).toHaveBeenCalledWith("Try again."));
  api.endRequestedAccess.mockResolvedValue({ ...mine, state: "ended", can_end: false });
  press("End access", screen.getByRole("alertdialog"));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Ended your access"));
});

test("a link opens the request it names: to answer, to read, or to say it is not there", async () => {
  api.getAccessRequest.mockResolvedValueOnce(dana);
  const first = show([], { focus: dana.id });
  expect(await screen.findByRole("dialog", { name: "Give Dana Cohen access?" })).toBeVisible();
  first.unmount();
  api.getAccessRequest.mockResolvedValueOnce(mine);
  const second = show([], { focus: mine.id });
  expect(await screen.findByRole("button", { name: "End access now" })).toBeVisible();
  second.unmount();
  api.getAccessRequest.mockRejectedValueOnce(Object.assign(new Error("Resource not found"), { status: 404 }));
  const third = show([], { focus: "acr_other" });
  await waitFor(() => expect(warned).toHaveBeenLastCalledWith(expect.stringMatching(/isn't in this workspace/)));
  third.unmount();
  // Any other failure says what it is, so nobody takes the request for gone.
  api.getAccessRequest.mockRejectedValueOnce(new Error("The server could not be reached."));
  show([], { focus: dana.id });
  await waitFor(() => expect(warned).toHaveBeenLastCalledWith("The server could not be reached."));
});

test("the list filters by whose it is and by state, and follows changes", async () => {
  const { load } = show([dana, { ...mine, id: "acr_old", state: "denied", can_end: false }]);
  await screen.findByRole("listitem");
  expect(screen.queryByText("Denied")).toBeNull();
  await choose("State", "Over");
  expect(screen.getByText("Denied")).toBeVisible();
  await choose("Whose", "For me to answer");
  await waitFor(() => expect(load).toHaveBeenLastCalledWith("approval"));
  await choose("State", "All");
  fireEvent.change(await screen.findByLabelText("Search requests"), { target: { value: "nothing like it" } });
  expect(await screen.findByText("No request matches")).toBeVisible();
  const calls = load.mock.calls.length;
  act(() => refreshNow());
  await waitFor(() => expect(load.mock.calls.length).toBe(calls + 1));
});

test("a list that cannot be read says why, until it can", async () => {
  const load = vi.fn(async () => [dana]);
  load.mockRejectedValueOnce(new Error("The server is busy."));
  show([], { load });
  expect(await screen.findByRole("alert")).toHaveTextContent("The server is busy.");
  act(() => refreshNow());
  expect(await screen.findByRole("listitem")).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("asking: chosen secrets, a length production allows, and a reason", async () => {
  show([]);
  press("Ask for access");
  const form = screen.getByRole("form", { name: "Ask for access" });
  press("Next", form);
  expect(await within(form).findByRole("alert")).toHaveTextContent("Choose at least one secret.");
  await choose("Environment", "development");
  fireEvent.click(within(form).getAllByRole("checkbox")[0]!);
  await choose("Environment", "production");
  // Another environment has other secrets, so nothing is chosen any more.
  expect(within(form).queryByText("1 secret chosen.")).toBeNull();
  fireEvent.change(within(form).getByLabelText("Search secrets"), { target: { value: "database_url" } });
  fireEvent.click(within(form).getByRole("checkbox", { name: "DATABASE_URL" }));
  press("Next", form);
  expect(within(form).getByText("Production is given for a day at most.")).toBeVisible();
  fireEvent.click(within(form).getByRole("radio", { name: /Use and change/ }));
  fireEvent.change(within(form).getByLabelText("Why"), { target: { value: "  " } });
  press("Ask", form);
  expect(api.askForAccess).not.toHaveBeenCalled();
  fireEvent.change(within(form).getByLabelText("Why"), { target: { value: "the move" } });
  api.askForAccess.mockRejectedValueOnce(new Error("You have this access already."));
  press("Ask", form);
  expect(await within(form).findByText("You have this access already.")).toBeVisible();
  api.askForAccess.mockResolvedValue({ ...dana, can_approve: false, can_deny: false });
  press("Ask", form);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Asked for access"));
  const key = secrets.find((s) => s.project === "acme-api" && s.env === "production" && s.name === "DATABASE_URL")!;
  expect(api.askForAccess).toHaveBeenLastCalledWith({
    project_id: "acme-api",
    environment_id: "production",
    secret_ids: [key.id],
    can_change: true,
    minutes: 1440,
    reason: "the move",
  });
});

test("asking from a secret's row starts with that secret, and a whole environment names none", async () => {
  const key = secrets.find((s) => s.project === "billing")!;
  show([], { ask: { secret: key.id } });
  const form = screen.getByRole("form", { name: "Ask for access" });
  expect(within(form).getByText("1 secret chosen.")).toBeVisible();
  fireEvent.click(within(form).getByRole("radio", { name: /The whole environment/ }));
  press("Next", form);
  fireEvent.change(within(form).getByLabelText("Why"), { target: { value: "all of it" } });
  api.askForAccess.mockResolvedValue(undefined);
  press("Ask", form);
  await waitFor(() => expect(api.askForAccess).toHaveBeenCalled());
  expect(api.askForAccess.mock.calls[0]![0]).not.toHaveProperty("secret_ids");
  expect(location.hash).toBe("#/approvals");
});

test("requests are grouped by whose turn it is, and the panel tells what happened", async () => {
  const denied: AccessRequest = {
    ...dana,
    id: "acr_no",
    state: "denied",
    can_approve: false,
    can_deny: false,
    user_name: "Lior Katz",
    decided_by_name: "Dana Cohen",
    decided_at: "2026-12-30T08:00:00Z",
    basis: "project_admin",
    note: "Use the copy",
  };
  const others: AccessRequest = { ...dana, id: "acr_other", can_approve: false, can_deny: false, user_name: "Noam" };
  // Newest first from the API, whoever has to act.
  show([denied, others, mine, github, dana]);
  await choose("State", "All");
  const groups = await screen.findAllByRole("region");
  expect(groups.map((g) => [g.getAttribute("aria-label"), within(g).getAllByRole("listitem").length])).toEqual([
    ["Waits for you", 2],
    ["Waits for someone else", 1],
    ["Has access now", 1],
    ["Over", 1],
  ]);
  fireEvent.click(within(groups[3]!).getByRole("button", { name: /Lior Katz/ }));
  const panel = await screen.findByRole("dialog");
  for (const said of ["Lior Katz asked", "Dana Cohen denied it", "As an admin of the project", "“Use the copy”"])
    expect(within(panel).getByText(said)).toBeVisible();
});

test("a long request can be given for any shorter length, from a list", async () => {
  show([{ ...dana, minutes: 43_200, longest_minutes: 43_200 }]);
  press("Approve", await screen.findByRole("listitem"));
  await choose("Give it for", "4 hours");
  expect(screen.getByRole("combobox", { name: "Give it for" })).toHaveTextContent("4 hours");
});

test("the answer's window says whose agent asks, by who the viewer is and not by a name", async () => {
  const theirs: AccessRequest = { ...github, user_name: "You", can_withdraw: false };
  show([theirs]);
  press("Approve", await screen.findByRole("listitem"));
  expect(screen.getByRole("dialog", { name: "Give release-notes access?" })).toHaveTextContent("Agent of You.");
  cleanup();
  show([{ ...theirs, user_name: "Dana Cohen", can_withdraw: true }]);
  expect(await screen.findByText(/^Your agent · asked/)).toBeVisible();
});

test("a request the viewer may only deny waits for someone else, who can say yes", async () => {
  show([{ ...github, state: "open", can_approve: false, can_deny: true }]);
  const group = await screen.findByRole("region", { name: "Waits for someone else" });
  expect(within(group).getByText(/Waits for a steward/)).toBeVisible();
});

test("long access shows its date, and only the last day counts down", async () => {
  const ends = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
  show([
    { ...mine, id: "acr_long", ends_at: ends(30) },
    { ...mine, id: "acr_short", ends_at: ends(0.2) },
  ]);
  const [long, short] = await screen.findAllByRole("listitem");
  expect(within(long!).getByText("Has access")).toBeVisible();
  expect(within(short!).queryByText("Has access")).toBeNull();
  for (const row of [long!, short!]) expect(within(row).getByText(/^Until /)).toBeVisible();
});

test("a card says who is asked first and when the others are, to each in their own words", async () => {
  const asked: AccessRequest = {
    ...dana,
    asked_first: "usr_maya",
    asked_first_name: "Maya Levin",
    others_asked_at: "2026-12-31T12:48:00Z",
  };
  const saved = account.userId;
  const line = async (viewer: string, r: AccessRequest, said: string | RegExp) => {
    account.userId = viewer;
    show([r]);
    expect(await screen.findByText(said)).toBeVisible();
    cleanup();
  };
  const theirs = { ...asked, can_approve: false, can_deny: false };
  const later = /Everyone else who can approve it is asked Dec 31, 2026/;
  try {
    await line(dana.user_id!, theirs, /^Waits for Maya Levin, your manager\./);
    await line("usr_maya", asked, /^You are asked first, as their manager\./);
    await line("usr_admin", asked, /^Waits for Maya Levin, their manager\./);
    await line("usr_admin", asked, later);
    // The others were asked, or nobody was asked before them.
    await line(
      "usr_admin",
      { ...asked, others_asked_at: null },
      "Waits for Maya Levin and everyone else who can approve it",
    );
    await line("usr_admin", { ...theirs, asked_first: null, asked_first_name: null }, /Waits for an admin/);
  } finally {
    account.userId = saved;
  }
});
