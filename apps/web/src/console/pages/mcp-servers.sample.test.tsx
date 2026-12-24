// The MCP servers pages without a control plane, on their own sample server, as an admin works through them: connect a
// server, review a tool, add and delete an exception, check an agent, change the settings, delete the server. One story
// in order: the sample keeps each change.
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { McpServers } from "./mcp-servers";

let say: ReturnType<typeof vi.fn<(note: string) => void>>;
let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  say = vi.fn();
  user = userEvent.setup({ pointerEventsCheck: 0 });
});
afterEach(() => {
  location.hash = "";
});
const open = (sub?: string) => {
  cleanup();
  render(<McpServers {...(sub ? { sub } : {})} say={say} />);
};
const pick = async (label: string | RegExp, option: string | RegExp) => {
  await user.click(await screen.findByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
};
const next = (form: HTMLElement) => user.click(within(form).getByRole("button", { name: "Next" }));
const GITHUB = "srv-github";

test("a custom server is added with the access chosen, and its exceptions open next", async () => {
  open();
  await user.click(await screen.findByRole("button", { name: /Add server/ }));
  const panel = await screen.findByRole("dialog", { name: "Add an MCP server" });
  await user.click(within(panel).getByRole("button", { name: /Custom server/ }));
  const form = await screen.findByRole("form", { name: "Add a custom server" });
  // Nothing is sent while a field is missing.
  await next(form);
  expect(within(form).getByLabelText("Name")).toBeInvalid();
  await user.type(within(form).getByLabelText("Name"), "Team notes");
  await user.type(within(form).getByLabelText("Address", { exact: true }), "https://mcp.notes.example/mcp");
  await next(form);
  await user.click(within(form).getByRole("radio", { name: "No sign-in" }));
  await next(form);
  await pick("Project admins may allow", "Queries and mutations");
  await pick("Users' agents, queries", "Allowed");
  await user.click(within(form).getByRole("button", { name: "Add server" }));
  await waitFor(() =>
    expect(say).toHaveBeenCalledWith(expect.stringMatching(/^Connected Team notes\. Users' agents: queries allowed/)),
  );
  expect(location.hash).toMatch(/srv-team-notes\/rules$/);
  open();
  expect(await screen.findByRole("link", { name: /Team notes/ })).toBeInTheDocument();
});

test("the list is searched by name and each row leads to its tabs", async () => {
  open();
  await screen.findByRole("link", { name: /Team notes/ });
  await user.type(screen.getByRole("searchbox", { name: "Search MCP servers" }), "github");
  expect(screen.queryByRole("link", { name: /Team notes/ })).toBeNull();
  for (const [action, tab] of [
    ["Tools", "tools"],
    ["Access rules", "rules"],
    ["Check access", "check"],
    ["Settings", "settings"],
  ] as const) {
    await user.click(screen.getByRole("button", { name: /GitHub/ }));
    await user.click(await screen.findByRole("menuitem", { name: action }));
    expect(location.hash).toMatch(new RegExp(`/${GITHUB}/${tab}$`));
  }
});

test("reviewing a tool sets its kind and takes it off what waits for a review", async () => {
  open(`${GITHUB}/tools`);
  await pick("Operation of run_workflow", "Mutation");
  await waitFor(() => expect(say).toHaveBeenCalledWith("run_workflow is now a mutation tool"));
  await pick("Operation of run_workflow", "Clear review");
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("run_workflow is back to not reviewed"));
  // It is not set again, because its server gave no hint to go by.
  expect(screen.getByRole("combobox", { name: "Operation of run_workflow" })).toHaveTextContent("Not set");
});

test("an exception for one agent on named tools is added, decides for that agent, and is deleted", async () => {
  open(`${GITHUB}/rules`);
  await user.click(await screen.findByRole("button", { name: /Add an exception/ }));
  const form = await screen.findByRole("form", { name: "Add an exception" });
  await pick("Agent", "claude-laptop");
  await user.click(within(form).getByRole("radio", { name: "Specific tools" }));
  await user.click(within(form).getByRole("checkbox", { name: /get_issue/ }));
  await next(form);
  await user.click(within(form).getByRole("radio", { name: /^Deny/ }));
  await user.click(within(form).getByRole("checkbox", { name: /^Always deny/ }));
  await user.type(within(form).getByLabelText("Reason"), "Not this laptop");
  await next(form);
  await user.click(within(form).getByRole("button", { name: "Add exception" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith(expect.stringMatching(/^Deny: get_issue for .*claude-laptop/)));
  const row = () =>
    within(screen.getByRole("table", { name: "Exceptions" }))
      .getAllByRole("row")
      .find((r) => r.textContent!.includes("Not this laptop"));
  expect(row()).toBeDefined();

  open(`${GITHUB}/check`);
  await screen.findByText("What does");
  await user.click(document.querySelector("#check-agent")!);
  await user.click(await screen.findByRole("option", { name: "claude-laptop" }));
  const checked = await screen.findByRole("table", { name: /What .* gets/ });
  const issue = within(checked)
    .getAllByRole("row")
    .find((r) => r.textContent!.includes("get_issue"))!;
  expect(issue).toHaveTextContent(/Hidden|Denied/);

  open(`${GITHUB}/rules`);
  await screen.findByText(/Not this laptop/);
  await user.click(within(row()!).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: "Delete" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Exception deleted. The gateway applies it within seconds."));
  await waitFor(() => expect(row()).toBeUndefined());
});

test("an exception can go by kind, for a user's or a project's agents", async () => {
  for (const [who, box, kind] of [
    ["A user's agents", "User", "Queries and mutations"],
    ["A project's agents", "Project", "Queries only"],
  ] as const) {
    open(`${GITHUB}/rules`);
    await user.click(await screen.findByRole("button", { name: /Add an exception/ }));
    const form = await screen.findByRole("form", { name: "Add an exception" });
    await pick("For", who);
    await user.click(await screen.findByRole("combobox", { name: box }));
    await user.click((await screen.findAllByRole("option"))[0]!);
    await pick("Kind of tools", kind);
    await next(form);
    await next(form);
    await user.click(within(form).getByRole("button", { name: "Add exception" }));
    await waitFor(() =>
      expect(say).toHaveBeenLastCalledWith(expect.stringContaining(`Allow: ${kind.toLowerCase()} for `)),
    );
  }
});

test("a group exception the plan does not have is never sent", async () => {
  open(`${GITHUB}/rules`);
  await user.click(await screen.findByRole("button", { name: /Add an exception/ }));
  await pick("For", /A group's agents/);
  expect(screen.queryByRole("button", { name: "Next" })).toBeNull();
  expect(screen.getByRole("button", { name: "Add exception" })).toBeDisabled();
});

test("settings are saved together, can be undone, and turn the server off", async () => {
  open("srv-team-notes/settings");
  const form = await screen.findByRole("form", { name: "Server settings" });
  const name = within(form).getByLabelText("Name");
  const save = within(form).getByRole("button", { name: "Save changes" });
  expect(save).toBeDisabled();
  await user.type(name, " 2");
  await user.click(within(form).getByRole("button", { name: "Undo" }));
  expect(name).toHaveValue("Team notes");
  await user.type(name, " archive");
  // Links ask for the hosts they may open.
  await user.click(within(form).getByRole("switch", { name: "Links" }));
  await user.click(save);
  expect(say).not.toHaveBeenCalled();
  await user.type(form.querySelector("#mcp-link-hosts")!, "auth.notes.example");
  await user.click(save);
  await waitFor(() => expect(say).toHaveBeenCalledWith("Saved Team notes archive"));
  await user.click(screen.getByRole("switch", { name: "Server on" }));
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("Team notes archive is off: agents lose its tools at once"));
});

test("an admin keeps calls running on a kind of change, and holds or frees some agents", async () => {
  open(`${GITHUB}/settings`);
  const card = async () => screen.findByRole("region", { name: "When a tool changes" });
  for (const kind of ["Description", "Breaking schema change", "Server hints"])
    expect(within(await card()).getByRole("combobox", { name: `${kind}: what happens` })).toHaveTextContent(
      "Hold calls",
    );
  await pick("Description: what happens", "Keep running");
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("Description: keep running on GitHub"));
  await waitFor(async () =>
    expect(within(await card()).getByRole("combobox", { name: /^Description/ })).toHaveTextContent("Keep running"),
  );

  await user.click(within(await card()).getByRole("button", { name: "Add a change exception" }));
  const form = await screen.findByRole("form", { name: "Add a change exception" });
  const add = within(form).getByRole("button", { name: "Add exception" });
  await user.click(add);
  expect(within(form).getByText("Choose who the exception is for.")).toBeInTheDocument();
  await pick("Agent", "ci-deploy");
  await user.click(add);
  expect(within(form).getByText("There is already an exception for them.")).toBeInTheDocument();
  // A group's exception is part of a plan the sample does not have.
  await pick("For", /A group's agents/);
  expect(add).toBeDisabled();
  await pick("For", "All users' agents");
  // It starts as the opposite of the server's setting.
  expect(within(form).getByRole("combobox", { name: "Description" })).toHaveTextContent("Hold calls");
  expect(within(form).getByRole("combobox", { name: "Server hints" })).toHaveTextContent("Keep running");
  await user.click(add);
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("Exception added"));
  const row = () => screen.getByRole("row", { name: /^All users' agents/ });
  await waitFor(() => expect(row()).toBeInTheDocument());

  await user.click(within(row()).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: "Change" }));
  await pick("Server hints", "Hold calls");
  await user.click(screen.getByRole("button", { name: "Save exception" }));
  await waitFor(() => expect(row()).toHaveTextContent(/Hold calls.*Keep running.*Hold calls/));
  await user.click(within(row()).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: "Delete" }));
  await waitFor(() => expect(say).toHaveBeenLastCalledWith("Exception deleted for all users' agents"));
  await waitFor(() => expect(screen.queryByRole("row", { name: /^All users' agents/ })).toBeNull());
});

test("Check now says whether the server answered", async () => {
  open(`${GITHUB}/tools`);
  await user.click(await screen.findByRole("button", { name: /Check now|Check connection/ }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("GitHub answered"));
});

test("the connection test on Settings checks the sign-in, then counts the tools", async () => {
  open(`${GITHUB}/settings`);
  await user.click(await screen.findByRole("button", { name: "Test connection" }));
  const test = screen.getByRole("region", { name: "Test GitHub" });
  await waitFor(() => expect(within(test).getByRole("status")).toHaveTextContent("Connected"));
  expect(test).toHaveTextContent(/Tools \d+ listed/);
});

test("a deleted server is gone from the list, and its address says so", async () => {
  open("srv-team-notes/settings");
  await user.click(await screen.findByRole("button", { name: "Delete server" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Deleted Team notes archive. Agents lost its tools."));
  open();
  await screen.findByRole("link", { name: /GitHub/ });
  expect(screen.queryByRole("link", { name: /Team notes/ })).toBeNull();
  open("srv-team-notes/tools");
  expect(await screen.findByText("That MCP server is gone.")).toBeInTheDocument();
});
