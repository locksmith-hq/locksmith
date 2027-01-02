// Who may use the tools of an MCP server, with and without the paid pages.
import { expect, test, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { McpServers, fake, rule } from "./mcp-servers.fixture";
import type { ReactNode } from "react";
import type { McpRule } from "@locksmith/control-plane-client";

test("the access tab shows the default access and the exceptions in one table", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  const defaults = await screen.findByRole("table", { name: "Default access" });
  expect(within(defaults).getAllByText("Hidden").length).toBe(6);
  const table = await screen.findByRole("table", { name: "Exceptions" });
  const row = within(table).getAllByRole("row")[1]!;
  expect(within(row).getByText("Every agent")).toBeTruthy();
  expect(within(row).getByText("Allow")).toBeTruthy();
  expect(within(row).getByText(/Queries only/)).toBeTruthy();
  expect(within(row).getByText(/Reading is fine/)).toBeTruthy();
  expect(screen.queryByRole("tablist")).toBeNull();
});

test("changing the defaults opens a centered form that previews who gains and loses tools", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Change defaults" }));
  const form = await screen.findByRole("form", { name: "Default access" });
  expect(within(form).getByRole("button", { name: "Save defaults" })).toBeDisabled();
  fireEvent.keyDown(within(form).getByRole("combobox", { name: "Users' agents, queries" }), { key: "ArrowDown" });
  fireEvent.click(await screen.findByRole("option", { name: "Allowed" }));
  await waitFor(() =>
    expect(fake.previewMcpAccess).toHaveBeenCalledWith(
      "s1",
      expect.objectContaining({
        default_access: expect.objectContaining({ user_agents: expect.objectContaining({ read: "allow" }) }),
      }),
    ),
  );
  expect(await within(form).findByText("1 agent: 1 tool opens.")).toBeTruthy();
  fireEvent.click(within(form).getByRole("button", { name: "Save defaults" }));
  await waitFor(() =>
    expect(fake.updateMcpServer).toHaveBeenCalledWith(
      "s1",
      expect.objectContaining({ default_access: expect.any(Object) }),
    ),
  );
});

test("the exception form asks who it is for before it calls the API", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add an exception/ }));
  const form = await screen.findByRole("form", { name: "Add an exception" });
  fireEvent.click(within(form).getByRole("button", { name: "Next" }));
  expect(await within(form).findByText("Choose who the rule is for.")).toBeTruthy();
  expect(fake.createMcpRule).not.toHaveBeenCalled();
});

test("a group subject shows the Team plan notice instead of the rest of the form", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add an exception/ }));
  const form = await screen.findByRole("form", { name: "Add an exception" });
  fireEvent.keyDown(within(form).getByRole("combobox", { name: "For" }), { key: "ArrowDown" });
  fireEvent.click(await screen.findByRole("option", { name: /A group's agents/ }));
  expect(await within(form).findByText("Groups and project roles")).toBeTruthy();
  expect(within(form).getByRole("button", { name: "Add exception" })).toBeDisabled();
});

test("access is one tab, and an old link to the check opens it", async () => {
  render(<McpServers sub="s1/check" say={vi.fn()} />);
  expect(await screen.findByRole("table", { name: "Exceptions" })).toBeTruthy();
  expect(screen.getByRole("link", { name: /^Access/ })).toHaveAttribute("aria-current", "page");
  expect(screen.queryByRole("link", { name: "Check access" })).toBeNull();
});

test("a refused read shows the API's message", async () => {
  fake.getMcpServer.mockRejectedValueOnce(new Error("Only owners and admins may open this server."));
  render(<McpServers sub="s1/tools" say={vi.fn()} />);
  expect(await screen.findByText("Only owners and admins may open this server.")).toBeTruthy();
});

// The pages a paid build adds (../paid.ts): each slot shows its page only when one is registered.
const { paid } = await import("../paid");
const { PlanContext } = await import("../plans");
const { McpRequests } = await import("./mcp-servers");
const registered = (key: string, page: (p: Record<string, unknown>) => ReactNode) => {
  paid.pages[key] = page;
  return () => delete paid.pages[key];
};

test("a build with group rules shows its own form for a group subject on a plan with groups", async () => {
  const seen: Record<string, unknown>[] = [];
  const done = registered("mcp/group-rule", (p) => {
    seen.push(p);
    return (
      <button type="button" onClick={() => (p.onAdded as (r: McpRule) => void)({ ...rule, id: "r2" })}>
        Paid group form
      </button>
    );
  });
  try {
    render(
      <PlanContext.Provider value="Team">
        <McpServers sub="s1/rules" say={vi.fn()} />
      </PlanContext.Provider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: /Add an exception/ }));
    // The open form until a group is chosen.
    const form = await screen.findByRole("form", { name: "Add an exception" });
    fireEvent.keyDown(within(form).getByRole("combobox", { name: "For" }), { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: /A group's agents/ }));
    const box = await screen.findByRole("group", { name: "Add an exception" });
    expect(within(box).queryByRole("button", { name: "Add exception" })).toBeNull();
    expect(within(box).queryByRole("textbox", { name: "Group id" })).toBeNull();
    expect(within(box).queryByText("Groups and project roles")).toBeNull();
    expect(seen.at(-1)).toMatchObject({ serverId: "s1" });
    fireEvent.click(within(box).getByRole("button", { name: "Paid group form" }));
    await waitFor(() => expect(screen.queryByRole("group", { name: "Add an exception" })).toBeNull());
    expect(fake.createMcpRule).not.toHaveBeenCalled();
  } finally {
    done();
  }
});

test("on a plan without groups the group subject stays locked, even in a build with group rules", async () => {
  const done = registered("mcp/group-rule", () => <p>Paid group form</p>);
  try {
    render(<McpServers sub="s1/rules" say={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /Add an exception/ }));
    const form = await screen.findByRole("form", { name: "Add an exception" });
    fireEvent.keyDown(within(form).getByRole("combobox", { name: "For" }), { key: "ArrowDown" });
    fireEvent.click(await screen.findByRole("option", { name: /A group's agents/ }));
    expect(await within(form).findByText("Groups and project roles")).toBeTruthy();
    expect(screen.queryByText("Paid group form")).toBeNull();
  } finally {
    done();
  }
});

test("the Settings tab shows the steward page only in a build that has it", async () => {
  const { unmount } = render(<McpServers sub="s1/settings" say={vi.fn()} />);
  expect(await screen.findByRole("form", { name: "Server settings" })).toBeTruthy();
  expect(screen.queryByText(/Paid steward/)).toBeNull();
  unmount();
  const done = registered("mcp/server-steward", (p) => <p>Paid steward for {String(p.serverId)}</p>);
  try {
    render(<McpServers sub="s1/settings" say={vi.fn()} />);
    expect(await screen.findByText("Paid steward for s1")).toBeTruthy();
  } finally {
    done();
  }
});

test("the requests page is the paid inbox when a build has it, and says it is not here otherwise", async () => {
  const { unmount } = render(<McpRequests say={vi.fn()} />);
  expect(screen.getByText(/Requests are not part of this build/)).toBeTruthy();
  unmount();
  const done = registered("mcp/requests", (p) => <p>Paid inbox {String(p.sub ?? "")}</p>);
  try {
    render(
      <PlanContext.Provider value="Enterprise">
        <McpRequests sub="mrq_1" say={vi.fn()} />
      </PlanContext.Provider>,
    );
    expect(screen.getByText("Paid inbox mrq_1")).toBeTruthy();
    expect(screen.queryByText(/Requests are not part of this build/)).toBeNull();
  } finally {
    done();
  }
});

test("on a plan without requests the inbox says which plan has them, instead of forms the API refuses", async () => {
  const done = registered("mcp/requests", () => <p>Paid inbox</p>);
  try {
    render(
      <PlanContext.Provider value="Team">
        <McpRequests say={vi.fn()} />
      </PlanContext.Provider>,
    );
    expect(screen.getByText("MCP server requests and approvals")).toBeTruthy();
    expect(screen.queryByText("Paid inbox")).toBeNull();
  } finally {
    done();
  }
});
