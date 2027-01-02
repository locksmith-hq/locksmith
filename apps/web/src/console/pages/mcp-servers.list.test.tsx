// The list of MCP servers and the details of one: who may switch, connect or ask for it, and how it is checked.
import { expect, test, vi } from "vitest";
import { McpServers, custom, fake, role, rule, server, subjectName, tool } from "./mcp-servers.fixture";
import { members } from "../kit";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";

test("a rule's subject reads as a person's or group's name, not an email or a raw id", () => {
  expect(subjectName("user", "usr_first")).toBe(members[0]!.name);
  expect(subjectName("group", "grp_billing")).toBe("Billing");
  // An id the console does not know (a group nobody is in yet) stays as the API gave it.
  expect(subjectName("group", "grp_unknown")).toBe("grp_unknown");
  expect(subjectName("user", "usr_gone")).toBe("usr_gone");
});

test("the list shows connected servers; an admin turns a server off", async () => {
  const say = vi.fn();
  render(<McpServers say={say} />);
  expect(await screen.findByRole("button", { name: /Add server/ })).toBeTruthy();
  expect(await screen.findByText("GitHub")).toBeTruthy();
  await waitFor(() => expect(fake.listMcpServerTools).toHaveBeenCalledWith("s1"));
  fireEvent.click(screen.getByRole("switch", { name: "GitHub on" }));
  await waitFor(() => expect(fake.updateMcpServer).toHaveBeenCalledWith("s1", { enabled: false }));
  expect(say).toHaveBeenCalledWith("GitHub is off: agents lose its tools at once");
});

test("the list says how many of a server's tools wait for a review", async () => {
  fake.listMcpServerTools.mockResolvedValueOnce([
    tool("get_issue", "read", { reviewed_at: "2026-12-01T00:00:00Z" }),
    tool("new_tool", "unreviewed"),
    tool("changed", "read", { reviewed_at: "2026-12-01T00:00:00Z", changed_at: "2026-12-02T00:00:00Z" }),
  ]);
  render(<McpServers say={vi.fn()} />);
  expect((await screen.findByRole("link", { name: "2 to review" })).getAttribute("href")).toMatch(/\/s1\/tools$/);
});

test("a member sees the servers but no way to connect or switch them", async () => {
  members[0]!.role = "Member";
  render(<McpServers say={vi.fn()} />);
  expect(await screen.findByText("GitHub")).toBeTruthy();
  await waitFor(() => expect(fake.listMcpServerTools).toHaveBeenCalledWith("s1"));
  expect(screen.queryByText(/to review/)).toBeNull();
  expect(screen.queryByRole("button", { name: /Add server/ })).toBeNull();
  expect(screen.getByRole("switch", { name: "GitHub on" })).toBeDisabled();
});

test("a member asks for access from the server's page, and whoever sets its rules does not", async () => {
  members[0]!.role = "Member";
  const { unmount } = render(<McpServers sub="s1/tools" say={vi.fn()} />);
  expect(await screen.findByRole("link", { name: "Ask for access" })).toHaveAttribute(
    "href",
    "#/approvals/ask/server/s1",
  );
  unmount();
  members[0]!.role = role;
  render(<McpServers sub="s1/tools" say={vi.fn()} />);
  expect(await screen.findByRole("button", { name: "Check now" })).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Ask for access" })).toBeNull();
});

test("an exception that an access request gave links to the request", async () => {
  fake.listMcpRules.mockResolvedValue([
    { ...rule, reason: null, expires_at: "2099-01-01T00:00:00Z", request_id: "q1" },
  ]);
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  expect(await screen.findByRole("link", { name: "Access request" })).toHaveAttribute("href", "#/approvals/q1");
  expect(screen.queryByText("No reason given")).toBeNull();
  fake.listMcpRules.mockResolvedValue([rule]);
});

test("a catalog server's settings show its company logo, with nothing to upload", async () => {
  render(<McpServers sub="s1/settings" say={vi.fn()} />);
  expect(await screen.findByText("GitHub's own logo, set by the catalog.")).toBeTruthy();
  // The logo and the name come before every other card of the tab.
  const name = screen.getByRole("textbox", { name: /^Name/ });
  for (const later of ["Turned on", "Delete this server"])
    expect(
      name.compareDocumentPosition(screen.getByText(later)) & Node.DOCUMENT_POSITION_FOLLOWING,
      later,
    ).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Upload picture|Change picture/ })).toBeNull();
});

test("an admin changes or removes a custom server's logo from its settings", async () => {
  fake.getMcpServer.mockResolvedValueOnce(custom);
  const say = vi.fn();
  render(<McpServers sub="s2/settings" say={say} />);
  expect(await screen.findByRole("button", { name: /Change picture/ })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(fake.setMcpServerIcon).toHaveBeenCalledWith("s2", null));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed the logo of Billing tools"));
});

test("each server shows its status; an admin checks it now and reads what failed", async () => {
  const say = vi.fn();
  render(<McpServers say={say} />);
  await waitFor(() => expect(screen.getAllByText("Connected").some((e) => e.closest("[data-slot=pill]"))).toBe(true));
  cleanup();
  render(<McpServers sub="s1/tools" say={say} />);
  fireEvent.click(await screen.findByRole("button", { name: "Check now" }));
  await waitFor(() => expect(fake.checkMcpServerConnection).toHaveBeenCalledWith("s1"));
  expect(
    await screen.findByText("Needs attention: 1 thing to fix", { selector: "[data-slot='alert-title']" }),
  ).toBeTruthy();
  expect(screen.getByText(/could not reach the server at that address/)).toBeTruthy();
  expect(say).toHaveBeenCalledWith("GitHub: Needs attention");
  // The fix sits beside the problem: another check.
  fireEvent.click(screen.getByRole("button", { name: "Check again" }));
  await waitFor(() => expect(fake.checkMcpServerConnection).toHaveBeenCalledTimes(2));
});

test("a connection test that fails says why and does not go on to the tools", async () => {
  render(<McpServers sub="s1/settings" say={vi.fn()} />);
  await screen.findByRole("form", { name: "Server settings" });
  fake.listMcpServerTools.mockClear();
  fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
  const test = screen.getByRole("region", { name: "Test GitHub" });
  await waitFor(() => expect(test.textContent).toContain("could not reach the server at that address"));
  expect(fake.listMcpServerTools).not.toHaveBeenCalled();
});

test("a paused server that answers passes the connection test, and one that does not still fails", async () => {
  const paused = { ...server, enabled: false, status: "paused" as const };
  fake.checkMcpServerConnection.mockResolvedValueOnce({ ...paused, check_problem: null });
  render(<McpServers sub="s1/settings" say={vi.fn()} />);
  await screen.findByRole("form", { name: "Server settings" });
  fireEvent.click(screen.getByRole("button", { name: "Test connection" }));
  const test = screen.getByRole("region", { name: "Test GitHub" });
  await waitFor(() => expect(test.textContent).toContain("3 listed"));
  fake.checkMcpServerConnection.mockResolvedValueOnce({ ...paused, check_problem: "its secret is gone" });
  fireEvent.click(screen.getByRole("button", { name: "Test again" }));
  await waitFor(() => expect(test.textContent).toContain("its secret is gone"));
});
