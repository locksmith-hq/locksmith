import type { McpRule, McpServer, McpServerTool } from "@locksmith/control-plane-client";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { members } from "../kit";

const server: McpServer = {
  id: "s1",
  slug: "github",
  display_name: "GitHub",
  catalog_key: "github",
  url: "https://api.githubcopilot.com/mcp/",
  auth: "secret_header",
  secret_id: "sec-gh",
  secret_version: 1,
  header: "Authorization",
  template: "Bearer {secret}",
  require_secret_grant: false,
  enabled: true,
  project_grant_max: "read",
  steward_group_id: null,
  created_by: null,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};
const tool = (name: string, risk: McpServerTool["risk"], more: Partial<McpServerTool> = {}): McpServerTool => ({
  name,
  title: null,
  read_only_hint: null,
  destructive_hint: null,
  risk,
  reviewed_by: null,
  reviewed_at: null,
  first_seen: "2026-12-01T00:00:00Z",
  last_seen: "2026-12-01T00:00:00Z",
  changed_at: null,
  ...more,
});
const rule: McpRule = {
  id: "r1",
  server_id: "s1",
  subject_kind: "everyone",
  subject_id: null,
  tools: "risk",
  risk_max: "read",
  tool_names: [],
  effect: "allow",
  expires_at: null,
  reason: "Reading is fine",
  created_by: null,
  created_at: "2026-12-01T00:00:00Z",
};

const fake = {
  listMcpCatalog: vi.fn(async () => [
    {
      catalog_key: "stripe",
      display_name: "Stripe",
      url: "https://mcp.stripe.com",
      auth: "secret_header" as const,
      header: "Authorization",
      template: "Bearer {secret}",
      docs_url: "https://docs.stripe.com/mcp",
      credential_hint: "A Stripe agent API key",
    },
  ]),
  listMcpServers: vi.fn(async () => [server]),
  getMcpServer: vi.fn(async () => server),
  updateMcpServer: vi.fn(async (_id: string, p: { enabled?: boolean | null }) => ({ ...server, ...p })),
  listMcpServerTools: vi.fn(async () => [
    tool("get_issue", "read", { read_only_hint: true }),
    tool("merge_pull_request", "unreviewed", { changed_at: "2026-12-09T00:00:00Z" }),
  ]),
  reviewMcpTool: vi.fn(async (_s: string, name: string, risk: McpServerTool["risk"]) => tool(name, risk)),
  listMcpRules: vi.fn(async () => [rule]),
  createMcpRule: vi.fn(async () => {
    throw Object.assign(new Error("Rules for a group are part of the Team plan"), {
      problem: { type: "urn:locksmith:problem:plan-feature" },
    });
  }),
  deleteMcpRule: vi.fn(async () => undefined),
  checkMcpAccess: vi.fn(async () => ({
    reachable: true,
    tools: [
      { name: "get_issue", decision: "allow" as const, rule_id: "r1", reason: null },
      { name: "merge_pull_request", decision: "hide" as const, rule_id: null, reason: "no_rule" },
    ],
  })),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  apiIdOf: (_: string, key: string) => `id-${key}`,
  apiNameOf: () => undefined,
}));

const { McpServers } = await import("./mcp-servers");

const role = members[0]!.role;
beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  members[0]!.role = role;
  location.hash = "";
});

test("the list shows catalog cards and connected servers; an admin turns a server off", async () => {
  const say = vi.fn();
  render(<McpServers say={say} />);
  expect(await screen.findByRole("button", { name: "Connect Stripe" })).toBeTruthy();
  expect(screen.getByRole("button", { name: /Add custom server/ })).toBeTruthy();
  expect(await screen.findByText("GitHub")).toBeTruthy();
  await waitFor(() => expect(fake.listMcpServerTools).toHaveBeenCalledWith("s1"));
  fireEvent.click(screen.getByRole("switch", { name: "GitHub on" }));
  await waitFor(() => expect(fake.updateMcpServer).toHaveBeenCalledWith("s1", { enabled: false }));
  expect(say).toHaveBeenCalledWith("GitHub is off: agents lose its tools at once");
});

test("a member sees the servers but no way to connect or switch them", async () => {
  members[0]!.role = "Member";
  render(<McpServers say={vi.fn()} />);
  expect(await screen.findByText("GitHub")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Connect Stripe" })).toBeNull();
  expect(screen.queryByRole("button", { name: /Add custom server/ })).toBeNull();
  expect(screen.getByRole("switch", { name: "GitHub on" })).toBeDisabled();
});

test("the tools tab puts unreviewed tools first, marks a changed description and shows hints as hints", async () => {
  render(<McpServers sub="s1/tools" say={vi.fn()} />);
  const table = await screen.findByRole("table");
  await waitFor(() => expect(within(table).getAllByRole("row")).toHaveLength(3));
  const rows = within(table).getAllByRole("row").slice(1);
  expect(within(rows[0]!).getByText("merge_pull_request")).toBeTruthy();
  expect(within(rows[0]!).getByText("Description changed")).toBeTruthy();
  expect(rows[0]!.getAttribute("data-unreviewed")).toBe("true");
  expect(within(rows[1]!).getByText("Says it only reads")).toBeTruthy();
  expect(screen.getByText(/1 tool not reviewed yet/)).toBeTruthy();
  expect(screen.getByRole("combobox", { name: "Risk of get_issue" })).toBeTruthy();
});

test("a member sees each tool's risk but cannot change it, and has no Settings tab", async () => {
  members[0]!.role = "Member";
  render(<McpServers sub="s1/tools" say={vi.fn()} />);
  expect(await screen.findByText("merge_pull_request")).toBeTruthy();
  expect(screen.queryByRole("combobox", { name: /Risk of/ })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Settings" })).toBeNull();
});

test("the rules tab groups rules by who they are for", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  const group = await screen.findByRole("region", { name: "Every agent" });
  expect(within(group).getByText("Allow")).toBeTruthy();
  expect(within(group).getByText(/Reviewed tools up to read/)).toBeTruthy();
  expect(within(group).getByText(/Reading is fine/)).toBeTruthy();
});

test("the rule form asks who the rule is for before it calls the API", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add a rule/ }));
  const form = await screen.findByRole("form", { name: "Add a rule" });
  fireEvent.click(within(form).getByRole("button", { name: "Add rule" }));
  expect(await within(form).findByText("Choose who the rule is for.")).toBeTruthy();
  expect(fake.createMcpRule).not.toHaveBeenCalled();
});

test("a group subject shows the Team plan notice instead of the rest of the form", async () => {
  render(<McpServers sub="s1/rules" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /Add a rule/ }));
  const form = await screen.findByRole("form", { name: "Add a rule" });
  fireEvent.keyDown(within(form).getByRole("combobox", { name: "For" }), { key: "ArrowDown" });
  fireEvent.click(await screen.findByRole("option", { name: /A group's agents/ }));
  expect(await within(form).findByText("Groups and project roles")).toBeTruthy();
  expect(within(form).getByRole("button", { name: "Add rule" })).toBeDisabled();
});

test("check access shows each tool's decision and the rule that decided", async () => {
  render(<McpServers sub="s1/check" say={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Check" }));
  const table = await screen.findByRole("table", { name: /What .* gets/ });
  expect(fake.checkMcpAccess).toHaveBeenCalledWith("s1", expect.stringMatching(/^id-/));
  const rows = within(table).getAllByRole("row").slice(1);
  expect(within(rows[0]!).getByText("Allowed")).toBeTruthy();
  expect(within(rows[0]!).getByText(/Allow: reviewed tools up to read, for every agent/)).toBeTruthy();
  expect(within(rows[1]!).getByText("Hidden")).toBeTruthy();
  expect(within(rows[1]!).getByText("No rule covers it.")).toBeTruthy();
});

test("a refused read shows the API's message", async () => {
  fake.getMcpServer.mockRejectedValueOnce(new Error("Only owners and admins may open this server."));
  render(<McpServers sub="s1/tools" say={vi.fn()} />);
  expect(await screen.findByText("Only owners and admins may open this server.")).toBeTruthy();
});
