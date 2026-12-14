import type { AgentMcpAccess, AuditEvent, McpAccessMap, McpRule } from "@locksmith/control-plane-client";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { members } from "../kit";

const servers: McpAccessMap["servers"] = [
  { server_id: "s1", slug: "github", display_name: "GitHub", catalog_key: "github", icon: null, serving: true },
  { server_id: "s2", slug: "linear", display_name: "Linear", catalog_key: null, icon: null, serving: false },
];
const map: McpAccessMap = {
  servers,
  agents: [
    { agent_id: "a1", name: "claude-laptop", person_id: "u1" },
    { agent_id: "a2", name: "ci-deploy", person_id: null },
  ],
  cells: [
    { agent_id: "a1", server_id: "s1", reachable: true, allow: 2, approve: 1, hidden: 3 },
    { agent_id: "a1", server_id: "s2", reachable: false, allow: 0, approve: 0, hidden: 4 },
    { agent_id: "a2", server_id: "s1", reachable: true, allow: 0, approve: 1, hidden: 5 },
    { agent_id: "a2", server_id: "s2", reachable: false, allow: 0, approve: 0, hidden: 4 },
  ],
  truncated: false,
};
const rule: McpRule = {
  id: "r1",
  server_id: "s1",
  subject_kind: "project",
  subject_id: "acme-api",
  tools: "risk",
  risk_max: "read",
  tool_names: [],
  effect: "allow",
  guardrail: false,
  expires_at: null,
  reason: null,
  created_by: null,
  created_at: "2026-12-01T00:00:00Z",
};
const access: AgentMcpAccess = {
  agent_id: "a1",
  servers: [
    {
      server: servers[0]!,
      reachable: true,
      tools: [
        { name: "get_issue", decision: "allow", rule_id: "r1", reason: null },
        { name: "merge_pull_request", decision: "approve", rule_id: "r1", reason: null },
        { name: "delete_repository", decision: "hide", rule_id: null, reason: "denied" },
      ],
    },
    { server: servers[1]!, reachable: false, tools: [] },
  ],
};
const ev = (id: string, kind: string, at: string, outcome: string, attrs: Record<string, string>): AuditEvent => ({
  id,
  seq: 1,
  at,
  kind,
  actor: "agent:a1",
  outcome,
  category: "gateway",
  target: null,
  digest: "",
  prev_digest: "",
  attrs: attrs as AuditEvent["attrs"],
});

const fake = {
  getMcpAccessMap: vi.fn(async (_scope?: { projectId?: string; mine?: boolean }) => map),
  listMcpRulesNaming: vi.fn(async (_scope: { projectId?: string; mine?: boolean }) => [rule]),
  getAgentMcpAccess: vi.fn(async (_id: string) => access),
  listMcpServers: vi.fn(async () => [{ id: "s1", slug: "github", display_name: "GitHub" }]),
  // One time for every event: two clock reads can land in different milliseconds and reorder the rows.
  mcpCallEvents: vi.fn(async (_f: unknown, _c: string | null, at = new Date().toISOString()) => ({
    items: [
      ev("e2", "mcp.upstream_call", at, "denied", {
        upstream: "github",
        tool: "delete_repository",
        decision: "deny",
        reason: "deny",
      }),
      ev("e1", "mcp.upstream_call", at, "pending", {
        upstream: "github",
        tool: "get_issue",
        decision: "allow",
      }),
      ev("e3", "mcp.upstream_outcome", at, "ok", { attempt_id: "e1" }),
    ],
    next: "older",
  })),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  apiIdOf: (_: string, key: string) => `id-${key}`,
  apiNameOf: (kind: string, id: string) => (kind === "agent" && id === "a1" ? "claude-laptop" : undefined),
}));

const { AccessMapPage, McpMine, ProjectMcp, McpActivity, AgentMcpAccessSection } = await import("./mcp-access");

const role = members[0]!.role;
beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  members[0]!.role = role;
});

test("the access map puts agents against servers, and a project narrows it", async () => {
  members[0]!.role = "Owner";
  render(<AccessMapPage say={vi.fn()} />);
  const table = await screen.findByRole("table", { name: "Agents by MCP servers" });
  const rows = within(table).getAllByRole("row");
  expect(within(rows[0]!).getByText("(off)")).toBeTruthy();
  expect(within(rows[1]!).getByText("2 allowed, 1 need approval")).toBeTruthy();
  expect(within(rows[2]!).getByText("1 need approval")).toBeTruthy();
  expect(within(rows[1]!).getByRole("link", { name: "claude-laptop" }).getAttribute("href")).toBe(
    "#/access/agents/claude-laptop",
  );
  expect(screen.getByText("2 agents reach at least one server; 0 reach none.")).toBeTruthy();
  expect(fake.getMcpAccessMap).toHaveBeenCalledWith(undefined);
});

test("a member is pointed to their own access, and the whole map is never read", async () => {
  members[0]!.role = "Member";
  render(<AccessMapPage say={vi.fn()} />);
  expect(screen.getByRole("link", { name: "My access" })).toBeTruthy();
  expect(fake.getMcpAccessMap).not.toHaveBeenCalled();
});

test("My access reads the caller's own map and the rules naming them", async () => {
  render(<McpMine say={vi.fn()} />);
  expect(await screen.findByRole("table", { name: "Your agents by MCP servers" })).toBeTruthy();
  expect(fake.getMcpAccessMap).toHaveBeenCalledWith({ mine: true });
  expect(fake.listMcpRulesNaming).toHaveBeenCalledWith({ mine: true });
  const rules = screen.getByRole("table", { name: "Rules that name you" });
  expect(within(rules).getByRole("link", { name: "GitHub" }).getAttribute("href")).toBe(
    "#/access/mcp-servers/s1/rules",
  );
});

test("a project's tab reads that project's agents and rules", async () => {
  render(<ProjectMcp project="acme-api" say={vi.fn()} />);
  expect(await screen.findByRole("table", { name: "Rules for acme-api" })).toBeTruthy();
  expect(screen.getByRole("table", { name: "Agents in acme-api by MCP servers" })).toBeTruthy();
  expect(fake.getMcpAccessMap).toHaveBeenCalledWith({ projectId: "id-acme-api" });
  expect(fake.listMcpRulesNaming).toHaveBeenCalledWith({ projectId: "id-acme-api" });
});

test("tool calls join outcomes, say why a call was refused, filter, and page back", async () => {
  render(<McpActivity sub="claude-laptop" say={vi.fn()} />);
  const table = await screen.findByRole("table", { name: "MCP tool calls" });
  expect(fake.mcpCallEvents).toHaveBeenCalledWith({ actor: ["agent:id-claude-laptop"] }, null);
  // The servers arrive after the calls; wait for them (and their logos) so the rows are final.
  await waitFor(() => expect(within(table).getAllByRole("link", { name: "GitHub" })).toHaveLength(2));
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(2);
  expect(within(rows[0]!).getByText("Refused")).toBeTruthy();
  expect(within(rows[0]!).getByText("A deny rule covers the tool.")).toBeTruthy();
  expect(within(rows[1]!).getByText("Done")).toBeTruthy();
  fireEvent.click(screen.getByRole("radio", { name: "Refused or failed" }));
  await waitFor(() => expect(within(table).getAllByRole("row")).toHaveLength(2));
  fireEvent.click(screen.getByRole("button", { name: "Show older calls" }));
  await waitFor(() =>
    expect(fake.mcpCallEvents).toHaveBeenLastCalledWith({ actor: ["agent:id-claude-laptop"] }, "older"),
  );
});

test("a held call says it was not run and points to the server's tools, where a review releases it", async () => {
  const at = new Date().toISOString();
  fake.mcpCallEvents.mockResolvedValueOnce({
    items: [
      ev("h1", "mcp.upstream_call", at, "denied", {
        upstream: "github",
        tool: "merge_pull_request",
        decision: "hold",
        reason: "hold",
      }),
    ],
    next: null as unknown as string,
  });
  render(<McpActivity sub="claude-laptop" say={vi.fn()} />);
  const table = await screen.findByRole("table", { name: "MCP tool calls" });
  await waitFor(() => expect(within(table).getAllByRole("link", { name: "GitHub" })).toHaveLength(1));
  const row = within(table).getAllByRole("row")[1]!;
  expect(within(row).getByText("Held")).toBeTruthy();
  expect(within(row).getByText(/Not run: the tool changed since its review, or a rule asks for approval/)).toBeTruthy();
  expect(within(row).getByRole("link", { name: "Review its tools" }).getAttribute("href")).toMatch(/s1\/tools$/);
  // A call held by an approve rule is released on the rules tab instead.
  expect(within(row).getByRole("link", { name: "its rules" }).getAttribute("href")).toMatch(/s1\/rules$/);
});

test("an agent's panel lists the servers it reaches and the tools it may call there", async () => {
  render(<AgentMcpAccessSection agent="claude-laptop" />);
  expect(await screen.findByText("What it may call now, on 1 server.")).toBeTruthy();
  expect(fake.getAgentMcpAccess).toHaveBeenCalledWith("id-claude-laptop");
  const tools = screen.getByRole("list", { name: "Tools on GitHub" });
  expect(within(tools).getAllByRole("listitem")).toHaveLength(2);
  expect(within(tools).getByText(/needs approval/)).toBeTruthy();
  expect(screen.queryByText("Linear")).toBeNull();
  expect(screen.getByRole("link", { name: "See its tool calls" }).getAttribute("href")).toBe(
    "#/access/mcp-activity/claude-laptop",
  );
});
