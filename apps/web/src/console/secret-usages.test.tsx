import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

const usages = vi.fn();
const servers = vi.fn();
vi.mock("./live", () => ({
  send: (f: (r: unknown) => Promise<unknown>) => f({ secretUsages: usages, listMcpServers: servers }),
}));
vi.mock("./data", () => ({ viewer: () => ({ role: "Admin" }) }));

const { SecretUsages, countLine } = await import("./secret-usages");
const { McpAttention } = await import("./mcp-attention");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

test("the delete dialog lists what stops working and what goes with the secret", async () => {
  usages.mockResolvedValue([
    { kind: "mcp_server", ref_id: "s1", name: "GitHub", breaks: true, of_kind: 2 },
    { kind: "mcp_server", ref_id: "s2", name: "Linear", breaks: true, of_kind: 2 },
    { kind: "binding", ref_id: null, name: "deploy-bot", breaks: true, of_kind: 1 },
    { kind: "agent_grant", ref_id: null, name: "release-agent", breaks: false, of_kind: 1 },
    { kind: "share", ref_id: null, name: "For the auditor", breaks: false, of_kind: 1 },
  ]);
  render(<SecretUsages project="web" env="prod" secretId="sec1" />);
  expect(await screen.findByText("2 MCP servers and 1 binding will stop working")).toBeTruthy();
  expect(screen.getByText("1 agent grant and 1 share link will be removed")).toBeTruthy();
  expect(screen.getByRole("link", { name: "GitHub" }).getAttribute("href")).toBe("#/access/mcp-servers/s1/settings");
  expect(usages).toHaveBeenCalledWith("web", "prod", "sec1");
});

test("past the list's limit, the count says how many there are in all", async () => {
  usages.mockResolvedValue([
    { kind: "agent_grant", ref_id: null, name: "a1", breaks: false, of_kind: 200 },
    { kind: "agent_grant", ref_id: null, name: "a2", breaks: false, of_kind: 200 },
  ]);
  render(<SecretUsages project="web" env="prod" secretId="sec1" />);
  expect(await screen.findByText("2 of 200 agent grants will be removed")).toBeTruthy();
});

test("a secret nothing uses says so", async () => {
  usages.mockResolvedValue([]);
  render(<SecretUsages project="web" env="prod" secretId="sec1" />);
  expect(await screen.findByText("Nothing uses this secret right now.")).toBeTruthy();
});

test("when the check fails, the dialog says it could not tell", async () => {
  usages.mockRejectedValue(new Error("nope"));
  render(<SecretUsages project="web" env="prod" secretId="sec1" />);
  expect(await screen.findByText("We couldn't check what uses this secret")).toBeTruthy();
});

test("counts read as a sentence", () => {
  const u = (kind: "mcp_server" | "integration" | "share") => ({
    kind,
    ref_id: null,
    name: "x",
    breaks: true,
    of_kind: 1,
  });
  expect(countLine([u("mcp_server")])).toBe("1 MCP server");
  expect(countLine([u("mcp_server"), u("integration"), u("share"), u("share")])).toBe(
    "1 MCP server, 1 integration and 2 share links",
  );
});

test("home warns owners and admins about each server that needs a fix", async () => {
  servers.mockResolvedValue([
    { id: "s1", display_name: "GitHub", status: "active", enabled: true, auth: "oauth", secret_id: null },
    {
      id: "s2",
      display_name: "Linear",
      status: "needs_sign_in",
      enabled: true,
      auth: "secret_header",
      secret_id: null,
      credential_hidden: false,
      user_input: { forms: true, links: false, link_domains: [], dynamic_skills: false },
      when_tool_changes: { description: "hold", schema: "hold", hints: "hold", exceptions: [] },
      check_problem: null,
    },
    { id: "s3", display_name: "Docs", status: "paused", enabled: false, auth: "none", secret_id: null },
  ]);
  render(<McpAttention />);
  expect(await screen.findByText("Linear needs a fix")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Pick a secret" }).getAttribute("href")).toBe(
    "#/access/mcp-servers/s2/settings",
  );
  expect(screen.queryByText("GitHub")).toBeNull();
  expect(screen.queryByText("Docs")).toBeNull();
});

test("home shows nothing when every server works", async () => {
  servers.mockResolvedValue([{ id: "s1", display_name: "GitHub", status: "active", enabled: true }]);
  const { container } = render(<McpAttention />);
  await Promise.resolve();
  expect(container.textContent).toBe("");
});
