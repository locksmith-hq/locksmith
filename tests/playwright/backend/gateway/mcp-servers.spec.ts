// A workspace connects a third-party MCP server; agents reach it through the gateway at `/mcp/upstream/<slug>`. The
// gateway signs in to the server with the workspace's secret, and shows agents only the tools the access allows.
import { AgentClient, expect, test } from "../../fixtures/agents";

test("an agent calls a reviewed read tool, the server gets the workspace's credential, destructive tools stay hidden", async ({
  workspace,
  gateways,
  mcpUpstream,
}) => {
  const value = `e2e-mcp-${test.info().testId}`;
  const secret = await workspace.secret("MCP_TOKEN", value);
  const server = await workspace.mcpServer(mcpUpstream.url, secret);
  const agent = await workspace.agent();
  const client = new AgentClient(gateways.a, agent.token, `/mcp/upstream/${server.slug}`);

  // Unreviewed tools are hidden; listing them makes the gateway record what the server offers.
  await expect.poll(() => client.tools().catch(() => ["unavailable"]), { timeout: 30_000 }).toEqual([]);
  await expect
    .poll(() => workspace.seenTools(server.id))
    .toEqual(expect.arrayContaining(["echo", "delete_repository"]));
  await workspace.toolRisk(server.id, "echo", "read");
  await workspace.toolRisk(server.id, "delete_repository", "destructive");
  await expect.poll(() => client.tools(), { timeout: 30_000 }).toEqual(["echo"]);

  // The fake server serves the whole worker: count this test's calls from here (a worker runs one test at a time).
  const before = mcpUpstream.calls("echo");
  const deletes = mcpUpstream.calls("delete_repository");
  const r = await client.call("echo", { text: "hello" });
  expect(r).toMatchObject({ ok: true, text: "hello" });
  expect(mcpUpstream.calls("echo")).toBe(before + 1);
  expect(mcpUpstream.lastCallAuthorized("echo", `Bearer ${value}`), "the server's credential").toBe(true);

  expect(await client.call("delete_repository", {})).toMatchObject({
    ok: false,
    code: expect.stringMatching(/^protocol:/),
  });
  expect(mcpUpstream.calls("delete_repository")).toBe(deletes);
  await client.close();
});
