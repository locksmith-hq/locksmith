import { afterEach, expect, test, vi } from "vitest";
import { createClient } from "./index";
import { mcpClients, mcpToolSettings } from "./fixtures";

const B = "http://cp.test";
const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));

afterEach(() => vi.unstubAllGlobals());

test("listMcpTools unwraps items and sends the org header", async () => {
  const f = vi.fn().mockReturnValue(json({ items: mcpToolSettings }));
  vi.stubGlobal("fetch", f);
  expect(await createClient("org1", B).listMcpTools()).toEqual(mcpToolSettings);
  const [url, init] = f.mock.calls[0] as [string, RequestInit];
  expect(url).toBe(`${B}/v1/mcp/tools`);
  const h = init.headers as Record<string, string>;
  expect(h["x-locksmith-dev-org"]).toBe("org1");
  expect(h.authorization).toBeUndefined();
  expect(init.cache).toBe("no-store");
});

test("setMcpTool PUTs the switch and returns the tool", async () => {
  const f = vi.fn().mockReturnValue(json({ ...mcpToolSettings[1], enabled: false, overridden: false }));
  vi.stubGlobal("fetch", f);
  const t = await createClient("org1", B).setMcpTool("hub", "revoke_grant", false);
  expect(t.enabled).toBe(false);
  const [url, init] = f.mock.calls[0] as [string, RequestInit];
  expect(url).toBe(`${B}/v1/mcp/tools/hub/revoke_grant`);
  expect(init.method).toBe("PUT");
  expect(init.body).toBe(JSON.stringify({ enabled: false }));
});

test("listMcpClients follows cursors", async () => {
  const f = vi
    .fn()
    .mockReturnValueOnce(json({ items: [mcpClients[0]], next: "c1" }))
    .mockReturnValueOnce(json({ items: [mcpClients[1]] }));
  vi.stubGlobal("fetch", f);
  expect(await createClient("org1", B).listMcpClients()).toEqual(mcpClients);
  expect(f.mock.calls[1]?.[0]).toBe(`${B}/v1/mcp/clients?cursor=c1`);
});

test("revokeMcpClient POSTs to the revoke path; a 403 surfaces as ApiError", async () => {
  const f = vi
    .fn()
    .mockReturnValueOnce(json(mcpClients[1]))
    .mockReturnValueOnce(json({ title: "Forbidden", detail: "no" }, 403));
  vi.stubGlobal("fetch", f);
  const c = createClient("org1", B);
  expect((await c.revokeMcpClient("abc")).revoked_at).toBeDefined();
  expect(f.mock.calls[0]?.[0]).toBe(`${B}/v1/mcp/clients/abc/revoke`);
  expect((f.mock.calls[0]![1] as RequestInit).method).toBe("POST");
  await expect(c.revokeMcpClient("abc")).rejects.toMatchObject({ name: "ApiError", status: 403, message: "no" });
});

test("fixtures carry no token or value fields", () => {
  for (const o of [...mcpToolSettings, ...mcpClients]) {
    for (const k of Object.keys(o)) expect(k).not.toMatch(/value|token|secret|password|key$/i);
  }
});

test("a bearer token replaces the dev org header", async () => {
  const f = vi.fn().mockReturnValue(json({ items: [] }));
  vi.stubGlobal("fetch", f);
  await createClient("org1", B, () => "tok").listMcpTools();
  const h = (f.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
  expect(h.authorization).toBe("Bearer tok");
  expect(h["x-locksmith-dev-org"]).toBeUndefined();
});

test("204 deletes resolve to undefined", async () => {
  vi.stubGlobal("fetch", vi.fn().mockReturnValue(Promise.resolve(new Response(null, { status: 204 }))));
  await expect(createClient("org1", B).deleteAgent("a/b")).resolves.toBeUndefined();
});

test("the enrollment secret lives only in the returned object: no console output, no storage", async () => {
  const SECRET = ["fake", "enrollment", "value"].join("-");
  const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
  const setItem = vi.fn();
  vi.stubGlobal("localStorage", { setItem });
  vi.stubGlobal("sessionStorage", { setItem });
  vi.stubGlobal("fetch", vi.fn().mockReturnValue(json({ agent: { id: "a1" }, enrollment_secret: SECRET })));
  const c = createClient("org1", B);
  const out = (await c.createAgent({ name: "x" } as never)) as unknown as Record<string, unknown>;
  expect(JSON.stringify(out)).toContain(SECRET);
  for (const s of spies) expect(s).not.toHaveBeenCalled();
  expect(setItem).not.toHaveBeenCalled();
  // a second call does not return it from any cache
  vi.stubGlobal("fetch", vi.fn().mockReturnValue(json({ items: [] })));
  expect(JSON.stringify(await c.listAgents())).not.toContain(SECRET);
});

test("a relative base URL fetches the path on the page's own origin", async () => {
  const f = vi.fn().mockReturnValue(json({ items: [] }));
  vi.stubGlobal("fetch", f);
  await createClient("org1").listMcpClients();
  expect(f.mock.calls[0]?.[0]).toBe("/v1/mcp/clients");
});

test("MCP servers: tools, a risk review, a rule and an access check reach their routes", async () => {
  const f = vi
    .fn()
    .mockReturnValueOnce(json({ items: [{ name: "get_issue", risk: "unreviewed" }] }))
    .mockReturnValueOnce(json({ name: "get_issue", risk: "read" }))
    .mockReturnValueOnce(json({ id: "r1", subject_kind: "everyone" }, 201))
    .mockReturnValueOnce(json({ reachable: true, tools: [{ name: "get_issue", decision: "approve" }] }))
    .mockReturnValueOnce(Promise.resolve(new Response(null, { status: 204 })));
  vi.stubGlobal("fetch", f);
  const c = createClient("org1", B);
  expect((await c.listMcpServerTools("s1"))[0]?.name).toBe("get_issue");
  await c.reviewMcpTool("s1", "get_issue", "read");
  await c.createMcpRule("s1", { subject_kind: "everyone", tools: "all", effect: "allow" });
  expect((await c.checkMcpAccess("s1", "a1")).tools[0]?.decision).toBe("approve");
  await c.deleteMcpRule("s1", "r1");
  const calls = f.mock.calls.map(([url, init]) => `${(init as RequestInit).method} ${String(url).slice(B.length)}`);
  expect(calls).toEqual([
    "GET /v1/mcp-servers/s1/tools",
    "PUT /v1/mcp-servers/s1/tools/get_issue/risk",
    "POST /v1/mcp-servers/s1/rules",
    "GET /v1/mcp-servers/s1/check?agent_id=a1",
    "DELETE /v1/mcp-servers/s1/rules/r1",
  ]);
  expect(JSON.parse((f.mock.calls[1]![1] as RequestInit).body as string)).toEqual({ risk: "read" });
});

test("MCP access across servers: an agent, a map and the rules naming a project or me reach their routes", async () => {
  const f = vi
    .fn()
    .mockReturnValueOnce(json({ agent_id: "a1", servers: [] }))
    .mockReturnValueOnce(json({ servers: [], agents: [], cells: [], truncated: false }))
    .mockReturnValueOnce(json({ servers: [], agents: [], cells: [], truncated: false }))
    .mockReturnValueOnce(json({ items: [{ id: "r1" }] }))
    .mockReturnValueOnce(json({ items: [] }));
  vi.stubGlobal("fetch", f);
  const c = createClient("org1", B);
  expect((await c.getAgentMcpAccess("a1")).agent_id).toBe("a1");
  expect((await c.getMcpAccessMap()).truncated).toBe(false);
  await c.getMcpAccessMap({ projectId: "p1" });
  expect((await c.listMcpRulesNaming({ projectId: "p1" }))[0]?.id).toBe("r1");
  await c.listMcpRulesNaming({ mine: true });
  const calls = f.mock.calls.map(([url, init]) => `${(init as RequestInit).method} ${String(url).slice(B.length)}`);
  expect(calls).toEqual([
    "GET /v1/mcp-access/agents/a1",
    "GET /v1/mcp-access/map",
    "GET /v1/mcp-access/map?project_id=p1",
    "GET /v1/mcp-rules?project_id=p1",
    "GET /v1/mcp-rules?mine=true",
  ]);
});

test("setMcpServerIcon PUTs the logo, or null to remove it", async () => {
  const f = vi.fn().mockReturnValue(json({ id: "mcs_1", icon: null }));
  vi.stubGlobal("fetch", f);
  await createClient("org1", B).setMcpServerIcon("mcs_1", null);
  const [url, init] = f.mock.calls[0] as [string, RequestInit];
  expect(url).toBe(`${B}/v1/mcp-servers/mcs_1/icon`);
  expect(init.method).toBe("PUT");
  expect(init.body).toBe(JSON.stringify({ icon: null }));
});
