// Short-lived MCP credentials on the shared gateway (decision H1-2): an agent asks Smith MCP for a credential scoped
// to one secret, and any gateway of the deployment honours it, because the credential lives in the shared store.
import {
  AgentClient,
  Credential,
  expect,
  keys,
  newStoreKey,
  pttl,
  relay,
  storeKeys,
  test,
  type Bound,
} from "../../fixtures/agents";
import type { Gateway } from "../../fixtures/gateways";

const TOOL = "issue_short_lived_credential";

/** Issues one credential or fails the test with the refusal code. */
async function issued(r: Credential | string): Promise<Credential> {
  if (typeof r === "string") throw new Error(`refused: ${r}`);
  return r;
}

/** Polls a relay until it answers one of `refusals` (grants and blocks reach the gateways within seconds). */
const settlesTo = (probe: () => Promise<number>, refusals: number[]) =>
  expect
    .poll(
      async () => {
        const status = await probe();
        return refusals.includes(status) ? "refused" : status;
      },
      { timeout: 20_000, intervals: [500] },
    )
    .toBe("refused");

test("the tool is off until the workspace turns it on", async ({ bound, gateways }) => {
  const agent = bound.on(gateways.a);
  expect(await agent.tools()).not.toContain(TOOL);
  // A tool that is off is not there: the MCP layer answers "unknown tool" (invalid params).
  expect(await agent.issue(bound.secret.id, 60)).toBe("protocol:-32602");

  await bound.workspace.tool(TOOL, true);
  await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
});

test("a secret with no relay binding is refused, and nothing is stored", async ({ workspace, gateways }) => {
  const secret = await workspace.secret("UNBOUND_KEY", "e2e-unbound-value");
  const agent = await workspace.agent(secret);
  await workspace.tool(TOOL, true);
  const client = new AgentClient(gateways.a, agent.token);
  await expect.poll(() => client.issue(secret.id, 60), { timeout: 30_000 }).toBe("no_relay_binding");
  expect(await pttl(storeKeys(gateways.storeKey).agent(agent.uuid)), "no set for the agent").toBe(-2);
  await client.close();
});

test("issued on one gateway, the credential works on the other and carries the secret to the upstream", async ({
  bound,
  gateways,
  upstream,
}) => {
  await bound.workspace.tool(TOOL, true);
  const agent = bound.on(gateways.a);
  await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
  const cred = await issued(await agent.issue(bound.secret.id, 600));
  expect(cred.secret.startsWith("lsst_")).toBe(true);

  const path = `/short-lived/${test.info().testId}`;
  expect(await relay(gateways.b, cred, bound.uuid, bound.url(path))).toBe(200);
  expect(await relay(gateways.a, cred, bound.uuid, bound.url(path))).toBe(200);
  const seen = upstream.received(path);
  expect(seen).toHaveLength(2);
  // Compared, never printed.
  expect(seen.every((r) => r.headers["x-e2e"] === bound.value)).toBe(true);
  expect(seen.some((r) => JSON.stringify(r.headers).includes(cred.secret))).toBe(false);

  // The store holds the credential and the agent's set under names that are HMACs, each expiring with it.
  const at = storeKeys(gateways.storeKey);
  for (const key of [at.credential(cred), at.agent(bound.agent.uuid)]) {
    const ttl = await pttl(key);
    expect(ttl, key).toBeGreaterThan(0);
    expect(ttl, key).toBeLessThanOrEqual(600_000);
  }
  for (const plain of [bound.agent.id, bound.agent.uuid, cred.secret.slice(5)])
    expect(await keys(`ls:gw:v1:*${plain}*`)).toEqual([]);
});

test("a credential reaches only its own secret and host, and is no agent token", async ({ bound, gateways }) => {
  const other = await bound.workspace.secret("OTHER_KEY", "e2e-other-value");
  await bound.workspace.call("POST", `/v1/agents/${bound.agent.id}/grants`, { secret_id: other.id });
  await bound.workspace.tool(TOOL, true);
  const agent = bound.on(gateways.a);
  await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
  const cred = await issued(await agent.issue(bound.secret.id, 600));
  const otherUuid = await agent.secretUuid(other.name);
  const url = bound.url("/short-lived/scope");

  expect(await relay(gateways.b, cred, bound.uuid, "https://other.invalid/x"), "another host").toBe(403);
  expect(await relay(gateways.b, cred, otherUuid, url), "another secret").toBe(403);
  expect(await relay(gateways.b, new Credential(`lsst_${"A".repeat(43)}`), bound.uuid, url), "forged").toBe(401);
  const altered = cred.secret.slice(0, -1) + (cred.secret.endsWith("B") ? "C" : "B");
  expect(await relay(gateways.b, new Credential(altered), bound.uuid, url), "altered").toBe(401);
  const asToken = await fetch(`${gateways.a.url}/mcp`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${cred.secret}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  });
  expect(asToken.status, "a credential is no agent token").toBe(401);
});

test("an agent holds at most 16 live credentials, even when it asks in parallel", async ({ bound, gateways }) => {
  await bound.workspace.tool(TOOL, true);
  const agent = bound.on(gateways.b);
  await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
  const results = await Promise.all(Array.from({ length: 24 }, () => agent.issue(bound.secret.id, 60)));
  // Outcomes only, so a failure never prints a live credential.
  const outcomes = results.map((r) => (r instanceof Credential ? "ok" : r));
  expect(outcomes.filter((o) => o === "ok")).toHaveLength(16);
  expect(outcomes.filter((o) => o !== "ok")).toEqual(Array(8).fill("too_many_credentials"));
});

test("credentials outlive a gateway restart, and another deployment neither honours nor issues ours", async ({
  bound,
  gateways,
  startGateway,
}) => {
  await bound.workspace.tool(TOOL, true);
  const agent = bound.on(gateways.a);
  await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
  const cred = await issued(await agent.issue(bound.secret.id, 600));
  const url = bound.url("/short-lived/restart");

  // A gateway started after the credential was issued: the same deployment, so the same store key.
  const fresh = await startGateway();
  expect(await relay(fresh, cred, bound.uuid, url)).toBe(200);

  // Another deployment on the same Valkey, with its own store key.
  const foreign = await startGateway({ storeKey: newStoreKey() });
  expect(await relay(foreign, cred, bound.uuid, url)).toBe(401);
  const theirs = await issued(await bound.on(foreign).issue(bound.secret.id, 60));
  expect(await relay(gateways.a, theirs, bound.uuid, url)).toBe(401);
});

test.describe("a live credential stops working", () => {
  test.beforeEach(async ({ bound }) => bound.workspace.tool(TOOL, true));

  async function live(bound: Bound, gw: Gateway) {
    const agent = bound.on(gw);
    await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
    const cred = await issued(await agent.issue(bound.secret.id, 600));
    expect(await relay(gw, cred, bound.uuid, bound.url("/short-lived/live"))).toBe(200);
    return cred;
  }

  test("when its grant is removed", async ({ bound, gateways }) => {
    const cred = await live(bound, gateways.a);
    const r = await bound.workspace.call(
      "DELETE",
      `/v1/agents/${bound.agent.id}/grants/${bound.agent.grants.BOUND_KEY}`,
    );
    expect(r.ok()).toBe(true);
    await settlesTo(() => relay(gateways.b, cred, bound.uuid, bound.url("/x")), [403]);
  });

  test("when its agent is blocked", async ({ bound, gateways }) => {
    const cred = await live(bound, gateways.a);
    const r = await bound.workspace.call("PUT", `/v1/agents/${bound.agent.id}/block`, { duration: "1h" });
    expect(r.ok()).toBe(true);
    // Refused, not merely failed: an upstream 5xx or 429 must not pass for a block.
    await settlesTo(() => relay(gateways.b, cred, bound.uuid, bound.url("/x")), [401, 403]);
  });

  test("when its agent's MCP client is revoked, and the store keeps a revoke mark", async ({ bound, gateways }) => {
    const cred = await live(bound, gateways.a);
    const { items } = (await (await bound.workspace.call("GET", "/v1/mcp/clients")).json()) as {
      items: { id: string; client_id: string }[];
    };
    const row = items.find((c) => c.client_id === bound.agent.id);
    expect(row, "the agent's MCP client").toBeDefined();
    expect((await bound.workspace.call("POST", `/v1/mcp/clients/${row!.id}/revoke`, {})).ok()).toBe(true);
    await settlesTo(() => relay(gateways.b, cred, bound.uuid, bound.url("/x")), [401]);
    expect(await pttl(storeKeys(gateways.storeKey).revoked(bound.agent.uuid))).toBeGreaterThan(0);
  });

  test("when it expires", async ({ bound, gateways }) => {
    test.setTimeout(120_000);
    const agent = bound.on(gateways.a);
    await expect.poll(() => agent.tools(), { timeout: 30_000 }).toContain(TOOL);
    const cred = await issued(await agent.issue(bound.secret.id, 60));
    expect(await relay(gateways.b, cred, bound.uuid, bound.url("/x"))).toBe(200);
    await expect
      .poll(() => relay(gateways.b, cred, bound.uuid, bound.url("/x")), { timeout: 75_000, intervals: [5_000] })
      .toBe(401);
  });
});
