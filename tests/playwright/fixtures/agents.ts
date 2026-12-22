// The setup an agent test starts from, ready-made, so a spec holds only the behaviour it checks. Import `test` from
// here in place of @playwright/test:
//
//   test("…", async ({ bound, gateways }) => {
//     const agent = bound.on(gateways.a);              // the agent, connected to gateway A over MCP
//     expect(await relay(gateways.a, bound.agent.token, bound.uuid, bound.url("/x"))).toBe(200);
//   });
//
// Per worker (started once, stopped when the worker ends): `upstream`, an HTTPS echo service that records what reached
// it; `mcpUpstream`, a fake third-party MCP server (the SDK's server); and `gateways`, two shared-mode gateways (A and
// B) of one deployment on the stack's Valkey. On an install with a gateway of its own, both are that one.
// Per test: `workspace`, a new workspace through the API; `bound`, that workspace with a secret bound to `upstream`
// and an agent granted it; `startGateway`, more gateways (another deployment, a restart), stopped after the test.
import { createHash, createHmac, randomBytes } from "node:crypto";
import { AgentClient } from "./agent-client";
import { test as apiTest } from "./api";
import { newStoreKey, startGateway, type Gateway, type GatewayOptions } from "./gateways";
import { startEcho, startMcp, unseen, type McpUpstream, type Upstream } from "./mocks";
import { TARGET } from "../stacks/target";
import { Workspace, type Agent, type Secret } from "./workspace";

export type Deployment = { storeKey: string; a: Gateway; b: Gateway };

export type Bound = {
  workspace: Workspace;
  secret: Secret;
  /** The secret's value: compare with what reached `upstream`, never print it. */
  value: string;
  agent: Agent;
  /** The secret's uuid, as `/v1/relay` takes it. */
  uuid: string;
  /** An address on the bound upstream. */
  url: (path: string) => string;
  /** The agent, connected to `gateway` with its agent token. */
  on: (gateway: Gateway) => AgentClient;
};

export const test = apiTest.extend<
  {
    workspace: Workspace;
    bound: Bound;
    startGateway: (o?: Partial<GatewayOptions>) => Promise<Gateway>;
  },
  { upstream: Upstream; mcpUpstream: McpUpstream; gateways: Deployment }
>({
  upstream: [
    // oxlint-disable-next-line no-empty-pattern -- Playwright reads the fixtures a fixture needs from this pattern.
    async ({}, use) => {
      if (!TARGET.mocks) return use(unseen.upstream(TARGET.console));
      const { upstream, close } = await startEcho();
      await use(upstream);
      await close();
    },
    { scope: "worker", box: true },
  ],
  mcpUpstream: [
    // oxlint-disable-next-line no-empty-pattern -- Playwright reads the fixtures a fixture needs from this pattern.
    async ({}, use) => {
      if (!TARGET.mocks) return use(unseen.mcpUpstream);
      const { mcp, close } = await startMcp();
      await use(mcp);
      await close();
    },
    { scope: "worker", box: true },
  ],
  gateways: [
    // oxlint-disable-next-line no-empty-pattern -- Playwright reads the fixtures a fixture needs from this pattern.
    async ({}, use) => {
      const storeKey = newStoreKey();
      if (TARGET.gateway) {
        const own = { url: TARGET.gateway, stop: async () => {} };
        return use({ storeKey, a: own, b: own });
      }
      const [a, b] = await Promise.all([startGateway({ storeKey }), startGateway({ storeKey })]);
      await use({ storeKey, a, b });
      await Promise.all([a.stop(), b.stop()]);
    },
    { scope: "worker", box: true, timeout: 60_000 },
  ],
  startGateway: [
    async ({ gateways }, use) => {
      const started: Gateway[] = [];
      await use(async (o) => {
        const g = await startGateway({ storeKey: o?.storeKey ?? gateways.storeKey });
        started.push(g);
        return g;
      });
      await Promise.all(started.map((g) => g.stop()));
    },
    { box: true },
  ],
  workspace: [async ({ api }, use) => use(await Workspace.create(api)), { box: true }],
  bound: [
    async ({ workspace, upstream, gateways }, use) => {
      const value = `e2e-canary-${randomBytes(16).toString("hex")}`;
      const { secret, agents } = await workspace.agentsOnKey(upstream.origin, "BOUND_KEY", value);
      const agent = agents[0]!;
      const clients: AgentClient[] = [];
      const on = (g: Gateway) => {
        const c = new AgentClient(g, agent.token);
        clients.push(c);
        return c;
      };
      const uuid = await on(gateways.a).secretUuid(secret.name);
      await use({ workspace, secret, value, agent, uuid, url: (p) => `${upstream.origin}${p}`, on });
      await Promise.all(clients.map((c) => c.close()));
    },
    { box: true },
  ],
});

export { expect } from "@playwright/test";
export { AgentClient, Credential, relay, relayed } from "./agent-client";
export { newStoreKey } from "./gateways";
export { keys, pttl } from "./valkey";

/**
 * Where the gateways of a deployment keep a credential and an agent's set in Valkey
 * (services/gateway/src/short_lived_redis.rs): each name is an HMAC under the store key, so no key names the agent or
 * the token.
 */
export const storeKeys = (storeKey: string) => {
  const mac = (label: string, data: Buffer) => createHmac("sha256", storeKey).update(label).update(data).digest("hex");
  const agentTag = (agentId: string) =>
    mac("locksmith.short-lived.agent.v1", Buffer.from(agentId.replaceAll("-", ""), "hex"));
  return {
    credential: (c: { secret: string }) =>
      `ls:gw:v1:cred:{${mac("locksmith.short-lived.entry.v1", createHash("sha256").update(c.secret).digest())}}`,
    agent: (agentId: string) => `ls:gw:v1:agent:{${agentTag(agentId)}}`,
    revoked: (agentId: string) => `ls:gw:v1:revoked:{${agentTag(agentId)}}`,
  };
};
