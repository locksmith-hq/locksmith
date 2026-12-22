// What `--explore` adds to a look: everything needed to build a setup nobody scripted and to try it as an agent would.
// The hub MCP (projects, environments, secret names, activity) is the API's own MCP server; Smith MCP is the servers a
// workspace connects, behind the gateway; the agent MCP is the gateway's own tools.
import { createHash, randomBytes } from "node:crypto";
import { AgentClient, relayed } from "../../fixtures/agents";
import type { Gateway } from "../../fixtures/gateways";
import type { McpUpstream, Upstream } from "../../fixtures/mocks";
import { Workspace, type Agent, type Caller, type Secret } from "../../fixtures/workspace";
import { TARGET } from "../../stacks/target";
import { fill, test as reviewTest, value, type Owner } from "./review";

type Outside = { gateway: Gateway; upstream: Upstream; mcpUpstream: McpUpstream };

/** The names an exploration has on top of a look's. */
export async function explorer({ api, org }: Owner, outside: Outside) {
  const { gateway, upstream, mcpUpstream } = outside;
  const clients: AgentClient[] = [];
  const connect = (url: string, token: string | (() => Promise<string>), path = "/mcp") => {
    const c = new AgentClient({ url, stop: async () => {} }, token, path);
    clients.push(c);
    return c;
  };
  const kit = {
    /** The hub MCP, authorized for every environment. Undefined where the install does not serve it. */
    hub: TARGET.hub ? connect(TARGET.api, () => hubToken(api, org)) : undefined,
    /** A project's environment, to fill: `secret()`, `httpBinding()`, `mcpServer()`, `agent()`, `call()`. */
    at: (project: string, environment: string) => Workspace.at(api, org, project, environment),
    /** The same, made first when it is not there. */
    ensure: (project: string, environment: string) => Workspace.ensure(api, org, project, environment),
    /** An agent's MCP client: on the gateway's own tools, or on the connected server `slug` (Smith MCP). */
    as: (agent: Agent, slug?: string) => connect(gateway.url, agent.token, slug ? `/mcp/upstream/${slug}` : "/mcp"),
    /** A request through the gateway with the newest version of a secret the agent was granted, by it or its name. */
    relay: async (agent: Agent, secret: Secret | string, url: string) =>
      relayed(gateway, agent.token, await connect(gateway.url, agent.token).secretUuid(secret), url, null),
    upstream,
    mcpUpstream,
    value,
  };
  return { kit, close: async () => void (await Promise.all(clients.map((c) => c.close()))) };
}

/** What a setup is built with. */
export type Kit = Awaited<ReturnType<typeof explorer>>["kit"];

/** The review's `test` with a `kit` of its own workspace, so a check can start from a saved setup. */
export const test = reviewTest.extend<{ kit: Kit }>({
  kit: async ({ me, gateways, upstream, mcpUpstream }, use) => {
    await fill(me); // the hub is authorized for environments, so there has to be one
    const { kit, close } = await explorer(me, { gateway: gateways.a, upstream, mcpUpstream });
    await use(kit);
    await close();
  },
});
export { expect } from "@playwright/test";

/** Authorizes an app on the hub MCP as the signed-in owner, with every level and every environment there is. */
async function hubToken(api: Caller, org: string): Promise<string> {
  const call = async (method: string, path: string, body?: unknown) => {
    const r = await api.send(org, method, `/v1/oauth${path}`, body);
    if (!r.ok()) throw new Error(`${path.split("?")[0]}: ${r.status()} ${await r.text()}`);
    return r.json();
  };
  const redirect_uri = "http://127.0.0.1:7777/callback";
  const resource = `${TARGET.api}/mcp`;
  const { client_id } = await call("POST", "/register", {
    client_name: "e2e explore",
    redirect_uris: [redirect_uri],
    token_endpoint_auth_method: "none",
  });
  const consent = (await call("GET", `/consent?${new URLSearchParams({ client_id, resource })}`)) as {
    areas: { area: string; levels: string[] }[];
    projects: { id: string; environments: { id: string }[] }[];
  };
  const verifier = randomBytes(32).toString("base64url");
  const { redirect_to } = await call("POST", "/hub/authorize", {
    client_id,
    redirect_uri,
    resource,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    levels: Object.fromEntries(consent.areas.map((a) => [a.area, a.levels.at(-1)])),
    places: consent.projects.flatMap((p) => p.environments.map((e) => ({ project_id: p.id, environment_id: e.id }))),
  });
  const token = await fetch(`${TARGET.api}/v1/oauth/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: new URL(redirect_to).searchParams.get("code") ?? "",
      code_verifier: verifier,
      redirect_uri,
      client_id,
      resource,
    }),
  });
  if (!token.ok) throw new Error(`/token: ${token.status} ${await token.text()}`);
  return ((await token.json()) as { access_token: string }).access_token;
}
