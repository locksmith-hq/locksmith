// What `--explore` adds to a look: everything needed to build a setup nobody scripted and to try it as an agent would.
// The hub MCP (projects, environments, secret names, activity) is the API's own MCP server; Smith MCP is the servers a
// workspace connects, behind the gateway; the agent MCP is the gateway's own tools.
import { createHash, randomBytes } from "node:crypto";
import type { Browser, Page } from "@playwright/test";
import { AgentClient, relayed } from "../../fixtures/agents";
import type { Gateway } from "../../fixtures/gateways";
import type { McpUpstream, Upstream } from "../../fixtures/mocks";
import { Workspace, type Agent, type Secret } from "../../fixtures/workspace";
import { DEV } from "../../stacks";
import { fill, owner, test as reviewTest, value } from "./review";

type Outside = { gateway: Gateway; upstream: Upstream; mcpUpstream: McpUpstream };

/** The names an exploration has on top of a look's. `authorization` is the header the owner's console sends. */
export async function explorer(authorization: string, browser: Browser, org: string, outside: Outside) {
  const { gateway, upstream, mcpUpstream } = outside;
  const context = await browser.newContext({ baseURL: DEV.api });
  const clients: AgentClient[] = [];
  const connect = (url: string, token: string | (() => Promise<string>), path = "/mcp") => {
    const c = new AgentClient({ url, stop: async () => {} }, token, path);
    clients.push(c);
    return c;
  };
  const kit = {
    hub: connect(DEV.api, () => hubToken(authorization, org)),
    /** A project's environment, to fill: `secret()`, `httpBinding()`, `mcpServer()`, `agent()`, `call()`. */
    at: (project: string, environment: string) => Workspace.at(context.request, org, project, environment),
    /** An agent's MCP client: on the gateway's own tools, or on the connected server `slug` (Smith MCP). */
    as: (agent: Agent, slug?: string) => connect(gateway.url, agent.token, slug ? `/mcp/upstream/${slug}` : "/mcp"),
    /** A request through the gateway with the newest version of a secret the agent was granted, by it or its name. */
    relay: async (agent: Agent, secret: Secret | string, url: string) =>
      relayed(gateway, agent.token, await connect(gateway.url, agent.token).secretUuid(secret), url, null),
    upstream,
    mcpUpstream,
    value,
  };
  return {
    kit,
    close: async () => {
      await Promise.all(clients.map((c) => c.close()));
      await context.close();
    },
  };
}

/** What a setup is built with. */
export type Kit = Awaited<ReturnType<typeof explorer>>["kit"];

/** The review's `test` with a `kit` of its own workspace, so a check can start from a saved setup. */
export const test = reviewTest.extend<{ kit: Kit }>({
  kit: async ({ page, browser, gateways, upstream, mcpUpstream }, use) => {
    const auth = consoleAuthorization(page);
    const { org } = await owner(page);
    await fill(browser, org);
    const { kit, close } = await explorer(auth(), browser, org, { gateway: gateways.a, upstream, mcpUpstream });
    await use(kit);
    await close();
  },
});
export { expect } from "@playwright/test";

/** Follows the header the console sends with its calls, from before the sign-in; the function gives the latest. */
export function consoleAuthorization(page: Page): () => string {
  let latest = "";
  page.on("request", (r) => {
    if (r.url().includes("/v1/")) latest = r.headers().authorization ?? latest;
  });
  return () => latest;
}

/** Authorizes an app on the hub MCP as the signed-in owner, with every level and every environment there is. */
async function hubToken(authorization: string, org: string): Promise<string> {
  if (!authorization) throw new Error("the console sent no authorization header yet: the hub needs a signed-in owner");
  const oauth = `${DEV.api}/v1/oauth`;
  const json = async (r: Response) => {
    if (!r.ok) throw new Error(`${new URL(r.url).pathname}: ${r.status} ${await r.text()}`);
    return r.json();
  };
  const headers = { authorization, "x-locksmith-org": org, "content-type": "application/json" };
  const post = (path: string, body: unknown) =>
    fetch(`${oauth}${path}`, { method: "POST", headers, body: JSON.stringify(body) }).then(json);

  const redirect_uri = "http://127.0.0.1:7777/callback";
  const resource = `${DEV.api}/mcp`;
  const { client_id } = await post("/register", {
    client_name: "e2e explore",
    redirect_uris: [redirect_uri],
    token_endpoint_auth_method: "none",
  });
  const consent = (await fetch(`${oauth}/consent?${new URLSearchParams({ client_id, resource })}`, { headers }).then(
    json,
  )) as {
    areas: { area: string; levels: string[] }[];
    projects: { id: string; environments: { id: string }[] }[];
  };
  const verifier = randomBytes(32).toString("base64url");
  const { redirect_to } = await post("/hub/authorize", {
    client_id,
    redirect_uri,
    resource,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    levels: Object.fromEntries(consent.areas.map((a) => [a.area, a.levels.at(-1)])),
    places: consent.projects.flatMap((p) => p.environments.map((e) => ({ project_id: p.id, environment_id: e.id }))),
  });
  const { access_token } = await fetch(`${oauth}/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: new URL(redirect_to).searchParams.get("code") ?? "",
      code_verifier: verifier,
      redirect_uri,
      client_id,
      resource,
    }),
  }).then(json);
  return access_token as string;
}
