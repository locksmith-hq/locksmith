// What `--explore` adds to a look: everything needed to build a setup nobody scripted and to try it as an agent would.
// The hub MCP (projects, environments, secret names, activity) is the API's own MCP server; Smith MCP is the servers a
// workspace connects, behind the gateway; the agent MCP is the gateway's own tools.
import { createHash, randomBytes } from "node:crypto";
import type { Browser } from "@playwright/test";
import { AgentClient, relayed } from "../../fixtures/agents";
import type { Gateway } from "../../fixtures/gateways";
import type { McpUpstream, Upstream } from "../../fixtures/mocks";
import { Workspace, type Agent } from "../../fixtures/workspace";
import { DEV } from "../../stacks";
import { value } from "./review";

/** Run when `--explore` gets no code: the tools to choose from. */
export const CATALOG = `
say("hub (projects, environments, secret names):"); say(await hub.catalog());
const w = await at("app", "production");
say("agent (the gateway's own tools):"); say(await as(await w.agent()).catalog());`;

type Outside = { gateway: Gateway; upstream: Upstream; mcpUpstream: McpUpstream };

/** The names an exploration has on top of a look's. `authorization` is the header the owner's console sends. */
export async function explorer(authorization: string, browser: Browser, org: string, outside: Outside) {
  const { gateway, upstream, mcpUpstream } = outside;
  const context = await browser.newContext({ baseURL: DEV.api });
  const clients: AgentClient[] = [];
  const connect = (url: string, token: string, path = "/mcp") => {
    const c = new AgentClient({ url, stop: async () => {} }, token, path);
    clients.push(c);
    return c;
  };
  return {
    names: {
      hub: connect(DEV.api, await hubToken(authorization, org)),
      /** A project's environment, to fill: `secret()`, `httpBinding()`, `mcpServer()`, `agent()`, `call()`. */
      at: (project: string, environment: string) => Workspace.at(context.request, org, project, environment),
      /** An agent's MCP client: on the gateway's own tools, or on the connected server `slug` (Smith MCP). */
      as: (agent: Agent, slug?: string) => connect(gateway.url, agent.token, slug ? `/mcp/upstream/${slug}` : "/mcp"),
      /** A request through the gateway with a secret the agent was granted: `{ status, body }`. */
      relay: async (agent: Agent, secretName: string, url: string) =>
        relayed(gateway, agent.token, await connect(gateway.url, agent.token).secretUuid(secretName), url),
      upstream,
      mcpUpstream,
      value,
    },
    close: async () => {
      await Promise.all(clients.map((c) => c.close()));
      await context.close();
    },
  };
}

/** Authorizes an app on the hub MCP as the signed-in owner, with every level and every environment there is. */
async function hubToken(authorization: string, org: string): Promise<string> {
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
