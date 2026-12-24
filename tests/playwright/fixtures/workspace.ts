// A workspace of its own for each test, filled through the API rather than the console, so a test starts from the
// state it needs and spends its lines on what it checks. The dev stack's API accepts the dev-only
// `X-Locksmith-Dev-Org` header (LOCKSMITH_DEV_AUTH=1 in scripts/e2e-dev.sh) from a caller that sends no bearer token.
import { expect, type APIRequestContext, type APIResponse } from "@playwright/test";
import { stamp } from "./console";

/** Sends the API a call in the workspace `org`. How it proves who calls is its own affair (`asDeveloper`, `asOwner`). */
export type Caller = {
  send(org: string | undefined, method: string, path: string, data?: unknown): Promise<APIResponse>;
  /** Where to note what was made (its path), for a run that cleans up after itself. */
  made?: string[];
};

/** With the dev-only header: any workspace, no user. */
const asDeveloper = (api: APIRequestContext): Caller => ({
  send: (org, method, path, data) =>
    api.fetch(path, { method, data, headers: org ? { "x-locksmith-dev-org": org } : {} }),
});

export type Secret = { id: string; name: string };
export type Agent = {
  /** The public id (`agt_…`) the API takes. */
  id: string;
  /** The internal id the gateway works with (the token's `sub`). */
  uuid: string;
  name: string;
  token: string;
  /** Grant ids by secret name. */
  grants: Record<string, string>;
};

let n = 0;
/** A name unique to this run and this worker. */
const uniq = (label: string) => `${label}-${stamp}-${process.env.TEST_PARALLEL_INDEX ?? 0}-${++n}`;

export class Workspace {
  private constructor(
    private readonly api: Caller,
    readonly org: string,
    private readonly secretsPath: string,
  ) {}

  /** A new workspace with one project and one environment. */
  static async create(request: APIRequestContext): Promise<Workspace> {
    const api = asDeveloper(request);
    const org = await created(api, "/v1/orgs", undefined, { name: uniq("org") });
    return Workspace.ensure(api, org.id, "app", "prod");
  }

  /** An environment of a workspace, by its project's name and its own; makes what is not there yet. */
  static async ensure(api: Caller, org: string, project: string, environment: string): Promise<Workspace> {
    const p = await namedOrMade(api, "/v1/projects", org, project);
    const environments = `/v1/projects/${p.id}/environments`;
    const e = await namedOrMade(api, environments, org, environment);
    return new Workspace(api, org, `${environments}/${e.id}/secrets`);
  }

  /** An environment that is already there, by its project's name and its own. */
  static async at(api: Caller, org: string, project: string, environment: string): Promise<Workspace> {
    const p = await named(api, "/v1/projects", org, project);
    if (!p) throw new Error(`no project ${project}`);
    const e = await named(api, `/v1/projects/${p.id}/environments`, org, environment);
    if (!e) throw new Error(`no environment ${environment} in ${project}`);
    return new Workspace(api, org, `/v1/projects/${p.id}/environments/${e.id}/secrets`);
  }

  /** A call in this workspace; returns the response for the test to check. */
  call(method: "GET" | "POST" | "PUT" | "DELETE", path: string, data?: unknown) {
    return this.api.send(this.org, method, path, data);
  }

  /** A secret with a (new) version. The value is the caller's; never print it. */
  async secret(name: string, value: string): Promise<Secret> {
    // A name made without a value (through the hub MCP, say) gets this one.
    const s =
      (await named(this.api, this.secretsPath, this.org, name)) ??
      (await created(this.api, this.secretsPath, this.org, { name }));
    await created(this.api, `${this.secretsPath}/${s.id}/versions`, this.org, { value });
    return { id: s.id, name };
  }

  /** Deletes the secret of that name, with its binding and grants, when there is one: what a run that died left. */
  async remove(name: string): Promise<void> {
    const s = await named(this.api, this.secretsPath, this.org, name);
    if (s) expect((await this.call("DELETE", `${this.secretsPath}/${s.id}`)).status(), `delete ${name}`).toBe(204);
  }

  /** A cloud role: a secret with no value, for a binding of kind `aws` or `gcp`. */
  async cloudRole(name: string): Promise<Secret> {
    return { id: (await created(this.api, this.secretsPath, this.org, { name, cloud_role: true })).id, name };
  }

  /** A relay binding: the gateway sends the secret to `origin` in `header` (default `X-E2E: <secret>`). */
  async httpBinding(secret: Secret, origin: string, header = "X-E2E") {
    return created(this.api, "/v1/gateway-bindings", this.org, {
      kind: "http",
      name: uniq("bind"),
      spec: { secret_id: secret.id, origin, header, template: "{secret}" },
    });
  }

  /** An enrolled agent with a grant on each secret, and its agent token. */
  async agent(...secrets: Secret[]): Promise<Agent> {
    const name = uniq("agent");
    const a = (await created(this.api, "/v1/agents", this.org, { name })) as unknown as {
      agent: { id: string };
      enrollment_secret: string;
    };
    const grants: Record<string, string> = {};
    for (const s of secrets)
      grants[s.name] = (await created(this.api, `/v1/agents/${a.agent.id}/grants`, this.org, { secret_id: s.id })).id;
    const t = await this.api.send(undefined, "POST", "/v1/agent-tokens", { enrollment_secret: a.enrollment_secret });
    expect(t.status(), "agent token").toBe(200);
    const token: string = (await t.json()).access_token;
    return { id: a.agent.id, uuid: subject(token), name, token, grants };
  }

  /** A key bound to `origin` and agents that may use it: what most setups start from. */
  async agentsOnKey(origin: string, name: string, value: string, agents = 1) {
    const secret = await this.secret(name, value);
    await this.httpBinding(secret, origin);
    const enrolled: Agent[] = [];
    for (let i = 0; i < agents; i++) enrolled.push(await this.agent(secret));
    return { secret, agents: enrolled };
  }

  /**
   * Connects an MCP server signed in to with `secret` (`Authorization: Bearer <secret>`). Agents get the server's
   * `read` tools; `write` and `destructive` ones stay hidden. Tools are hidden until reviewed: see `toolRisk`.
   */
  async mcpServer(url: string, secret: Secret): Promise<{ id: string; slug: string }> {
    const slug = `fake-${Math.random().toString(36).slice(2, 10)}`;
    const tier = { read: "allow", write: "hide", destructive: "hide" };
    const s = await created(this.api, "/v1/mcp-servers", this.org, {
      slug,
      display_name: slug,
      url,
      credential: { auth: "secret_header", secret_id: secret.id },
      default_access: { user_agents: tier, agent_identities: tier },
    });
    return { id: s.id, slug };
  }

  /** The tools the gateway has seen on a server (an agent listing them makes the gateway look). */
  async seenTools(serverId: string): Promise<string[]> {
    const r = await this.call("GET", `/v1/mcp-servers/${serverId}/tools`);
    expect(r.status()).toBe(200);
    const body = (await r.json()) as { items?: { name: string }[] } | { name: string }[];
    return (Array.isArray(body) ? body : (body.items ?? [])).map((t) => t.name);
  }

  /** Reviews a server's tool: its risk decides what the server's access gives agents. */
  async toolRisk(serverId: string, tool: string, risk: "read" | "write" | "destructive") {
    expect((await this.call("PUT", `/v1/mcp-servers/${serverId}/tools/${tool}/risk`, { risk })).status()).toBe(200);
  }

  /** Turns one of Smith MCP's agent tools on or off for the workspace. */
  async tool(name: string, enabled: boolean) {
    expect((await this.call("PUT", `/v1/mcp/tools/agent/${name}`, { enabled })).status()).toBe(200);
  }
}

/** Whom an agent token is for: the agent's internal id. */
export const subject = (token: string) =>
  (JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as { sub: string }).sub;

/** What has this name, made when it is not there. Two workers may ask at once: the one that comes second gets the first's. */
async function namedOrMade(api: Caller, path: string, org: string, name: string) {
  const there = await named(api, path, org, name);
  if (there) return there;
  try {
    return await created(api, path, org, { name });
  } catch (e) {
    const now = await named(api, path, org, name);
    if (now) return now;
    throw e;
  }
}

async function created(api: Caller, path: string, org: string | undefined, data: unknown) {
  const r = await api.send(org, "POST", path, data);
  expect(r.status(), `POST ${path}: ${r.status() === 201 ? "" : await r.text()}`).toBe(201);
  const body = (await r.json()) as { id: string; agent?: { id: string } } & Record<string, unknown>;
  // Versions, grants and empty environments go with what holds them.
  if (/^\/v1\/[\w-]+$|\/secrets$/.test(path)) api.made?.push(`${path}/${body.agent?.id ?? body.id}`);
  return body;
}

/** The item called `name` in a list the API returns, if there is one. */
async function named(api: Caller, path: string, org: string, name: string) {
  const r = await api.send(org, "GET", `${path}?limit=100`);
  expect(r.status(), `GET ${path}: ${r.ok() ? "" : await r.text()}`).toBe(200);
  const { items } = (await r.json()) as { items: { id: string; name: string }[] };
  return items.find((i) => i.name === name);
}
