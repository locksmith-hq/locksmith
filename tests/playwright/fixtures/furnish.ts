// One of everything a workspace can hold, so a check can point every route of the API at something that is there.
import { randomBytes } from "node:crypto";
import type { Ids } from "./contract";
import type { Person } from "./people";
import { Workspace } from "./workspace";

/**
 * Fills `owner`'s workspace and returns the ids by the name the API gives them in a path or body, for `contract.ts`.
 * `mcpUrl` is an MCP server the API can reach (the fake one of `mocks.ts`).
 * Every name it makes contains `mark` (with underscores in a secret's), but the agent's: find that one by its id.
 */
export async function furnish(
  owner: Person,
  mark: string,
  mcpUrl = "https://example.com/mcp",
): Promise<{ ids: Ids; missing: string[] }> {
  const missing: string[] = [];
  const ids: Ids = { org_id: owner.org, user_id: owner.id };
  const w = await Workspace.ensure(owner, owner.org, mark, "live");
  const name = mark.replaceAll("-", "_").toUpperCase();
  const secret = await w.secret(`KEY_${name}`, `value-of-${mark}`);
  const spare = await w.secret(`SPARE_${name}`, `value-of-${mark}`);
  const agent = await w.agent(secret);
  const { items: projects } = await owner.ok<{ items: { id: string; name: string }[] }>(
    "GET",
    "/v1/projects?limit=100",
  );
  ids.project_id = projects.find((p) => p.name === mark)!.id;
  const { items: envs } = await owner.ok<{ items: { id: string; name: string }[] }>(
    "GET",
    `/v1/projects/${ids.project_id}/environments?limit=100`,
  );
  ids.environment_id = envs.find((e) => e.name === "live")!.id;
  Object.assign(ids, { secret_id: secret.id, agent_id: agent.id, grant_id: Object.values(agent.grants)[0]! });
  Object.assign(ids, { version: "1", layer: "agent", tool: "relay_request", field: "repositories" });

  /** Makes one thing; what the install can't make is listed instead. */
  const make = async (name: string, path: string, body: unknown, id = (b: { id: string }) => b.id) => {
    const r = await owner.call("POST", path, body);
    const text = await r.text();
    const made = r.ok() ? id(JSON.parse(text) as { id: string }) : undefined;
    if (made) ids[name] = made;
    else
      missing.push(
        `${name}: ${r.status()} ${r.ok() ? `no id among ${Object.keys(JSON.parse(text) as object).join(", ")}` : text.slice(0, 200)}`,
      );
  };
  const tier = { read: "allow", write: "hide", destructive: "hide" };
  const { project_id, environment_id } = ids;
  await make("binding_id", "/v1/gateway-bindings", {
    kind: "http",
    name: `bind-${mark}`,
    spec: { secret_id: secret.id, origin: "https://example.com", header: "X-E2E", template: "{secret}" },
  });
  await make("key_id", "/v1/kms/keys", { project_id, name: `kms-${mark}` });
  await make("server_id", "/v1/mcp-servers", {
    slug: mark.toLowerCase().slice(-24),
    display_name: `mcp-${mark}`,
    url: mcpUrl,
    credential: { auth: "secret_header", secret_id: spare.id },
    default_access: { user_agents: tier, agent_identities: tier },
  });
  if (ids.server_id)
    await make("rule_id", `/v1/mcp-servers/${ids.server_id}/rules`, {
      effect: "allow",
      subject_kind: "everyone",
      tools: "all",
      reason: mark,
    });
  await make("ca_id", "/v1/pki/authorities", { name: `ca-${mark}`, subject: { common_name: `ca-${mark}` } });
  await make("id", "/v1/workload-identities", {
    name: `workload-${mark}`,
    issuer_kind: "github",
    audience: "https://locksmith.test",
    agent_id: agent.id,
    conditions: [{ claim: "repository", pattern: `acme/${mark}` }],
  });
  await make(
    "invite_id",
    "/v1/orgs/current/invites",
    { email: `${mark}@locksmith.test`, role: "member" },
    (b) => (b as unknown as { invite: { id: string } }).invite.id,
  );
  await make("access_id", `/v1/projects/${project_id}/production-access`, { user_id: owner.id, reason: mark });
  await make("connection_id", "/v1/connections", {
    name: `connection-${mark}`,
    provider: "render",
    auth_method: "api-key",
    project_id,
    credentials: { api_key: { secret_id: spare.id } },
  });
  await make("cluster_id", "/v1/kubernetes-clusters", {
    name: `cluster-${mark}`.toLowerCase(),
    project_id,
    environment_id,
    lookup: randomBytes(32).toString("base64url"),
    public_key: Buffer.alloc(1216, 7).toString("base64"),
  });
  return { ids, missing };
}
