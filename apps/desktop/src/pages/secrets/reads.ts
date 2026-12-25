// What the Secrets page and the move of a found key read of the workspace: names only, never a value.
import { paginate, unwrap, type components } from "@locksmith/sdk";
import { api } from "../../lib/bridge";

type S = components["schemas"];
export type Project = S["Paged_Project"]["items"][number];
export type Environment = S["Paged_Environment"]["items"][number];
export type Secret = S["Paged_Secret"]["items"][number];

async function all<T>(page: (cursor?: string) => Promise<{ items: T[]; next?: string | null }>): Promise<T[]> {
  const out: T[] = [];
  for await (const p of paginate((c) => page(c ?? undefined))) out.push(...p.items);
  return out;
}

export const readProjects = (): Promise<Project[]> =>
  all((cursor) => api.GET("/v1/projects", { params: { query: { cursor } } }).then(unwrap));

export const readEnvironments = (project_id: string): Promise<Environment[]> =>
  all((cursor) =>
    api
      .GET("/v1/projects/{project_id}/environments", { params: { path: { project_id }, query: { cursor } } })
      .then(unwrap),
  );

export const readSecrets = (): Promise<Secret[]> =>
  all((cursor) => api.GET("/v1/secrets", { params: { query: { cursor } } }).then(unwrap));

/** One of the user's agents, on one secret. */
export interface Use {
  agent: string;
  /** Some of its calls wait for the user's approval. */
  asks: boolean;
}

export interface Reach {
  projects: Project[];
  /** Without decoys: no agent may use one. */
  secrets: Secret[];
  /** What the user's own agents may use, by secret id. */
  uses: Map<string, Use[]>;
}

const asks = (l: S["AgentLimits"] | null | undefined): boolean =>
  !!l &&
  (l.rules.some((r) => r.effect === "approve") ||
    l.databases === "approve" ||
    l.cloud === "approve" ||
    l.git === "approve_push" ||
    l.git === "approve_delete");

export async function readReach(): Promise<Reach> {
  const [me, agents, grants, secrets, projects] = await Promise.all([
    api.GET("/v1/me").then(unwrap),
    all((cursor) => api.GET("/v1/agents", { params: { query: { cursor } } }).then(unwrap)),
    all((cursor) => api.GET("/v1/agent-grants", { params: { query: { cursor } } }).then(unwrap)),
    readSecrets(),
    readProjects(),
  ]);
  const works = (end?: string | null) => !end || Date.parse(end) > Date.now();
  const mine = new Map(
    agents.filter((a) => a.owner_user_id === me.user_id && works(a.expires_at)).map((a) => [a.id, a]),
  );
  const uses = new Map<string, Use[]>();
  for (const g of grants) {
    const agent = mine.get(g.agent_id);
    if (!agent || !works(g.expires_at)) continue;
    const list = uses.get(g.secret_id) ?? [];
    uses.set(g.secret_id, list);
    const waits = asks(g.limits) || asks(agent.limits);
    // The same agent signed in twice reads as one.
    const known = list.find((u) => u.agent === agent.name);
    if (known) known.asks &&= waits;
    else list.push({ agent: agent.name, asks: waits });
  }
  return { projects, secrets: secrets.filter((s) => !s.decoy), uses };
}

export const asksIn = (e: Environment): boolean => asks(e.agent_limits.limits);
