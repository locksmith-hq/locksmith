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

/** Decoys are left out: they are no secrets. */
export async function readNames(): Promise<{ projects: Project[]; secrets: Secret[] }> {
  const [projects, secrets] = await Promise.all([readProjects(), readSecrets()]);
  return { projects, secrets: secrets.filter((s) => !s.decoy) };
}
