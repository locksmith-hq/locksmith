// Sample projects and their secrets.
import type { Comparison, DefaultEnv, EnvironmentLimits, Grant, Project, Secret } from "./types";
import { d, h, m } from "./units";
import { NOW } from "../time";

export const comparisonOf = (p: Project): Comparison => p.comparison ?? { leftOut: [], notNeeded: {} };

/** Keeps a project's agent limits with an environment that is renamed (`to`), or drops them with one that is removed. */
export function moveLimits(p: Project, env: string, to?: string) {
  const { [env]: limits, ...others } = p.agentLimits ?? {};
  p.agentLimits = limits && to ? { ...others, [to]: limits } : others;
}

/**
 * The environments a new project starts with (the workspace's default environments). A project copies the list when it
 * is made; changing the list later leaves existing projects as they are.
 */
export const defaults: { envs: DefaultEnv[] } = {
  envs: [
    { name: "development", production: false },
    { name: "staging", production: false },
    { name: "production", production: true },
  ],
};

/** True when `env` is tagged production in `project` (by id); false for an unknown project or environment. */
export function isProd(project: string, env: string): boolean {
  return projects.find((p) => p.id === project)?.prod.includes(env) ?? false;
}

function project(id: string, description: string, envs: DefaultEnv[] = defaults.envs): Project {
  return {
    id,
    description,
    envs: envs.map((e) => e.name),
    prod: envs.filter((e) => e.production).map((e) => e.name),
  };
}
/** The secrets that count as the workspace's own: decoys are left out of every count and health list. */
export const counted = <S extends { decoy?: boolean }>(ss: S[]) => ss.filter((s) => !s.decoy);

/** A project that has just been created: a copy of the workspace's default environments. */
export const newProject = (
  id: string,
  envs: (DefaultEnv & { limits?: EnvironmentLimits })[] = defaults.envs,
): Project => ({
  ...project(id, "", envs),
  agentLimits: Object.fromEntries(envs.flatMap((e) => (e.limits ? [[e.name, e.limits]] : []))),
});

const without = (gone: string) => defaults.envs.filter((e) => e.name !== gone);

export const projects: Project[] = [
  {
    ...project("acme-api", "Public REST API and background workers"),
    comparison: { leftOut: [], notNeeded: { development: ["GITHUB_DEPLOY_TOKEN"], staging: ["GITHUB_DEPLOY_TOKEN"] } },
  },
  project("acme-web", "Customer web app", without("staging")),
  project("billing", "Invoices, payouts and the Stripe integration", without("development")),
];

let n = 0;
const s = (
  project: string,
  env: string,
  name: string,
  version: number,
  updatedAgo: number,
  usedAgo: number | null,
  grants: Grant[],
): Secret => ({
  id: `sec_${++n}`,
  project,
  env,
  name,
  version,
  updated: NOW - updatedAgo,
  lastUsed: usedAgo === null ? null : NOW - usedAgo,
  grants,
});
const g = (agent: string, inSecs: number | null = null): Grant => ({
  agent,
  expires: inSecs === null ? null : NOW + inSecs,
});

export const secrets: Secret[] = [
  s("acme-api", "production", "STRIPE_SECRET_KEY", 4, 12 * d, 2 * m, [g("ci-deploy"), g("claude-laptop", 5 * h)]),
  s("acme-api", "production", "DATABASE_URL", 2, 48 * d, 3 * m, [g("ci-deploy")]),
  s("acme-api", "production", "OPENAI_API_KEY", 7, 3 * d, 40, [g("claude-laptop", 5 * h), g("review-bot", 6 * d)]),
  s("acme-api", "production", "SENTRY_AUTH_TOKEN", 1, 90 * d, 9 * d, []),
  s("acme-api", "production", "GITHUB_DEPLOY_TOKEN", 3, 20 * d, 3 * m, [g("ci-deploy")]),
  s("acme-api", "staging", "STRIPE_SECRET_KEY", 2, 30 * d, 2 * h, [g("claude-laptop")]),
  s("acme-api", "staging", "DATABASE_URL", 5, 6 * d, 50 * m, [g("claude-laptop"), g("ci-deploy")]),
  s("acme-api", "development", "OPENAI_API_KEY", 3, 15 * d, 12 * m, [g("claude-laptop")]),
  s("acme-api", "development", "DATABASE_URL", 1, 70 * d, 12 * m, [g("claude-laptop")]),
  s("acme-web", "production", "POSTHOG_API_KEY", 1, 110 * d, 1 * d, [g("ci-deploy")]),
  s("acme-web", "development", "MAPBOX_TOKEN", 2, 33 * d, null, []),
  s("billing", "production", "STRIPE_SECRET_KEY", 6, 1 * d, 6 * m, [g("codex-billing", 2 * h)]),
  s("billing", "production", "TAX_API_KEY", 2, 25 * d, 4 * d, [g("codex-billing", 2 * h)]),
  s("billing", "staging", "STRIPE_SECRET_KEY", 3, 14 * d, 6 * m, [g("codex-billing")]),
  // A credential saved as two secrets, as people do: a Basic auth binding combines them (SB-1).
  s("acme-api", "production", "JIRA_USER", 1, 40 * d, 2 * d, []),
  s("acme-api", "production", "JIRA_API_TOKEN", 1, 40 * d, 2 * d, []),
];
