// The console's one copy of secrets and grants, and the sample gateway requests behind Bindings' use columns.
import { createStore, DAY, HOUR, MIN, NOW, secrets } from "../kit";

export type Secret = (typeof secrets)[number];
export const label = (s: Secret) => `${s.project}/${s.env}/${s.name}`;

/** Every secret and its grants. Grants, Overview and Bindings all read and change this one copy. */
export const useSecrets = createStore<Secret[]>(
  secrets.map((s) => ({ ...s, grants: s.grants.map((g) => ({ ...g })) })),
);

export interface Req {
  id: string;
  host: string;
  agent: string;
  name: string;
  at: number;
  result: "Allowed" | "Blocked";
}
let i = 0;
const rq = (host: string, agent: string, name: string, at: number, result: Req["result"] = "Allowed"): Req => ({
  id: `r${++i}`,
  host,
  agent,
  name,
  at: NOW - at,
  result,
});
/** Requests the gateway saw. Blocked ones for a secret the host does not yet allow appear under "Recently blocked". */
export const useReqs = createStore<Req[]>([
  rq("api.openai.com", "claude-laptop", "OPENAI_API_KEY", 40),
  rq("api.openai.com", "review-bot", "OPENAI_API_KEY", 5 * HOUR),
  rq("api.openai.com", "claude-laptop", "OPENAI_API_KEY", 1 * DAY),
  rq("api.openai.com", "claude-laptop", "OPENAI_API_KEY", 2 * DAY),
  rq("api.stripe.com", "claude-laptop", "STRIPE_SECRET_KEY", 2 * MIN),
  rq("api.stripe.com", "codex-billing", "STRIPE_SECRET_KEY", 6 * MIN),
  rq("api.stripe.com", "claude-laptop", "STRIPE_SECRET_KEY", 2 * HOUR),
  rq("api.stripe.com", "ci-deploy", "STRIPE_SECRET_KEY", 1 * DAY),
  rq("api.github.com", "ci-deploy", "GITHUB_DEPLOY_TOKEN", 3 * MIN),
  rq("api.github.com", "ci-deploy", "GITHUB_DEPLOY_TOKEN", 1 * HOUR),
  rq("api.github.com", "ci-deploy", "GITHUB_DEPLOY_TOKEN", 1 * DAY),
  rq("us.i.posthog.com", "ci-deploy", "POSTHOG_API_KEY", 1 * DAY),
  rq("us.i.posthog.com", "ci-deploy", "POSTHOG_API_KEY", 3 * DAY),
  rq("acme.atlassian.net", "review-bot", "JIRA_API_TOKEN", 2 * DAY),
  rq("acme.atlassian.net", "review-bot", "JIRA_API_TOKEN", 3 * DAY),
  rq("api.taxes.example", "codex-billing", "TAX_API_KEY", 4 * DAY),
  rq("api.taxes.example", "codex-billing", "TAX_API_KEY", 5 * DAY),
  rq("db.billing.example", "claude-laptop", "DATABASE_URL", 50 * MIN),
  rq("db.billing.example", "ci-deploy", "DATABASE_URL", 3 * HOUR),
  rq("db.billing.example", "claude-laptop", "DATABASE_URL", 1 * DAY),
  rq("pastebin.example", "codex-billing", "STRIPE_SECRET_KEY", 45 * MIN, "Blocked"),
  rq("hooks.requestbin.example", "claude-laptop", "OPENAI_API_KEY", 3 * HOUR, "Blocked"),
  rq("errors.sentry.example", "ci-deploy", "SENTRY_AUTH_TOKEN", 1 * DAY, "Blocked"),
]);
