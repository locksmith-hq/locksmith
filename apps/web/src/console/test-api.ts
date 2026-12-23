import { vi } from "vitest";

/** One request the console made. */
export interface Asked {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: Headers;
  body: unknown;
}
type Answer = unknown | ((asked: Asked, ...ids: string[]) => unknown);

/** An answer that is not a 200: a refusal with its problem type, as the API writes it (RFC 9457). */
export class Refused {
  constructor(
    readonly status: number,
    readonly type = "about:blank",
    readonly detail = "Refused",
  ) {}
}
export const page = (items: unknown[] = []) => ({ items, next: null });

const at = "2026-11-01T00:00:00Z";
const stamp = { created_at: at, updated_at: at };

/** A small workspace: one project with two environments, a secret, an agent that may use it, and a second member. */
const workspace = (): Record<string, Answer> => ({
  "GET /v1/me": {
    user_id: "usr_ada",
    email: "ada@example.com",
    display_name: "Ada",
    time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    sign_in_methods: ["password"],
    workspaces_created: 1,
    max_created_workspaces: 5,
  },
  "GET /v1/orgs": page([{ id: "org_1", name: "Acme", role: "owner", personal: false, ...stamp }]),
  "GET /v1/orgs/current": { id: "org_1", name: "Acme", region: "eu", seal_ref: "org-ref", ...stamp },
  "GET /v1/orgs/current/permissions": () => new Refused(404),
  "GET /v1/orgs/current/icon": { icon: null },
  "GET /v1/orgs/current/project-roles": { everywhere: "admin", projects: [] },
  "GET /v1/orgs/current/default-environments": page([{ name: "production", production: true }]),
  "GET /v1/orgs/current/members": page([
    { user_id: "usr_ada", email: "ada@example.com", display_name: "Ada", role: "owner", ...stamp },
    { user_id: "usr_bo", email: "bo@example.com", role: "member", ...stamp },
  ]),
  "GET /v1/orgs/current/invites": page(),
  "GET /v1/projects": page([{ id: "prj_1", name: "shop", description: "The shop", ...stamp }]),
  "GET /v1/environments": page([
    { id: "env_dev", project_id: "prj_1", name: "development", description: "", production: false, ...stamp },
    { id: "env_prod", project_id: "prj_1", name: "production", description: "", production: true, ...stamp },
  ]),
  "GET /v1/secrets": page([
    { id: "sec_1", environment_id: "env_dev", name: "DB_URL", description: "", version_count: 2, ...stamp },
  ]),
  "GET /v1/agents": page([{ id: "agt_1", name: "ci", description: "CI runner", ...stamp }]),
  "GET /v1/agent-profiles": {
    network: false,
    items: [
      {
        agent_id: "agt_1",
        agent_name: "ci",
        type: "agent_identity",
        credential: "access_key",
        usage: { calls: 4, first_seen_at: "2026-12-01T00:00:00Z", last_seen_at: "2026-12-02T00:00:00Z" },
      },
    ],
  },
  "GET /v1/agent-grants": page([
    { id: "agr_1", agent_id: "agt_1", secret_id: "sec_1", secret_name: "DB_URL", mode: "relay", created_at: at },
  ]),
  "GET /v1/audit/events": page(),
  "GET /v1/mcp/tools": page(),
  "GET /v1/mcp/clients": page(),
  "GET /v1/workload-identities": page(),
  "GET /v1/agent-sessions": page([
    {
      id: "ses_1",
      agent_id: "agt_1",
      agent_name: "ci",
      used: [{ kind: "http", slug: "sec_1" }],
      state: "live",
      started_at: at,
      last_seen_at: at,
      expires_at: "2999-01-01T00:00:00Z",
    },
  ]),
  "GET /v1/orgs/current/agent-pause": { paused: false },
  "POST /v1/auth/sign-in": undefined,
});

/**
 * The control plane's API, answering `fetch` in a browser test. Everything between the page and the network is the
 * console's own: the client, the sign-in and the stores. `over` adds or replaces answers by "METHOD /path", where
 * `:name` matches one part of the path; a read it does not know is
 * a 404, as on an older API, and a change it does not know is accepted (204): what a test checks is what was `asked`.
 */
export function fakeApi(over: Record<string, Answer> = {}) {
  const answers = { ...workspace(), ...over };
  const asked: Asked[] = [];
  const respond = (status: number, body?: unknown, type = "application/json") =>
    new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: body === undefined ? {} : { "content-type": type },
    });
  const fetch = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input), "http://localhost:3000");
    const method = init.method ?? "GET";
    const text = typeof init.body === "string" ? init.body : "";
    const one: Asked = {
      method,
      path: url.pathname,
      query: url.searchParams,
      headers: new Headers(init.headers),
      body: text ? JSON.parse(text) : undefined,
    };
    asked.push(one);
    // An exact path wins over one with a `:name` in it.
    const found = Object.keys(answers)
      .map((k) => {
        const [m, p] = k.split(" ") as [string, string];
        const match = new RegExp(`^${p.replace(/:\w+/g, "([^/]+)")}$`).exec(url.pathname);
        return m === method && match ? { k, ids: match.slice(1) } : undefined;
      })
      .filter((x) => x !== undefined)
      .sort((a, b) => a.ids.length - b.ids.length)[0];
    if (!found && method !== "GET") return respond(204);
    if (!found) return respond(404, { type: "about:blank", title: "Not found" }, "application/problem+json");
    const answer = answers[found.k];
    const said = await (typeof answer === "function" ? answer(one, ...found.ids) : answer);
    if (said instanceof Refused)
      return respond(
        said.status,
        { type: said.type, title: said.detail, detail: said.detail, status: said.status },
        "application/problem+json",
      );
    return said === undefined ? respond(204) : respond(200, said);
  });
  vi.stubGlobal("fetch", fetch);
  return {
    answers,
    asked,
    /** The requests with this method and path, oldest first. */
    to: (method: string, path: string) => asked.filter((a) => a.method === method && a.path === path),
  };
}
