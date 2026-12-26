import { expect, test, vi } from "vitest";
import { renderHook } from "@testing-library/react";
import type { Client, NewGatewayBinding } from "@locksmith/control-plane-client";
import * as seed from "./data";
import { opensByGrantOnly } from "./permissions";
import {
  aboutOf,
  auditIds,
  refName,
  targetName,
  chooseOrg,
  linkedOrg,
  openWorkspace,
  openableOrgs,
  hasOlderEvents,
  labelOf,
  learnNew,
  load,
  onLearned,
  pollingAllowed,
  rememberOrg,
  send,
  startWorkspace,
  waitsForApproval,
  write,
} from "./live";
import { IDLE_MS } from "./live-updates";

// The WebAssembly sealer is exercised in packages/seal; here it is a stand-in that shows what it was given.
vi.mock("@locksmith/seal", () => ({
  newBindRef: () => "bind-1",
  sealValue: vi.fn(async (i: { value: string; secretRef: string; version: number }) => {
    if (i.value === "refuse") throw new Error("the environment key is not signed by this workspace's gateway");
    return { ciphertext: `ct:${i.secretRef}:${i.version}`, wrapped_dek: "wd" };
  }),
}));

const at = "2026-11-01T00:00:00Z";
const in15 = "2026-11-01T00:15:00Z";
const sessionAt = { agent_id: "a1", agent_name: "ci", started_at: at, last_seen_at: at, expires_at: in15 };
const stamp = { created_at: at, updated_at: at };

/** `api` with the lists over the whole workspace, made of its lists per project, environment and agent. */
const whole = (api: Client): Client => {
  const envs = async () =>
    (
      await Promise.all(
        (await api.listProjects()).map(async (p) =>
          (await api.listEnvironments(p.id)).map((e) => ({ ...e, project_id: p.id })),
        ),
      )
    ).flat();
  // The same object, so a test that changes a method later changes it for the console too.
  return Object.assign(api, {
    listAllEnvironments: envs,
    listAllSecrets: async () =>
      (
        await Promise.all(
          (await envs()).map(async (e) =>
            (await api.listSecrets(e.project_id, e.id)).map((s) => ({ ...s, environment_id: e.id })),
          ),
        )
      ).flat(),
    listAllGrants: async () => (await Promise.all((await api.listAgents()).map((a) => api.listGrants(a.id)))).flat(),
  });
};

test("load replaces the sample rows with the control plane's and drops what it cannot serve", async () => {
  const api = {
    getOrg: async () => ({ id: "o1", name: "Real Org", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p1", name: "shop", description: "The shop", ...stamp }],
    listEnvironments: async () => [
      { id: "e1", project_id: "p1", name: "prod", description: "", production: true, ...stamp },
    ],
    listSecrets: async () => [
      { id: "s1", project_id: "p1", environment_id: "e1", name: "DB_URL", description: "", version_count: 3, ...stamp },
    ],
    listAgents: async () => [{ id: "a1", name: "ci", description: "CI runner", ...stamp }],
    listAgentProfiles: async () => ({
      network: true,
      items: [
        {
          agent_id: "a1",
          agent_name: "ci",
          type: "person",
          credential: "oauth",
          person: { user_id: "u1", email: "ada@real.example" },
          product: "Claude Code",
          logo: "claude",
          mcp: {
            name: "claude-code",
            title: null,
            version: "2.1.3",
            website: null,
            protocol_version: "2025-06-18",
            capabilities: ["roots"],
            at,
            user_agent: null,
            ip: null,
          },
          registration: null,
          connected: null,
          usage: { first_seen_at: at, last_seen_at: in15, calls: 3, last_ip: null, last_user_agent: null },
        },
      ],
    }),
    listGrants: async () => [
      { id: "g1", agent_id: "a1", secret_id: "s1", secret_name: "DB_URL", mode: "relay", created_at: at },
    ],
    listAuditEvents: async () => ({
      items: [
        {
          id: "1",
          seq: 7,
          at,
          kind: "relay.denied",
          actor: "ci",
          target: "shop/prod/DB_URL",
          outcome: "denied_policy",
          digest: "abcdef0123456789",
          prev_digest: "",
          attrs: {},
        },
        {
          id: "2",
          seq: 6,
          at,
          kind: "relay.outcome",
          actor: "agent:a1",
          target: "secret:s1",
          outcome: "ok",
          digest: "0123456789abcdef",
          prev_digest: "",
          attrs: { host: { host: "api.example.com" }, status: { int: 200 } },
        },
      ],
    }),
    listMcpTools: async () => [
      {
        layer: "hub",
        tool: "list_projects",
        description: "Lists projects.",
        enabled: false,
        default_enabled: true,
        overridden: true,
      },
      {
        layer: "agent",
        tool: "brand_new",
        description: "Not in the catalog.",
        enabled: true,
        default_enabled: true,
        overridden: false,
      },
    ],
    listMembers: async () => [
      { user_id: "u2", email: "dana@real.example", role: "admin", created_at: at },
      { user_id: "u1", email: "ada@real.example", role: "owner", created_at: at },
    ],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [
      {
        ...sessionAt,
        id: "ss1",
        used: [{ kind: "http", slug: "s1" }],
        credential_kind: "oauth",
        state: "live" as const,
        ended_at: null,
        calls: 3,
        ip: "203.0.113.7",
        user_agent: "claude-code/2.1.3",
      },
      {
        ...sessionAt,
        id: "ss2",
        used: [{ kind: "mcp", slug: "agent" }],
        credential_kind: null,
        state: "live" as const,
        ended_at: null,
      },
      {
        ...sessionAt,
        id: "ss3",
        used: [{ kind: "http", slug: "s1" }],
        credential_kind: null,
        state: "expired" as const,
        ended_at: in15,
      },
      {
        ...sessionAt,
        id: "ss4",
        used: [
          { kind: "mcp", slug: "agent" },
          { kind: "http", slug: "s1" },
        ],
        credential_kind: null,
        state: "revoked" as const,
        ended_at: at,
      },
    ],
    getAgentPause: async () => true,
    listNotifications: async () => ({
      unread_count: 1,
      items: [
        {
          id: "n1",
          kind: "agents.paused",
          title: "All agents are paused",
          body: "ada@real.example paused every agent in this workspace.",
          level: "urgent",
          product: "Agent Gateway",
          payload: {
            kind: "agents.paused",
            actor: null,
            object_name: null,
            count: null,
            occurred_at: at,
            link: "/access/agents",
          },
          created_at: at,
          read_at: null,
        },
      ],
    }),
    getOrgIcon: async () => "data:image/png;base64,iVBORw0KGgo=",
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [
      { kind: "http", name: "https://api.example.com", origin: "https://api.example.com", header: "Authorization" },
      { kind: "aws", name: "arn:aws:iam::1:role/r", role: "arn:aws:iam::1:role/r" },
    ],
    listInvites: async () => [],
    listMcpClients: async () => [
      {
        id: "c1",
        client_id: "x",
        client_name: "Cursor",
        layer: "hub",
        principal: "dana",
        first_seen_at: at,
        last_seen_at: at,
      },
      {
        id: "c2",
        client_id: "y",
        client_name: "Zed",
        layer: "agent",
        principal: "ci",
        first_seen_at: at,
        last_seen_at: at,
        revoked_at: at,
      },
    ],
  } as unknown as Client;

  await load(whole(api), "o1", { name: "Ada Lovelace", email: "ada@real.example" });

  expect(seed.workspaces).toEqual([
    { name: "Real Org", sub: "eu", region: "eu", icon: "data:image/png;base64,iVBORw0KGgo=" },
  ]);
  expect(seed.projects.map((p) => [p.id, p.description, p.envs])).toEqual([["shop", "The shop", ["prod"]]]);
  // The workspace's list for new projects, and each environment's production tag, come from the API.
  expect(seed.defaults.envs).toEqual([{ name: "prod", production: true }]);
  expect(seed.projects.map((p) => p.prod)).toEqual([["prod"]]);
  expect(seed.secrets).toEqual([
    {
      id: "s1",
      project: "shop",
      env: "prod",
      name: "DB_URL",
      version: 3,
      updated: 1793491200,
      lastUsed: null,
      grants: [{ agent: "ci", expires: null, mode: "relay", given: 1793491200 }],
    },
  ]);
  expect(seed.agents.map((a) => a.name)).toEqual(["ci"]);
  // Its profile names its client, and its last call through the gateway is its last-seen time.
  expect(seed.agents[0]).toMatchObject({ machine: "Claude Code 2.1.3", lastSeen: 1793491200 + 900 });
  expect(seed.agents[0]!.profile?.type).toBe("person");
  // An outcome the console does not know is shown as a denial, never as a success.
  expect(seed.events).toMatchObject([
    { seq: 7, label: "relay.denied", outcome: "denied", digest: "abcdef01" },
    { seq: 6, label: "relay.outcome", outcome: "ok" },
  ]);
  // Sessions (T8, one per connection since agent data model v2 slice V3): one used a secret, so it is placed in its
  // project and environment; the MCP one names none; one that used both lists both. The API's expiry and state are
  // kept; an ended session carries when it ended.
  expect(seed.sessions).toEqual([
    {
      id: "ss1",
      agent: "ci",
      project: "shop",
      env: "prod",
      secrets: ["DB_URL"],
      started: 1793491200,
      expires: 1793491200 + 900,
      state: "active",
      kind: "http",
      kinds: ["http"],
      credential: "oauth",
      calls: 3,
      ip: "203.0.113.7",
      userAgent: "claude-code/2.1.3",
      lastSeen: 1793491200,
    },
    expect.objectContaining({ id: "ss2", project: "", env: "", secrets: ["Agent MCP"], kind: "mcp" }),
    expect.objectContaining({ id: "ss3", state: "expired", endedAt: 1793491200 + 900 }),
    expect.objectContaining({
      id: "ss4",
      state: "revoked",
      endedAt: 1793491200,
      project: "shop",
      secrets: ["DB_URL", "Agent MCP"],
      kinds: ["mcp", "http"],
    }),
  ]);
  expect(seed.agentPause.on).toBe(true);
  expect([seed.shares, seed.connections, seed.groups]).toEqual([[], [], []]);
  // Sample project members are dropped; the viewer's own project roles come from the API (the open build: admin).
  expect(seed.projectMembers).toEqual({ shop: { "ada@real.example": "Admin" } });
  // The viewer comes first, under the name in their token; other members are shown by email.
  expect(seed.members.map((m) => [m.name, m.email, m.role, m.joined])).toEqual([
    ["Ada Lovelace", "ada@real.example", "Owner", 1793491200],
    ["dana@real.example", "dana@real.example", "Admin", 1793491200],
  ]);

  const platform = await import("./pages/platform-store");
  const { result } = renderHook(
    () => [platform.useTools()[0], platform.useClients()[0], platform.useNotices()[0]] as const,
  );
  const [toolList, clientList, notices] = result.current;
  // The switch comes from the API, the kind from the catalog; the local layer's rows stay.
  expect(toolList.find((t) => t.id === "hub.list_projects")).toMatchObject({ on: false, kind: "read" });
  expect(toolList.find((t) => t.id === "agent.brand_new")).toMatchObject({ on: true, kind: "act" });
  expect(toolList.filter((t) => t.layer !== "local")).toHaveLength(2);
  expect(toolList.some((t) => t.layer === "local")).toBe(true);
  // A revoked client is not listed; an app the console does not know reads "Other".
  expect(clientList).toMatchObject([{ id: "c1", app: "Cursor", as: "dana" }]);
  // The inbox comes from the API, in its words, with the console route to open.
  expect(notices).toEqual([
    {
      id: "n1",
      at: 1793491200,
      read: false,
      title: "All agents are paused",
      body: "ada@real.example paused every agent in this workspace.",
      product: "Agent Gateway",
      level: "urgent",
      href: "#/access/agents",
    },
  ]);
  const { useReqs } = await import("./pages/gateway-data");
  const reqs = renderHook(() => useReqs()[0]).result.current;
  expect(reqs.map((r) => [r.host, r.agent, r.name, r.result])).toEqual([
    ["", "ci", "shop/prod/DB_URL", "Blocked"],
    ["api.example.com", "ci", "DB_URL", "Allowed"],
  ]);
});

test("write calls the API with the API's ids and changes the page only when the call succeeded", async () => {
  const calls: unknown[][] = [];
  let freeze = false;
  let billing = false;
  const said: string[] = [];
  const api = {
    getOrg: async () => ({ id: "o1", name: "Org", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p1", name: "shop", description: "", ...stamp }],
    listEnvironments: async () => [
      { id: "e1", project_id: "p1", name: "prod", description: "", production: true, ...stamp },
    ],
    listSecrets: async () => [],
    listAgents: async () => [{ id: "a1", name: "ci", description: "", ...stamp }],
    listGrants: async () => [
      {
        id: "g1",
        agent_id: "a1",
        secret_id: "s1",
        secret_name: "X",
        mode: "delegate",
        scope: { actions: ["s3:GetObject"] },
        created_at: at,
      },
    ],
    listAuditEvents: async (o?: { cursor?: string | null }) => {
      calls.push(["listAuditEvents", o?.cursor ?? null]);
      const e = {
        id: "1",
        at,
        kind: "relay.used",
        actor: "ci",
        outcome: "ok",
        digest: "aaaaaaaa",
        prev_digest: "",
        attrs: {},
      };
      return o?.cursor ? { items: [{ ...e, seq: 1 }] } : { items: [{ ...e, seq: 2 }], next: "page-2" };
    },
    listMembers: async () => [{ user_id: "u2", email: "dana@real.example", role: "member", created_at: at }],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [
      {
        id: "i1",
        email: "new@real.example",
        role: "admin",
        invited_by: "u1",
        created_at: at,
        expires_at: "2999-01-01T00:00:00Z",
        accepted_at: null,
        revoked_at: null,
      },
      {
        id: "i2",
        email: "gone@real.example",
        role: "member",
        invited_by: "u1",
        created_at: at,
        expires_at: "2999-01-01T00:00:00Z",
        accepted_at: null,
        revoked_at: at,
      },
    ],
    createInvite: async (...a: unknown[]) => (
      calls.push(["createInvite", ...a]),
      { invite: { id: "i3" }, token: "tok" }
    ),
    revokeInvite: async (...a: unknown[]) => void calls.push(["revokeInvite", ...a]),
    setMemberRole: async (...a: unknown[]) => void calls.push(["setMemberRole", ...a]),
    removeMember: async (...a: unknown[]) => void calls.push(["removeMember", ...a]),
    updateProject: async (...a: unknown[]) => void calls.push(["updateProject", ...a]),
    deleteProject: async (...a: unknown[]) => void calls.push(["deleteProject", ...a]),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    createProject: async (...a: unknown[]) => (calls.push(["createProject", ...a]), { id: "p9" }),
    createEnvironment: async (...a: unknown[]) => (calls.push(["createEnvironment", ...a]), { id: "e2" }),
    updateEnvironment: async (...a: unknown[]) => (calls.push(["updateEnvironment", ...a]), {}),
    setDefaultEnvironments: async (...a: unknown[]) => (calls.push(["setDefaultEnvironments", ...a]), []),
    revokeGrant: async (...a: unknown[]) => void calls.push(["revokeGrant", ...a]),
    createGrant: async (...a: unknown[]) => (calls.push(["createGrant", ...a]), { id: "g2" }),
    revokeAgentSession: async (...a: unknown[]) => void calls.push(["revokeAgentSession", ...a]),
    revokeAllAgentSessions: async (...a: unknown[]) => (calls.push(["revokeAllAgentSessions", ...a]), 2),
    // An admin freeze stops agents too, so a resume of the pause leaves them stopped: the API answers paused.
    // A billing hold stops agents and refuses a resume (423).
    setAgentPause: async (...a: unknown[]) => {
      calls.push(["setAgentPause", ...a]);
      if (billing && !a[0]) throw new Error("Agents are stopped by a billing hold");
      return freeze || a[0];
    },
    listHolds: async () => [
      ...(freeze
        ? [
            {
              key: "admin.hold",
              stops: ["changes", "agents"],
              reason: "Incident drill",
              placed_at: at,
              placed_by: "user",
            },
          ]
        : []),
      ...(billing
        ? [{ key: "billing.unpaid", stops: ["agents"], reason: "Invoice unpaid", placed_at: at, placed_by: "system" }]
        : []),
    ],
    liftHold: async (...a: unknown[]) => {
      calls.push(["liftHold", ...a]);
      freeze = false;
    },
    deleteAgent: async () => {
      throw new Error("agent is in use");
    },
    createAgent: async (...a: unknown[]) => {
      calls.push(["createAgent", ...a]);
      return { agent: { id: "a9" }, enrollment_secret: "lse_test" };
    },
  } as unknown as Client;
  await load(whole(api), "o1", { name: "Ada", email: "ada@real.example" });
  // A pending invite is listed after the members; a revoked one is not.
  expect(seed.members.map((m) => [m.email, m.role, m.invited ?? false])).toEqual([
    ["dana@real.example", "Member", false],
    ["new@real.example", "Admin", true],
  ]);
  calls.length = 0;
  const settle = () => new Promise((r) => setTimeout(r));
  let done = 0;

  write(
    (r) => r.createEnv("shop", "dev"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.regrant("s1", "ci", 1793491200),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    ["createEnvironment", "p1", { name: "dev" }],
    ["revokeGrant", "a1", "g1"],
    // A new expiry keeps what the grant was: still delegate, with its scope.
    [
      "createGrant",
      "a1",
      {
        secret_id: "s1",
        mode: "delegate",
        scope: { actions: ["s3:GetObject"] },
        expires_at: "2026-11-01T00:00:00.000Z",
      },
    ],
  ]);
  expect(done).toBe(2);

  // A new agent's end and IP allow-list go with it; with neither, the body has only its name and purpose.
  calls.length = 0;
  write(
    (r) => r.createAgent("nightly", "Syncs billing", { expires: 1793491200, allowedCidrs: ["203.0.113.0/24"] }),
    () => {},
    (m) => said.push(m),
  );
  write(
    (r) => r.createAgent("ci", "Runs the tests"),
    () => {},
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    [
      "createAgent",
      {
        name: "nightly",
        description: "Syncs billing",
        expires_at: "2026-11-01T00:00:00.000Z",
        allowed_cidrs: ["203.0.113.0/24"],
      },
    ],
    ["createAgent", { name: "ci", description: "Runs the tests" }],
  ]);

  // Tagging production is a PATCH of the environment; the default list is replaced as a whole.
  calls.length = 0;
  let tagged = 0;
  write(
    (r) => r.setProduction("shop", "dev", true),
    () => tagged++,
    (m) => said.push(m),
  );
  write(
    (r) => r.setDefaultEnvs([{ name: "main", production: true }]),
    () => tagged++,
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    ["updateEnvironment", "p1", "e2", { production: true }],
    ["setDefaultEnvironments", [{ name: "main", production: true }]],
  ]);
  expect(tagged).toBe(2);

  // T8: revoking sessions goes to the API one by one, or all at once; then the live list is read again. A pause is
  // one call, and the console remembers the answer.
  calls.length = 0;
  const after: seed.Session[][] = [];
  write(
    (r) => r.revokeSessions(["ss1", "ss2"], false),
    (now) => now && after.push(now),
    (m) => said.push(m),
  );
  await settle();
  write(
    (r) => r.revokeSessions([], true),
    (now) => now && after.push(now),
    (m) => said.push(m),
  );
  write(
    (r) => r.pauseAgents(true),
    () => {},
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    ["revokeAgentSession", "ss1"],
    ["revokeAgentSession", "ss2"],
    ["revokeAllAgentSessions"],
    ["setAgentPause", true],
  ]);
  expect(after).toEqual([[], []]);
  expect(seed.agentPause.on).toBe(true);

  // Resume follows the server, not the click: while the freeze stands, agents stay stopped and the hold is named.
  freeze = true;
  let resumed: { paused: boolean; holds: { reason: string }[] } | undefined;
  write(
    (r) => r.pauseAgents(false),
    (now) => (resumed = now),
    (m) => said.push(m),
  );
  await settle();
  expect(resumed?.paused).toBe(true);
  expect(resumed?.holds.map((h) => h.reason)).toEqual(["Incident drill"]);
  expect(seed.agentPause.on).toBe(true);
  // Lifting the admin's hold reads the holds again.
  let left: unknown[] | undefined;
  write(
    (r) => r.liftHold("admin.hold"),
    (now) => (left = now),
    (m) => said.push(m),
  );
  await settle();
  expect(left).toEqual([]);
  expect(seed.holds.items).toEqual([]);
  // A billing hold placed after the page loaded refuses the resume: the holds are read again, so the pill learns why.
  billing = true;
  let refused: string | undefined;
  write(
    (r) => r.pauseAgents(false),
    () => {},
    (m) => (refused = m),
  );
  await settle();
  expect(refused).toContain("billing hold");
  expect(seed.holds.items.map((h) => h.key)).toEqual(["billing.unpaid"]);
  billing = false;
  seed.holds.items = [];
  // A hold placed while the page is open shows up when the console reads the holds again (another page, the tab
  // focused again), without a reload; a lifted one goes.
  freeze = true;
  let reread: { key: string }[] | undefined;
  write(
    (r) => r.holds(),
    (now) => (reread = now),
    (m) => said.push(m),
  );
  await settle();
  expect(reread?.map((h) => h.key)).toEqual(["admin.hold"]);
  freeze = false;
  write(
    (r) => r.holds(),
    (now) => (reread = now),
    (m) => said.push(m),
  );
  await settle();
  expect(reread).toEqual([]);
  expect(seed.holds.items).toEqual([]);
  // An API that cannot list holds answers nothing: the console keeps what it shows rather than an empty list, so a
  // paused workspace is not shown as running.
  const listHolds = api.listHolds;
  (api as { listHolds: () => Promise<unknown> }).listHolds = async () => {
    throw new Error("404");
  };
  seed.holds.items = [{ key: "admin.agents", stops: ["agents"], reason: "", placed_at: at, placed_by: "user" }];
  let failed: unknown = "unset";
  write(
    (r) => r.holds(),
    (now) => (failed = now),
    (m) => said.push(m),
  );
  await settle();
  expect(failed).toBeUndefined();
  expect(seed.holds.items.map((h) => h.key)).toEqual(["admin.agents"]);
  (api as { listHolds: typeof listHolds }).listHolds = listHolds;
  seed.holds.items = [];

  // The API gives a new project its environments; the console learns them, so a secret can go in at once.
  calls.length = 0;
  let made: seed.DefaultEnv[] | undefined;
  write(
    (r) => r.createProject("api"),
    (envs) => (made = envs),
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([["createProject", { name: "api" }]]);
  expect(made).toEqual([{ name: "prod", production: true }]);

  // An environment's agent limits are saved with whom they hold for, and read back.
  const limits = { v: 2, rules: [], git: "deny" } as const;
  const env = api as unknown as Record<string, unknown>;
  const { updateEnvironment } = env;
  env.updateEnvironment = async (...a: unknown[]) => ({ name: "prod", production: true, ...(a[2] as object) });
  let set: unknown;
  write(
    (r) => r.setEnvironmentLimits("api", "prod", limits as never, false),
    (now) => (set = now),
    (m) => said.push(m),
  );
  await settle();
  expect(set).toEqual({ limits, agentIdentities: false });
  env.updateEnvironment = updateEnvironment;

  // Which differences between environments are on purpose, by the names the page knows them by.
  const comparison = [
    { environment_id: "e1", compared: false, not_needed: [] },
    { environment_id: "e2", compared: true, not_needed: ["KEY"] },
  ];
  env.getEnvironmentComparison = async () => ({ environments: comparison });
  env.updateEnvironmentComparison = async (...a: unknown[]) => void calls.push(["updateEnvironmentComparison", ...a]);
  calls.length = 0;
  let marks: unknown;
  write(
    async (r) => {
      await r.setComparison("shop", "dev", { not_needed: ["KEY"] });
      return r.comparison("shop");
    },
    (now) => (marks = now),
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([["updateEnvironmentComparison", "p1", "e2", { not_needed: ["KEY"] }]]);
  expect(marks).toMatchObject({ leftOut: [expect.any(String)], notNeeded: { dev: ["KEY"] } });

  // A refused call and an action with no endpoint leave the page as it was and say why.
  write(
    (r) => r.deleteAgent("ci"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.unsupported("Changing the role of a pending invite"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(done).toBe(2);
  expect([...said].sort()).toEqual([
    "Changing the role of a pending invite is not connected to the control plane yet.",
    "agent is in use",
  ]);

  // Older audit events load by the cursor the first page gave, until there is none.
  expect([seed.events.map((e) => e.seq), hasOlderEvents()]).toEqual([[2], true]);
  write(
    (r) => r.olderEvents(),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect([seed.events.map((e) => e.seq), hasOlderEvents()]).toEqual([[2, 1], false]);

  // A project's description, a new name and its deletion go by the project's id. After a rename the console knows
  // the project, and its environments, by the new name only.
  calls.length = 0;
  write(
    (r) => r.saveProject("shop", { description: "The shop" }),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  write(
    (r) => r.saveProject("shop", { name: "store", description: "The store" }),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect([auditIds.project("shop"), auditIds.project("store")]).toEqual([[], ["p1"]]);
  expect([auditIds.env("prod", ["shop"]).length, auditIds.env("prod", ["store"]).length]).toEqual([0, 1]);
  write(
    (r) => r.deleteProject("store"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    ["updateProject", "p1", { description: "The shop" }],
    ["updateProject", "p1", { name: "store", description: "The store" }],
    ["deleteProject", "p1"],
  ]);
  // The deleted project's ids are forgotten: a later change to it is refused, not sent.
  write(
    (r) => r.createEnv("store", "qa"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(said.at(-1)).toMatch(/no id for store/);

  // Member actions go by the API's ids; the invite's token comes back to be shown once.
  calls.length = 0;
  let token: string | undefined;
  write(
    (r) => r.invite("zoe@real.example", "Member"),
    (t) => void (token = t?.token),
    (m) => said.push(m),
  );
  write(
    (r) => r.setRole("dana@real.example", "Admin"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.removeMember("dana@real.example"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.cancelInvite("new@real.example"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.setRole("dana@real.example", "Superuser"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(token).toBe("tok");
  expect(calls).toEqual([
    ["createInvite", "zoe@real.example", "member"],
    ["setMemberRole", "u2", "admin"],
    ["removeMember", "u2"],
    ["revokeInvite", "i1"],
  ]);
  expect(said.at(-1)).toMatch(/no role named Superuser/);
});

test("a link to an export or to a workspace's page names the workspace, and no other address does", () => {
  expect(linkedOrg("#/export/org_1/wex_1")).toBe("org_1");
  expect(linkedOrg("#/workspace/org_1/billing")).toBe("org_1");
  for (const hash of ["", "#/home", "#/export", "#/export/org_1", "#/workspace/org_1", "#/secrets/export/x"])
    expect(linkedOrg(hash)).toBeUndefined();
  // On one workspace alone (sample data, the dev org header) there is no other to open.
  expect(openWorkspace("org_1")).toBe("open");
});

test("the console opens the organization this browser last chose, if the person is still in it", async () => {
  const orgs = [
    { id: "o1", name: "Ada's workspace", role: "owner" },
    { id: "o2", name: "Acme", role: "admin" },
  ];
  localStorage.clear();
  expect(chooseOrg(orgs)?.id).toBe("o1"); // nothing chosen yet: the first one
  rememberOrg("o2");
  expect(chooseOrg(orgs)?.id).toBe("o2");
  expect(chooseOrg([orgs[0]!])?.id).toBe("o1"); // removed from Acme since: back to the one left
  expect(chooseOrg([])).toBeUndefined();
  localStorage.removeItem("locksmith.org");
  expect(chooseOrg(orgs, "o2")?.id).toBe("o2"); // the single sign-on workspace when nothing was chosen

  const api = {
    getOrg: async () => ({ id: "o2", name: "Acme", region: "eu", ...stamp }),
    listProjects: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [],
  } as unknown as Client;
  const renamed: unknown[][] = [];
  Object.assign(api, { renameOrg: async (...a: unknown[]) => void renamed.push(a) });
  await load(whole(api), "current", { name: "Ada", email: "ada@real.example" }, { orgs, chosen: orgs[1]! });
  // The switcher offers every organization, and the console starts on the chosen one.
  expect(seed.workspaces).toEqual([
    { name: "Ada's workspace", sub: "Owner" },
    { name: "Acme", sub: "Admin", region: "eu" },
  ]);
  expect(startWorkspace()).toBe(1);

  // Renaming goes to the organization the console is showing.
  let done = false;
  write(
    (r) => r.renameOrg("Acme Ltd"),
    () => void (done = true),
    () => {},
  );
  await new Promise((r) => setTimeout(r));
  expect([renamed, done]).toEqual([[["o2", "Acme Ltd"]], true]);
});

test("machines are the organization's workload identities, reading what their agent's grants allow in a project", async () => {
  const calls: unknown[][] = [];
  const said: string[] = [];
  const gh = {
    id: "w1",
    name: "deploy",
    issuer_kind: "github",
    issuer: "https://token.actions.githubusercontent.com",
    audience: "https://api.example",
    agent_id: "a1",
    conditions: [
      { claim: "repository", pattern: "acme/shop" },
      { claim: "ref", pattern: "refs/heads/main" },
    ],
    handle: "lsw_x",
    created_at: at,
    last_used_at: at,
  };
  const api = {
    getOrg: async () => ({ id: "o1", name: "Org", region: "eu", ...stamp }),
    listProjects: async () => [
      { id: "p1", name: "shop", description: "", ...stamp },
      { id: "p2", name: "blog", description: "", ...stamp },
    ],
    listEnvironments: async (p: string) => [
      { id: `${p}-dev`, project_id: p, name: "dev", description: "", ...stamp },
      { id: `${p}-prod`, project_id: p, name: "prod", description: "", production: true, ...stamp },
    ],
    listSecrets: async (p: string, e: string) =>
      p === "p1" && e === "p1-prod"
        ? [{ id: "s1", project_id: p, environment_id: e, name: "DB_URL", description: "", version_count: 1, ...stamp }]
        : [],
    listAgents: async () => [
      { id: "a1", name: "ci", description: "", ...stamp },
      { id: "a2", name: "k8s", description: "", ...stamp },
    ],
    listGrants: async (a: string) =>
      a === "a1"
        ? [{ id: "g1", agent_id: "a1", secret_id: "s1", secret_name: "DB_URL", mode: "relay", created_at: at }]
        : [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [],
    listInvites: async () => [],
    listWorkloadIdentities: async () => [gh],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    createWorkloadIdentity: async (body: Record<string, unknown>) => (
      calls.push(["createWorkloadIdentity", body]),
      { ...gh, ...body, id: "w2", issuer: String(body.issuer ?? ""), last_used_at: null }
    ),
    deleteWorkloadIdentity: async (...a: unknown[]) => void calls.push(["deleteWorkloadIdentity", ...a]),
  } as unknown as Client;
  await load(whole(api), "o1", { name: "Ada", email: "ada@real.example" });
  const { toMachine } = await import("./pages/access-store");
  const { workloadIdentities } = await import("./live");

  // Shown on every project; it reads only where its agent holds a grant.
  expect(toMachine(workloadIdentities()[0]!, "shop")).toEqual({
    name: "deploy",
    kind: "GitHub Actions",
    cond: [
      ["Repository", "acme/shop"],
      ["Branch", "main"],
    ],
    envs: ["prod"],
    last: 1793491200,
    tail: "",
    agent: "ci",
  });
  expect(toMachine(workloadIdentities()[0]!, "blog").envs).toEqual([]);

  const settle = () => new Promise((r) => setTimeout(r));
  let made: unknown;
  write(
    (r) =>
      r.addMachine({
        preset: "kubernetes",
        name: "workers",
        agent: "k8s",
        audience: "https://api.example",
        issuer: "https://oidc.example",
        namespace: "prod",
        serviceaccount: "workers",
      }),
    (m) => (made = m),
    (m) => said.push(m),
  );
  write(
    (r) => r.revokeMachine("deploy"),
    () => undefined,
    (m) => said.push(m),
  );
  await settle();
  expect(said).toEqual([]);
  // The agent goes by its id; a service account becomes the cluster's subject claim. No secret is sent.
  expect(calls).toEqual([
    [
      "createWorkloadIdentity",
      {
        name: "workers",
        agent_id: "a2",
        audience: "https://api.example",
        issuer_kind: "oidc",
        issuer: "https://oidc.example",
        conditions: [{ claim: "sub", pattern: "system:serviceaccount:prod:workers" }],
      },
    ],
    ["deleteWorkloadIdentity", "w1"],
  ]);
  expect(toMachine(made as never, "shop")).toMatchObject({
    kind: "Kubernetes",
    cond: [["Service account", "prod/workers"]],
    envs: [],
    last: null,
    agent: "k8s",
  });
  expect(workloadIdentities().map((w) => w.name)).toEqual(["workers"]);
});

test("a member's console opens without the invite list, which only owners and admins may read", async () => {
  let asked = false;
  const api = {
    getOrg: async () => ({ id: "o2", name: "Team", region: "eu", ...stamp }),
    listProjects: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [{ user_id: "u2", email: "bob@real.example", role: "member", created_at: at }],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => {
      asked = true;
      throw new Error("Forbidden");
    },
  } as unknown as Client;
  const team = { id: "o2", name: "Team", role: "member" };
  await load(
    whole(api),
    "current",
    { name: "Bob", email: "bob@real.example" },
    {
      orgs: [{ id: "o1", name: "Ada's workspace", role: "owner" }, team],
      chosen: team,
    },
  );
  expect(asked).toBe(false);
  expect(seed.members.map((m) => [m.email, m.role])).toEqual([["bob@real.example", "Member"]]);
});

test("a member opens the projects their project roles give them, with that role", async () => {
  const project = (id: string, name: string) => ({ id, name, description: "", ...stamp });
  const api = {
    getOrg: async () => ({ id: "o2", name: "Team", region: "eu", ...stamp }),
    listProjects: async () => [project("p1", "shop"), project("p2", "billing")],
    listEnvironments: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [{ user_id: "u2", email: "bob@real.example", role: "member", created_at: at }],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: null, projects: [{ project_id: "p2", role: "viewer" }] }),
    listBindings: async () => [],
  } as unknown as Client;
  const team = { id: "o2", name: "Team", role: "member" };
  await load(whole(api), "current", { name: "Bob", email: "bob@real.example" }, { orgs: [team], chosen: team });
  expect(seed.projectMembers).toEqual({ billing: { "bob@real.example": "Viewer" } });
  // A role opens the whole project; without one, single secrets of it do not, so its keys are not asked for.
  expect(opensByGrantOnly("billing")).toBe(false);
  expect(opensByGrantOnly("shop")).toBe(true);
});

test("what a connected app makes shows without a reload, and nothing is listed when nothing is new", async () => {
  const project = (id: string, name: string) => ({ id, name, description: "", ...stamp });
  let made = false;
  const event = (seq: number, kind: string, target: string, attrs: object) => ({
    seq,
    id: `e${seq}`,
    digest: "0123456789",
    at,
    kind,
    actor: "user:u1",
    target,
    outcome: "ok",
    attrs,
  });
  const place = { project_id: { id: "p2" }, environment_id: { id: "e2" } };
  const listProjects = vi.fn(async () =>
    made ? [project("p1", "shop"), project("p2", "made-by-app")] : [project("p1", "shop")],
  );
  const listSecrets = vi.fn(async () => [{ id: "sec_new", name: "PAY_KEY", current_version: 1, tags: [], ...stamp }]);
  const api = {
    getOrg: async () => ({ id: "o3", name: "Team", region: "eu", ...stamp }),
    listProjects,
    listEnvironments: async (p: string) =>
      p === "p2" ? [{ id: "e2", name: "qa", production: false, restricted: true, ...stamp }] : [],
    listSecrets,
    listAgents: async () => (made ? [{ id: "a_new", name: "app-bot", description: "", ...stamp }] : []),
    listGrants: async () => [
      { id: "g_new", agent_id: "a_new", secret_id: "sec_new", mode: "relay", expires_at: null, ...stamp },
    ],
    listAgentProfiles: async () => ({ items: [] }),
    listAuditEvents: async () => ({
      items: made
        ? [
            event(11, "grant.created", "grant:g_new", { agent_id: { id: "a_new" } }),
            event(10, "agent.created", "agent:a_new", {}),
            event(9, "secret.created", "secret:sec_new", place),
            event(8, "environment.created", "environment:e2", place),
            event(7, "project.created", "project:p2", { project_id: { id: "p2" } }),
          ]
        : [event(1, "org.created", "org:o3", {})],
    }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [{ user_id: "u1", email: "ada@real.example", role: "owner", created_at: at }],
    listInvites: async () => [],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin", projects: [] }),
    listBindings: async () => [],
  } as unknown as Client;
  const team = { id: "o3", name: "Team", role: "owner" };
  await load(whole(api), "current", { name: "Ada", email: "ada@real.example" }, { orgs: [team], chosen: team });
  listProjects.mockClear();
  expect(await learnNew()).toBeNull();
  expect(listProjects).not.toHaveBeenCalled();
  made = true;
  // Whichever page looks, the shell gets what was found.
  const shell = vi.fn();
  const stop = onLearned(shell);
  // A read that fails half-way shows nothing and loses nothing: the next look finds it all.
  listSecrets.mockRejectedValueOnce(new Error("offline"));
  await expect(learnNew()).rejects.toThrow("offline");
  expect(shell).not.toHaveBeenCalled();
  expect(seed.projects.map((p) => p.id)).not.toContain("made-by-app");
  await learnNew();
  stop();
  expect(shell).toHaveBeenCalledWith(
    expect.objectContaining({
      agents: [expect.objectContaining({ name: "app-bot" })],
      projectMembers: expect.objectContaining({ "made-by-app": expect.anything() }),
    }),
  );
  expect(seed.projects.map((p) => [p.id, p.envs])).toContainEqual(["made-by-app", ["qa"]]);
  const { useSecrets } = await import("./pages/gateway-data");
  // Its environment is restricted, so it is too; and the new agent's grant is on it.
  expect(useSecrets.get()).toContainEqual(
    expect.objectContaining({
      project: "made-by-app",
      env: "qa",
      name: "PAY_KEY",
      restricted: true,
      grants: [expect.objectContaining({ agent: "app-bot" })],
    }),
  );
  // Activity names it at once, not after a reload.
  expect(refName("secret:sec_new")).toBe("made-by-app/qa/PAY_KEY");
  // Read once: the next look finds nothing newer.
  listProjects.mockClear();
  expect(await learnNew()).toBeNull();
  expect(listProjects).not.toHaveBeenCalled();
});

test("adding a secret seals the value in the browser; a failed seal leaves no empty secret", async () => {
  let failDelete = false;
  let failBinding = false;
  let hold = false;
  const calls: unknown[][] = [];
  const key = {
    key_ref: "k1",
    org_ref: "o1",
    environment_id: "e1",
    environment_ref: "e1",
    public_key: "pk",
    signature: "sig",
  };
  const api = {
    getOrg: async () => ({ id: "o1", name: "Org", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p1", name: "shop", description: "", ...stamp }],
    listEnvironments: async () => [
      { id: "e1", project_id: "p1", name: "prod", description: "", production: true, ...stamp },
    ],
    listSecrets: async () => [],
    listAgents: async () => [],
    listGrants: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMembers: async () => [],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [],
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    getSealKey: async (...a: unknown[]) => (calls.push(["getSealKey", ...a]), key),
    createSecret: async (...a: unknown[]) => (
      calls.push(["createSecret", ...a]),
      { id: `s${calls.length}`, seal_ref: `ref-s${calls.length}` }
    ),
    createSealedVersion: async (...a: unknown[]) => {
      calls.push(["createSealedVersion", ...a]);
      if (hold)
        throw Object.assign(new Error("waits"), { problem: { type: "urn:locksmith:problem:approval-required" } });
      return { version: (a[3] as { version: number }).version };
    },
    deleteSecret: async (...a: unknown[]) => {
      calls.push(["deleteSecret", ...a]);
      if (failDelete) throw new Error("refused");
    },
    createGatewayBinding: async (b: { spec: object }) => {
      calls.push(["createGatewayBinding", b]);
      if (failBinding) throw new Error("That host is not allowed.");
      return { id: "gwb1", ...b };
    },
    getSecret: async (...a: unknown[]) => (calls.push(["getSecret", ...a]), { id: a[2], seal_ref: `ref-${a[2]}` }),
  } as unknown as Client;
  await load(whole(api), "o1");
  const settle = () => new Promise((r) => setTimeout(r));
  const said: string[] = [];
  const got: unknown[] = [];

  // Without a pinned verifying key nothing is created or sent.
  vi.stubEnv("VITE_SEAL_VERIFYING_KEY", "");
  write(
    (r) => r.addSecret("shop", "prod", "API_KEY", "v"),
    (x) => got.push(x),
    (m) => said.push(m),
  );
  await settle();
  expect([calls, said]).toEqual([
    [],
    ["This console was built without a seal verifying key, so it cannot encrypt a value."],
  ]);

  vi.stubEnv("VITE_SEAL_VERIFYING_KEY", "dmsta2V5");
  write(
    (r) => r.addSecret("shop", "prod", "API_KEY", "plain-value"),
    (x) => got.push(x),
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    ["getSealKey", "p1", "e1"],
    ["createSecret", "p1", "e1", { name: "API_KEY" }],
    [
      "createSealedVersion",
      "p1",
      "e1",
      "s2",
      { version: 1, key_ref: "k1", ciphertext: "ct:ref-s2:1", wrapped_dek: "wd" },
    ],
  ]);
  expect(got).toEqual(["s2"]);
  expect(JSON.stringify(calls)).not.toContain("plain-value");
  // The ledger names the new secret at once, not "A hidden or removed secret" until the next sign-in.
  expect(refName("secret:s2")).toBe("shop/prod/API_KEY");

  // A key the pinned signer did not sign: the just-created metadata is deleted again, and the page says why.
  // The environment's key was fetched once for the page, so this write does not fetch it again.
  calls.length = 0;
  write(
    (r) => r.addSecret("shop", "prod", "OTHER", "refuse"),
    (x) => got.push(x),
    (m) => said.push(m),
  );
  await settle();
  expect(calls.map((c) => c[0])).toEqual(["createSecret", "deleteSecret"]);
  expect(said.at(-1)).toMatch(/not signed/);

  // Where changes need approval the write is refused but kept: the name must stay, or its waiting value goes with it.
  calls.length = 0;
  hold = true;
  let held: unknown;
  await send((r) => r.addSecret("shop", "prod", "HELD", "v")).catch((e: unknown) => (held = e));
  hold = false;
  expect(waitsForApproval(held)).toBe(true);
  expect(calls.map((c) => c[0])).not.toContain("deleteSecret");
  expect(seed.secrets.find((s) => s.name === "HELD")?.version).toBe(0);

  // When the empty secret cannot be removed either, the page says so instead of leaving it unmentioned.
  failDelete = true;
  write(
    (r) => r.addSecret("shop", "prod", "OTHER", "refuse"),
    (x) => got.push(x),
    (m) => said.push(m),
  );
  await settle();
  failDelete = false;
  expect(said.at(-1)).toMatch(/not signed.*The empty secret OTHER could not be removed/);

  // A failed write drops the kept key, so the next one fetches it again. A new version is the next number, sealed for it.
  calls.length = 0;
  write(
    (r) => r.newVersion("shop", "prod", "s9", 4, "next-value"),
    (x) => got.push(x),
    (m) => said.push(m),
  );
  await settle();
  expect(calls.map((c) => c[0])).toEqual(["getSecret", "getSealKey", "createSealedVersion"]);
  expect(calls.at(-1)).toEqual([
    "createSealedVersion",
    "p1",
    "e1",
    "s9",
    { version: 5, key_ref: "k1", ciphertext: "ct:ref-s9:5", wrapped_dek: "wd" },
  ]);
  expect(got.at(-1)).toBe(5);

  // An SSH server: its key is sealed as a secret, then the binding names that secret.
  const ssh = { name: "web", kind: "ssh", spec: { host: "web.example.com" } } as unknown as NewGatewayBinding;
  const add = (name: string) => send((r) => r.addWithBinding("shop", "prod", name, "plain-key", ssh));
  const named = (name: string) => seed.secrets.find((s) => s.name === name);
  calls.length = 0;
  const added = (await add("SSH_A"))!;
  expect(calls.map((c) => c[0])).toEqual(["createSecret", "createSealedVersion", "createGatewayBinding"]);
  expect(calls.at(-1)![1]).toEqual({ ...ssh, spec: { host: "web.example.com", secret_id: added.id } });
  expect(added.waits).toBe(false);
  expect(JSON.stringify(calls)).not.toContain("plain-key");

  // The key waits for approval: the server is still saved, for the key that is on its way.
  hold = true;
  const waiting = (await add("SSH_HELD"))!;
  hold = false;
  expect(waiting.waits).toBe(true);
  expect(calls.at(-1)![1]).toMatchObject({ spec: { secret_id: waiting.id } });

  // A refused server takes its key with it, so the name is free again.
  failBinding = true;
  calls.length = 0;
  await expect(add("SSH_B")).rejects.toThrow(/^That host is not allowed\.$/);
  expect(calls.map((c) => c[0]).slice(-2)).toEqual(["createGatewayBinding", "deleteSecret"]);
  expect(named("SSH_B")).toBeUndefined();

  // When the key cannot be removed either, the page says so and keeps showing it.
  failDelete = true;
  await expect(add("SSH_C")).rejects.toThrow(/not allowed.*The secret SSH_C with its key could not be removed/);
  expect(named("SSH_C")).toBeDefined();
  failDelete = failBinding = false;
  vi.unstubAllEnvs();
});

test("timers read only while the page is visible and someone used it lately, so the database can pause", () => {
  const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
  const start = Date.now();
  document.dispatchEvent(new Event("keydown"));
  pollingAllowed(); // starts watching
  document.dispatchEvent(new Event("keydown"));
  expect(pollingAllowed(start + 1_000)).toBe(true);
  expect(pollingAllowed(Date.now() + IDLE_MS + 1)).toBe(false);
  visibility.mockReturnValue("hidden");
  expect(pollingAllowed(start + 1_000)).toBe(false);
  visibility.mockRestore();
});

test("every workspace shows, and one whose single sign-on the person came through opens first", () => {
  const older = { id: "o1", name: "Ada's workspace", role: "owner" };
  const workspace = { id: "o2", name: "Acme", role: "member" };
  expect(openableOrgs([older, workspace], workspace.id)).toEqual({
    orgs: [older, workspace],
    ssoWorkspace: workspace.id,
  });
  // Any other sign-in, or a workspace the person is not in: nothing opens first.
  expect(openableOrgs([older, workspace], null)).toEqual({ orgs: [older, workspace], ssoWorkspace: null });
  expect(openableOrgs([older, workspace], "org_elsewhere")).toEqual({ orgs: [older, workspace], ssoWorkspace: null });
});

test("ledger refs a page does not know read as words, never raw ids", () => {
  expect(refName("grant:grt_removed")).toBe("An agent's grant");
  expect(refName("workload:wid_unknown123456")).toBe("A workload identity");
  expect(refName("secret:sec_removed")).toBe("A hidden or removed secret");
  expect(refName("user:unknown")).toBe("Former user");
});

test("workspace events name the environment, project or user they are about, not the workspace", async () => {
  const ev = (seq: number, kind: string, attrs: Record<string, unknown>) => ({
    id: `evt_${seq}`,
    seq,
    at,
    kind,
    actor: "user:u91",
    target: "org:o1",
    outcome: "ok",
    digest: "0123456789abcdef",
    prev_digest: "",
    attrs,
  });
  const api = {
    getOrg: async () => ({ id: "o1", name: "Acme", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p91", name: "depot", description: "", ...stamp }],
    listEnvironments: async () => [
      { id: "e91", project_id: "p91", name: "staging", description: "", production: false, ...stamp },
    ],
    listSecrets: async () => [],
    listGrants: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({
      items: [
        ev(5, "environment.created", { project_id: { id: "p91" }, environment_id: { id: "e91" } }),
        ev(4, "environment.deleted", { project_id: { id: "p91" }, environment_id: { id: "unknown" } }),
        ev(3, "project.created", { project_id: { id: "p91" } }),
        ev(2, "member.role_changed", { member_id: { id: "u92" }, role: { text: "admin" } }),
        ev(1, "member.removed", { member_id: { id: "unknown" } }),
        ev(0, "org.renamed", {}),
        ev(-1, "project.deleted", { project_id: { id: "unknown" } }),
      ],
    }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [
      { user_id: "u91", email: "ida@real.example", role: "owner", created_at: at },
      { user_id: "u92", email: "dina@real.example", role: "admin", created_at: at },
    ],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [],
  } as unknown as Client;
  await load(whole(api), "o1", { name: "Ada", email: "ida@real.example" });

  const rows = Object.fromEntries(seed.events.map((e) => [e.seq, targetName(e.target)]));
  expect(rows).toEqual({
    5: "depot/staging",
    4: "depot/a removed environment",
    3: "depot",
    2: "dina@real.example",
    1: "Former user",
    0: "This workspace",
    [-1]: "A removed project",
  });
  // A user and the place they got access to read together; an event about no one thing keeps its target.
  expect(targetName("user:u92 environment:p91/e91")).toBe("dina@real.example on depot/staging");
  expect(aboutOf({ target: "secret:s1", attrs: { project_id: { id: "p91" } } })).toBeUndefined();
  expect(refName("project:prj_gone")).toBe("A removed project");
  expect(refName("environment:unknown/unknown")).toBe("A removed environment");
});

test("an environment change is named after what it changed", () => {
  const label = (attrs: Record<string, { code: string }>) => labelOf({ kind: "environment.changed", attrs });
  expect(label({ change: { code: "approvers" } })).toBe("environment.approvers_set");
  expect(label({ change: { code: "agent_approvers" } })).toBe("environment.agent_approvers_set");
  expect(label({ change: { code: "approval_policy" } })).toBe("environment.approval_policy_set");
  expect(label({ require_approval: { code: "on" } })).toBe("environment.approval_on");
  expect(label({ change: { code: "agent_limits" } })).toBe("environment.agent_limits_set");
  expect(label({ change: { code: "comparison" } })).toBe("environment.comparison_set");
  expect(label({ require_approval: { code: "off" } })).toBe("environment.approval_off");
  expect(label({ production: { code: "on" } })).toBe("environment.tagged_production");
  expect(label({ production: { code: "off" } })).toBe("environment.untagged_production");
  expect(label({})).toBe("environment.changed");
});

test("the first load's fan-out runs a few reads at a time and keeps their order", async () => {
  const { mapLimit } = await import("./live");
  let running = 0;
  let most = 0;
  const out = await mapLimit([5, 1, 4, 2, 3, 0, 6, 7], 3, async (n, i) => {
    running++;
    most = Math.max(most, running);
    await new Promise((r) => setTimeout(r, n));
    running--;
    return `${i}:${n}`;
  });
  expect(most).toBe(3);
  expect(out).toEqual(["0:5", "1:1", "2:4", "3:2", "4:3", "5:0", "6:6", "7:7"]);
  expect(await mapLimit([], 6, async () => 1)).toEqual([]);
  let started = 0;
  await expect(
    mapLimit([1, 2, 3, 4], 1, async (n) => {
      started++;
      if (n === 2) throw new Error("refused");
      return n;
    }),
  ).rejects.toThrow("refused");
  expect(started).toBe(2);
});

test("targetName keeps free-text targets as they are", () => {
  expect(targetName("acme-api/production/OPENAI_API_KEY → api.openai.com")).toBe(
    "acme-api/production/OPENAI_API_KEY → api.openai.com",
  );
});

test("a token for a workspace connection is sealed to the workspace's own key, with no project", async () => {
  const key = {
    key_ref: "wk1",
    org_ref: "org_1",
    environment_id: "o1",
    environment_ref: "org_1",
    public_key: "pk",
    signature: "sig",
  };
  const calls: unknown[][] = [];
  const api = {
    getOrg: async () => ({ id: "o1", name: "Org", region: "eu", ...stamp }),
    listProjects: async () => [],
    listAgents: async () => [],
    listGrants: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMembers: async () => [],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [],
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    getWorkspaceSealKey: async () => key,
    createWorkspaceIntegrationCredential: async (body: { credential_ref: string }) => (
      calls.push(["credential", body]),
      body.credential_ref
    ),
    createConnection: async (body: unknown) => (calls.push(["connection", body]), body),
    startWorkspaceOAuthFlow: async (provider: string) => (calls.push(["oauth", provider]), {}),
  } as unknown as Client;
  await load(whole(api), "o1");
  vi.stubEnv("VITE_SEAL_VERIFYING_KEY", "dmsta2V5");
  const ref = await send((r) => r.sealConnectionToken(null, "plain-token"));
  expect(calls).toEqual([
    ["credential", { credential_ref: ref, key_ref: "wk1", ciphertext: `ct:${ref}:1`, wrapped_dek: "wd" }],
  ]);
  expect(JSON.stringify(calls)).not.toContain("plain-token");

  // Neither the connection nor a sign-in names a project.
  calls.length = 0;
  await send((r) => r.createConnection(null, { name: "GitHub", provider: "github", auth_method: "oauth" }));
  await send((r) => r.startOAuthSignIn(null, "github"));
  expect(calls).toEqual([
    ["connection", { name: "GitHub", provider: "github", auth_method: "oauth" }],
    ["oauth", "github"],
  ]);

  // An environment's key offered in its place is refused, and nothing is stored.
  calls.length = 0;
  key.environment_ref = "env_1";
  await expect(send((r) => r.sealConnectionToken(null, "plain-token"))).rejects.toThrow(/not the workspace's/);
  expect(calls).toEqual([]);
});
