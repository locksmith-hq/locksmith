// What the console shows once it has loaded from the control plane.
import { expect, test } from "vitest";
import { at, in15, sessionAt, stamp, whole } from "./live.fixture";
import type { Client } from "@locksmith/control-plane-client";
import { load, write } from "./live";
import * as seed from "./data";
import { renderHook } from "@testing-library/react";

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
        conversation: "0d6f2a4e",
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
        state: "live" as const,
        ended_at: null,
      },
      {
        ...sessionAt,
        id: "ss3",
        used: [{ kind: "http", slug: "s1" }],
        state: "ended" as const,
        ended_at: in15,
      },
      {
        ...sessionAt,
        id: "ss4",
        used: [
          { kind: "mcp", slug: "agent" },
          { kind: "http", slug: "s1" },
        ],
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
  // Sessions (T8, one per conversation of an agent): one used a secret, so it is placed in its
  // project and environment; the MCP one names none; one that used both lists both. The API's state is
  // kept; an ended session carries when it ended.
  expect(seed.sessions).toEqual([
    {
      id: "ss1",
      agent: "ci",
      project: "shop",
      env: "prod",
      secrets: ["DB_URL"],
      started: 1793491200,
      state: "active",
      kind: "http",
      kinds: ["http"],
      conversation: "0d6f2a4e",
      calls: 3,
      ip: "203.0.113.7",
      userAgent: "claude-code/2.1.3",
      lastSeen: 1793491200,
    },
    expect.objectContaining({ id: "ss2", project: "", env: "", secrets: ["Agent MCP"], kind: "mcp" }),
    expect.objectContaining({ id: "ss3", state: "ended", endedAt: 1793491200 + 900 }),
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
