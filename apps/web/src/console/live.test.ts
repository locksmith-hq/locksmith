import { expect, test } from "vitest";
import { renderHook } from "@testing-library/react";
import type { Client } from "@locksmith/control-plane-client";
import * as seed from "./data";
import { hasOlderEvents, load, write } from "./live";

const at = "2026-11-01T00:00:00Z";
const stamp = { created_at: at, updated_at: at };

test("load replaces the sample rows with the control plane's and drops what it cannot serve", async () => {
  const api = {
    getOrg: async () => ({ id: "o1", name: "Real Org", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p1", name: "shop", description: "The shop", ...stamp }],
    listEnvironments: async () => [{ id: "e1", project_id: "p1", name: "prod", description: "", ...stamp }],
    listSecrets: async () => [
      { id: "s1", project_id: "p1", environment_id: "e1", name: "DB_URL", description: "", version_count: 3, ...stamp },
    ],
    listAgents: async () => [{ id: "a1", name: "ci", description: "CI runner", ...stamp }],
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

  await load(api, "o1", { name: "Ada Lovelace", email: "ada@real.example" });

  expect(seed.workspaces).toEqual([{ id: "o1", name: "Real Org", org: true, sub: "eu" }]);
  expect(seed.live.at).toBe(0);
  expect(seed.projects.map((p) => [p.id, p.description, p.envs])).toEqual([["shop", "The shop", ["prod"]]]);
  expect(seed.secrets).toEqual([
    {
      id: "s1",
      project: "shop",
      env: "prod",
      name: "DB_URL",
      version: 3,
      updated: 1793491200,
      lastUsed: null,
      grants: [{ agent: "ci", expires: null }],
    },
  ]);
  expect(seed.agents.map((a) => a.name)).toEqual(["ci"]);
  // An outcome the console does not know is shown as a denial, never as a success.
  expect(seed.events).toMatchObject([{ seq: 7, label: "relay.denied", outcome: "denied", digest: "abcdef01" }]);
  expect([seed.sessions, seed.shares, seed.connections, seed.groups, Object.keys(seed.projectMembers)]).toEqual([
    [],
    [],
    [],
    [],
    [],
  ]);
  // The viewer comes first, under the name in their token; other members are shown by email.
  expect(seed.members.map((m) => [m.name, m.email, m.role, m.joined])).toEqual([
    ["Ada Lovelace", "ada@real.example", "Owner", 1793491200],
    ["dana@real.example", "dana@real.example", "Admin", 1793491200],
  ]);

  const platform = await import("./pages/platform-store");
  const { useHosts } = await import("./pages/gateway-data");
  const { result } = renderHook(
    () => [platform.useTools()[0], platform.useClients()[0], platform.useNotices()[0], useHosts()[0]] as const,
  );
  const [toolList, clientList, notices, hosts] = result.current;
  // The switch comes from the API, the kind from the catalog; the local layer's rows stay.
  expect(toolList.find((t) => t.id === "hub.list_projects")).toMatchObject({ on: false, kind: "read" });
  expect(toolList.find((t) => t.id === "agent.brand_new")).toMatchObject({ on: true, kind: "act" });
  expect(toolList.filter((t) => t.layer !== "local")).toHaveLength(2);
  expect(toolList.some((t) => t.layer === "local")).toBe(true);
  // A revoked client is not listed; an app the console does not know reads "Other".
  expect(clientList).toMatchObject([{ id: "c1", app: "Cursor", as: "dana" }]);
  expect([notices, hosts]).toEqual([[], []]);
});

test("a signed-in person's orgs fill the switcher and the bound one is current", async () => {
  const api = {
    getOrg: async () => ({ id: "o2", name: "Acme", region: "eu", ...stamp }),
    listProjects: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [],
  } as unknown as Client;
  const orgs = [
    { id: "o1", name: "Ada", personal: true, role: "owner" as const },
    { id: "o2", name: "Acme", personal: false, role: "admin" as const },
  ];
  await load(api, "current", undefined, orgs);
  expect(seed.workspaces).toEqual([
    { id: "o1", name: "Ada", org: false, sub: "Personal" },
    { id: "o2", name: "Acme", org: true, sub: "admin" },
  ]);
  expect(seed.live.at).toBe(1);
});

test("write calls the API with the API's ids and changes the page only when the call succeeded", async () => {
  const calls: unknown[][] = [];
  const said: string[] = [];
  const api = {
    getOrg: async () => ({ id: "o1", name: "Org", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p1", name: "shop", description: "", ...stamp }],
    listEnvironments: async () => [{ id: "e1", project_id: "p1", name: "prod", description: "", ...stamp }],
    listSecrets: async () => [],
    listAgents: async () => [{ id: "a1", name: "ci", description: "", ...stamp }],
    listGrants: async () => [
      { id: "g1", agent_id: "a1", secret_id: "s1", secret_name: "X", mode: "relay", created_at: at },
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
    updateProject: async (...a: unknown[]) => void calls.push(["updateProject", ...a]),
    deleteProject: async (...a: unknown[]) => void calls.push(["deleteProject", ...a]),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [],
    createEnvironment: async (...a: unknown[]) => (calls.push(["createEnvironment", ...a]), { id: "e2" }),
    revokeGrant: async (...a: unknown[]) => void calls.push(["revokeGrant", ...a]),
    createGrant: async (...a: unknown[]) => (calls.push(["createGrant", ...a]), { id: "g2" }),
    deleteAgent: async () => {
      throw new Error("agent is in use");
    },
  } as unknown as Client;
  await load(api, "o1");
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
    ["createGrant", "a1", { secret_id: "s1", mode: "relay", expires_at: "2026-11-01T00:00:00.000Z" }],
  ]);
  expect(done).toBe(2);

  // A refused call and an action with no endpoint leave the page as it was and say why.
  write(
    (r) => r.deleteAgent("ci"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.unsupported("Adding a secret from the console"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(done).toBe(2);
  expect([...said].sort()).toEqual([
    "Adding a secret from the console is not connected to the control plane yet.",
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

  // A project's description and its deletion go by the project's id.
  calls.length = 0;
  write(
    (r) => r.saveDescription("shop", "The shop"),
    () => done++,
    (m) => said.push(m),
  );
  write(
    (r) => r.deleteProject("shop"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(calls).toEqual([
    ["updateProject", "p1", { description: "The shop" }],
    ["deleteProject", "p1"],
  ]);
  // The deleted project's ids are forgotten: a later change to it is refused, not sent.
  write(
    (r) => r.createEnv("shop", "qa"),
    () => done++,
    (m) => said.push(m),
  );
  await settle();
  expect(said.at(-1)).toMatch(/no id for shop/);
});
