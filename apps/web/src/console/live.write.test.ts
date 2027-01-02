// What the console sends to the control plane, with its ids and with values sealed in the browser.
import { expect, test, vi } from "vitest";
import { at, stamp, whole } from "./live.fixture";
import type { Client, NewGatewayBinding } from "@locksmith/control-plane-client";
import { auditIds, hasOlderEvents, load, refName, send, targetName, waitsForApproval, write } from "./live";
import * as seed from "./data";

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
