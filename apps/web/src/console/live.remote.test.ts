import { createClient } from "@locksmith/control-plane-client";
import { beforeAll, expect, test, vi } from "vitest";
import * as seed from "./data";
import { load, remote } from "./live";
import { fakeApi, page, Refused } from "./test-api";

// The console names things (a project, an environment, an agent, a user's email); the API knows only ids. Each change
// below has to reach the right address with the right ids, through the real client.
vi.mock("@locksmith/seal", () => ({
  sealKeyDigest: async (_pinned: string, key: { key_ref: string }) => `digest-of:${key.key_ref}`,
  newBindRef: () => "bind-1",
  sealValue: async (i: { environmentId: string }) => ({
    ciphertext: `sealed-to:${i.environmentId}`,
    wrapped_dek: "wd",
  }),
  newShareLink: async () => ({ key: "k".repeat(43), publicKey: "link-pk", lookup: "lookup-1" }),
  sealShare: async (i: { orgRef: string }) => ({ ciphertext: `share-for:${i.orgRef}`, wrapped_dek: "wd" }),
}));

const at = "2026-11-01T00:00:00Z";
const secs = Date.parse(at) / 1000;
const projectGrant = { project_id: "prj_1", created_at: at, can_manage: true, can_write: false };
const sync = { id: "syn_1", project_id: "prj_1", environment_id: "env_prod" };
const share = {
  id: "shr_1",
  label: "For Bo",
  created_at: at,
  views: 0,
  state: "live",
  kind: "secret",
  secret_id: "sec_1",
  project_id: "prj_1",
  version: 2,
  created_by_email: "ada@example.com",
};
let api: ReturnType<typeof fakeApi>;

beforeAll(async () => {
  vi.stubEnv("VITE_SEAL_VERIFYING_KEY", "vk");
  api = fakeApi({
    "POST /v1/projects/prj_1/environments": { id: "env_qa" },
    "POST /v1/agents/agt_1/grants": { id: "agr_2", mode: "relay" },
    "POST /v1/access-grants": { ...projectGrant, id: "acg_1", user_id: "usr_bo", environment_id: "env_dev" },
    "PATCH /v1/access-grants/acg_1": { ...projectGrant, id: "acg_1", user_id: "usr_bo", can_write: true },
    "POST /v1/grants": {
      access_grants: [{ ...projectGrant, id: "acg_2", user_id: "usr_bo" }],
      agent_grants: [{ id: "agr_3", agent_id: "agt_1", secret_id: "sec_1" }],
      scope_grants: [
        { id: "asg_1", agent_id: "agt_1", project_id: "prj_1", environment_id: "env_prod", created_at: at },
      ],
      unchanged: 1,
    },
    "GET /v1/projects/prj_1/production-access": {
      can_manage: true,
      items: [{ id: "pac_1", user_id: "usr_bo", expires_at: at, reason: "on call" }],
    },
    "GET /v1/projects/prj_1/syncs": page([sync]),
    "POST /v1/syncs": sync,
    "POST /v1/syncs/syn_1/run": sync,
    "PATCH /v1/syncs/syn_1": sync,
    "GET /v1/projects/prj_1/kms/keys": page([
      { id: "key_b", name: "b" },
      { id: "key_a", name: "a" },
    ]),
    "POST /v1/kms/keys": { id: "key_c", name: "c" },
    "POST /v1/kms/keys/key_a/grants": { id: "kgr_1", agent_id: "agt_1" },
    "GET /v1/kms/keys/key_a/grants": page([{ id: "kgr_1", agent_id: "agt_1" }]),
    "GET /v1/shares": page([share]),
    "POST /v1/shares": share,
    "GET /v1/projects/prj_1/environments/:env/seal-key": { key_ref: "key-env" },
    "GET /v1/integrations/seal-key": {
      key_ref: "key-org",
      org_ref: "o",
      environment_ref: "o",
      environment_id: "org-env",
    },
    "GET /v1/projects/prj_1/integration-seal-key": {
      key_ref: "key-org",
      org_ref: "o",
      environment_ref: "o",
      environment_id: "org-env",
    },
    "POST /v1/integrations/credentials": { credential_ref: "cred-org" },
    "POST /v1/projects/prj_1/integration-credentials": { credential_ref: "cred-1" },
    "PUT /v1/connections/con_1/projects": { id: "con_1" },
    "POST /v1/connections": { id: "con_2" },
    "GET /v1/orgs/current/members/usr_bo": {
      groups: [{ name: "Payments" }],
      projects: [{ name: "shop", role: "developer", granted: false }],
    },
  });
  const org = { id: "org_1", name: "Acme", role: "owner", personal: false };
  await load(createClient("org_1", ""), "current", { name: "Ada", email: "ada@example.com" }, {
    orgs: [org],
    chosen: org,
  } as never);
});
const last = () => {
  const a = api.asked.at(-1)!;
  return [`${a.method} ${a.path}`, a.body];
};

const env = "/v1/projects/prj_1/environments/env_dev";
test.each<[string, () => Promise<unknown>, string, unknown?]>([
  ["tags production", () => remote.setProduction("shop", "development", true), `PATCH ${env}`, { production: true }],
  [
    "restricts a secret",
    () => remote.restrict("sec_1", "shop", "development", true),
    `PUT ${env}/secrets/sec_1/restricted`,
    { restricted: true },
  ],
  [
    "describes a project",
    () => remote.saveProject("shop", { description: "x" }),
    "PATCH /v1/projects/prj_1",
    { description: "x" },
  ],
  [
    "grants an agent a secret",
    () => remote.grant("sec_1", "ci", null),
    "POST /v1/agents/agt_1/grants",
    { secret_id: "sec_1", mode: "relay", expires_at: null },
  ],
  ["revokes that grant by its own id", () => remote.revoke("sec_1", "ci"), "DELETE /v1/agents/agt_1/grants/agr_2"],
  [
    "blocks an agent",
    () => remote.blockAgent("ci", { duration: "indefinite" }),
    "PUT /v1/agents/agt_1/block",
    { duration: "indefinite" },
  ],
  ["unblocks an agent", () => remote.unblockAgent("ci"), "DELETE /v1/agents/agt_1/block"],
  [
    "blocks a user's agents",
    () => remote.blockMemberAgents("bo@example.com", { duration: "indefinite" }),
    "PUT /v1/orgs/current/members/usr_bo/agent-block",
    { duration: "indefinite" },
  ],
  [
    "unblocks a user's agents",
    () => remote.unblockMemberAgents("bo@example.com"),
    "DELETE /v1/orgs/current/members/usr_bo/agent-block",
  ],
  ["renames the open workspace", () => remote.renameOrg("Acme 2"), "PATCH /v1/orgs/org_1", { name: "Acme 2" }],
  [
    "creates a workspace connection with no project",
    () => remote.createConnection(null, { name: "c" } as never),
    "POST /v1/connections",
    { name: "c" },
  ],
  [
    "creates a project's connection",
    () => remote.createConnection("shop", { name: "c" } as never),
    "POST /v1/connections",
    { name: "c", project_id: "prj_1" },
  ],
  [
    "shares a connection, keeping projects it cannot name",
    () => remote.shareConnection("con_1", ["shop"], ["prj_other"]),
    "PUT /v1/connections/con_1/projects",
    { project_ids: ["prj_other", "prj_1"] },
  ],
  ["stops a scope grant", () => remote.revokeScope("asg_1"), "DELETE /v1/agent-scope-grants/asg_1"],
  ["stops a share", () => remote.revokeShare("shr_1"), "DELETE /v1/shares/shr_1"],
])("%s", async (_what, change, request, body) => {
  await change();
  expect(last()).toEqual([request, body]);
});

test("a name the console has no id for is never sent", async () => {
  const before = api.asked.length;
  await expect(remote.deleteProject("ghost")).rejects.toThrow("The console has no id for ghost. Reload the page.");
  await expect(remote.setRole("bo@example.com", "Janitor")).rejects.toThrow("no role named Janitor");
  expect(api.asked).toHaveLength(before);
});

test("an environment keeps its id through a rename and is forgotten when deleted", async () => {
  await remote.createEnv("shop", "qa");
  await remote.renameEnv("shop", "qa", "acceptance");
  expect(last()).toEqual(["PATCH /v1/projects/prj_1/environments/env_qa", { name: "acceptance" }]);
  await remote.deleteEnv("shop", "acceptance");
  expect(last()[0]).toBe("DELETE /v1/projects/prj_1/environments/env_qa");
  await expect(remote.deleteEnv("shop", "acceptance")).rejects.toThrow("no id");
});

test("access given to a user, and to many at once, comes back under the console's names", async () => {
  const one = await remote.giveAccess("bo@example.com", "shop", "development", null, false, secs);
  expect(last()[1]).toMatchObject({
    user_id: "usr_bo",
    environment_id: "env_dev",
    expires_at: "2026-11-01T00:00:00.000Z",
  });
  expect(one).toMatchObject({ who: "bo@example.com", project: "shop", env: "development", group: false });
  expect((await remote.changeAccess("acg_1", { canWrite: true })).canWrite).toBe(true);
  // An expiry that did not change is left out, so it is not cleared by mistake.
  expect(last()[1]).toEqual({ can_write: true });

  const many = await remote.giveMany({
    users: ["bo@example.com"],
    agents: ["ci"],
    targets: [
      { project: "shop", env: null, secret: null },
      { project: "shop", env: "development", secret: "sec_1" },
    ],
    canWrite: false,
    expires: null,
    reason: "release",
  });
  expect(last()[1]).toMatchObject({
    users: ["usr_bo"],
    agents: ["agt_1"],
    targets: [{ project_id: "prj_1" }, { project_id: "prj_1", environment_id: "env_dev", secret_id: "sec_1" }],
  });
  expect(many.agentKeys).toEqual([{ secret: "sec_1", agent: "ci", expires: null }]);
  expect(many.scopes[0]).toMatchObject({ agent: "ci", project: "shop", env: "production" });
  // The new grant is known by its id at once, so it can be revoked without a reload.
  await remote.revoke("sec_1", "ci");
  expect(last()[0]).toBe("DELETE /v1/agents/agt_1/grants/agr_3");
});

test("production access names its holder by email", async () => {
  const list = await remote.giveProductionAccess("shop", "bo@example.com");
  expect(api.to("POST", "/v1/projects/prj_1/production-access")[0]!.body).toEqual({ user_id: "usr_bo" });
  expect(list).toEqual({
    canManage: true,
    items: [{ id: "pac_1", who: "bo@example.com", group: false, expires: secs, reason: "on call" }],
  });
  await remote.removeProductionAccess("shop", "pac_1");
  expect(api.to("DELETE", "/v1/projects/prj_1/production-access/pac_1")).toHaveLength(1);
});

test("syncs carry their environment's name", async () => {
  expect(await remote.createSync("shop", "production", {} as never)).toMatchObject({ env: "production" });
  expect(last()[1]).toMatchObject({ project_id: "prj_1", environment_id: "env_prod" });
  expect((await remote.listSyncs("shop"))[0]).toMatchObject({ id: "syn_1", env: "production" });
  expect(await remote.runSync("shop", "syn_1")).toMatchObject({ env: "production" });
  expect(await remote.setAutoSync("shop", "syn_1", false)).toMatchObject({ env: "production" });
  expect(last()[1]).toEqual({ auto_sync: false });
});

test("KMS keys are listed by name; a project the viewer may not read is left out, any other failure is not", async () => {
  expect((await remote.listKmsKeys()).map((k) => [k.name, k.project])).toEqual([
    ["a", "shop"],
    ["b", "shop"],
  ]);
  expect(await remote.createKmsKey("shop", { name: "c", spec: "aes" })).toMatchObject({ project: "shop" });
  expect(await remote.giveKmsGrant("key_a", "ci", ["encrypt"])).toMatchObject({ agent: "ci" });
  expect(last()[1]).toEqual({ agent_id: "agt_1", operations: ["encrypt"] });
  expect((await remote.listKmsGrants("key_a"))[0]!.agent).toBe("ci");
  expect(remote.agentRefs(["ci", "ghost"])).toEqual(["agent:agt_1"]);

  const keys = api.answers["GET /v1/projects/prj_1/kms/keys"];
  api.answers["GET /v1/projects/prj_1/kms/keys"] = () => new Refused(500, "about:blank", "away");
  await expect(remote.listKmsKeys()).rejects.toThrow("away");
  api.answers["GET /v1/projects/prj_1/kms/keys"] = keys;
});

test("a share link holds its key after the #, and the API never gets it", async () => {
  const pasted = await remote.shareValue({ label: "", ttl: 3600, views: 1, value: "canary-paste", project: "shop" });
  expect(pasted.link).toContain(`#/s/${"k".repeat(43)}`);
  const sent = JSON.stringify(api.to("POST", "/v1/shares"));
  expect(sent).not.toContain("canary-paste");
  expect(sent).not.toContain("k".repeat(43));
  expect(last()[1]).toMatchObject({
    lookup: "lookup-1",
    pasted: { ciphertext: "share-for:org-ref", project_id: "prj_1" },
  });

  const saved = await remote.shareSecret({
    label: "For Bo",
    ttl: null,
    views: null,
    secretId: "sec_1",
    project: "shop",
    env: "development",
    confirmProduction: false,
  });
  expect(last()[1]).toMatchObject({
    secret: { environment_id: "env_dev", secret_id: "sec_1", confirm_production: false },
  });
  expect(saved.share.secret).toEqual({ project: "shop", env: "development", name: "DB_URL" });
  expect((await remote.listShares("shop"))[0]).toMatchObject({ project: "shop", by: "ada@example.com" });
  expect(api.asked.at(-1)!.query.get("project_id")).toBe("prj_1");
});

test("a connection's token is sealed to the workspace's own key, never to an environment's", async () => {
  expect(await remote.sealConnectionToken("shop", "canary-token")).toBe("cred-1");
  expect(last()[1]).toMatchObject({ credential_ref: "bind-1", key_ref: "key-org", ciphertext: "sealed-to:org-env" });
  expect(await remote.sealConnectionToken(null, "canary-token")).toBe("cred-org");
  expect(last()[1]).toMatchObject({ key_ref: "key-org" });
  expect(JSON.stringify(api.asked.map((a) => a.body))).not.toContain("canary-token");
  expect(await remote.scanSealKeyDigest()).toBe("digest-of:key-org");
  api.answers["GET /v1/integrations/seal-key"] = { key_ref: "k", org_ref: "o", environment_ref: "another" };
  await expect(remote.sealConnectionToken(null, "x")).rejects.toThrow("This is not the workspace's seal key.");
  await expect(remote.scanSealKeyDigest()).rejects.toThrow("This is not the workspace's seal key.");
});

test("a user's page lists their groups and roles in the console's words", async () => {
  expect(await remote.member("usr_bo")).toEqual({
    groups: ["Payments"],
    projects: [{ name: "shop", role: "Developer", granted: false }],
  });
});

test("an admin hold is placed and lifted, and the page keeps the server's list", async () => {
  const hold = { key: "admin.freeze", stops: ["agents"] };
  api.answers["PUT /v1/orgs/current/holds/admin.freeze"] = page([hold]);
  api.answers["DELETE /v1/orgs/current/holds/admin.freeze"] = undefined;
  api.answers["GET /v1/orgs/current/holds"] = page();
  await remote.placeHold("admin.freeze", ["agents"], "audit");
  expect(last()[1]).toEqual({ stops: ["agents"], reason: "audit" });
  await remote.liftHold("admin.freeze");
  expect(seed.holds.items).toEqual([]);
  // A failed read keeps what the page shows.
  api.answers["GET /v1/orgs/current/holds"] = () => new Refused(500);
  seed.holds.items = [hold] as never;
  expect(await remote.holds()).toBeUndefined();
  expect(seed.holds.items).toEqual([hold]);
  seed.holds.items = [];
});

test("opening the console asks for everything together, so it takes a few round trips", async () => {
  fakeApi();
  const real = globalThis.fetch;
  // An API that answers everything asked so far in one go: each go is one round trip.
  let waiting: (() => void)[] = [];
  const trips: number[] = [];
  vi.stubGlobal("fetch", async (...a: Parameters<typeof fetch>) => {
    await new Promise<void>((go) => waiting.push(go));
    return real(...a);
  });
  let open = true;
  const opened = load(createClient("org_1", ""), "current", {
    name: "Ada",
    email: "ada@example.com",
  }).finally(() => (open = false));
  while (open) {
    await new Promise((r) => setTimeout(r));
    if (!waiting.length) continue;
    const now = waiting;
    waiting = [];
    trips.push(now.length);
    for (const go of now) go();
  }
  await opened;
  vi.stubGlobal("fetch", real);
  const reads = trips.reduce((a, b) => a + b);
  expect(reads).toBeGreaterThan(25);
  // As many as the client sends at once, on every trip but the last ones.
  expect(trips.length).toBeLessThanOrEqual(Math.ceil(reads / Math.max(...trips)) + 1);
});
