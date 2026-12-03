import "reflect-metadata";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Global, Module, ServiceUnavailableException, type INestApplication } from "@nestjs/common";
import { APP_FILTER } from "@nestjs/core";
import { Test } from "@nestjs/testing";
import { sql } from "kysely";
import { ClsService } from "nestjs-cls";
import pg from "pg";
import request from "supertest";
import { GenericContainer, Wait, type StartedTestContainer } from "testcontainers";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AUDIT_SINK, type AdminAuditEvent } from "../audit/audit-sink.js";
import { HUMAN_AUTH } from "../auth/auth.guard.js";
import type { HumanIdentity } from "../auth/human-auth.js";
import { CORE_CLIENT } from "../core/core.tokens.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { Entitlements, NO_PLAN } from "../tenant/entitlements.js";
import { TenantService } from "../tenant/tenant.service.js";
import { mayManage, MembersService } from "./members.service.js";
import { MembersModule } from "./members.module.js";
import { OrgsModule } from "./orgs.module.js";

// T6 write slice (member role, remove, leave, invites) against a real Postgres as the app role, so the policies of
// migration 0023 decide every answer. The Rust core is replaced by fakes: `sink` records ledger appends and can be
// made to fail, `core` mints and hashes tokens the way `services/core/src/invite_api.rs` does.
const MIGRATIONS = [
  "0001_roles.sql",
  "0002_tenancy_schema.sql",
  "0011_users.sql",
  "0023_memberships.sql",
  "0024_org_member_read.sql",
  "0025_member_emails.sql",
  "0027_org_deleted_at.sql",
];
const DEV_ORG = "x-locksmith-dev-org";
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;
let app: INestApplication;

const sink = {
  events: [] as AdminAuditEvent[],
  fail: false,
  delayMs: 0,
  append: async () => {},
  async appendAdmin(e: AdminAuditEvent) {
    if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs));
    if (this.fail) throw new ServiceUnavailableException();
    this.events.push(e);
  },
};
const sha256 = (token: string) => createHash("sha256").update(token).digest("hex");
const core = {
  down: false,
  async mintInviteToken() {
    if (this.down) throw new Error("core down");
    const token = randomBytes(32).toString("base64url");
    return { token, token_hash: sha256(token) };
  },
  async hashInviteToken(token: string) {
    if (this.down) throw new Error("core down");
    return { token_hash: sha256(token) };
  },
};
/** Everything the app logs through Nest, to show no token reaches a log line. */
const logged: string[] = [];
const logger = Object.fromEntries(
  ["log", "error", "warn", "debug", "verbose", "fatal"].map((l) => [
    l,
    (...a: unknown[]) => void logged.push(JSON.stringify(a)),
  ]),
) as never;

@Global()
@Module({
  providers: [
    { provide: KYSELY, useFactory: () => db },
    { provide: AUDIT_SINK, useValue: sink },
    { provide: CORE_CLIENT, useValue: core },
  ],
  exports: [KYSELY, AUDIT_SINK, CORE_CLIENT],
})
class TestDbModule {}

// The bearer token is the subject. A subject that starts with `x` has an unverified email.
const fakeAuth = {
  verify: async (token: string): Promise<HumanIdentity> => {
    if (!/^[a-z]+$/.test(token)) throw new Error("bad token");
    return {
      issuer: "https://id.example.test/realms/acme",
      subject: token,
      email: `${token}@acme.test`,
      emailVerified: !token.startsWith("x"),
    };
  },
};

type Verb = "get" | "post" | "patch" | "delete";
const call = (verb: Verb, path: string, who: string, body?: object) => {
  const r = request(app.getHttpServer())[verb](path).set("authorization", `Bearer ${who}`);
  return body ? r.send(body) : r;
};
const rows = async (text: string, values: unknown[] = []) => (await admin.query(text, values)).rows;
const one = async (text: string, values: unknown[] = []) => (await rows(text, values))[0];
const roleOf = async (org: string, user: string) =>
  (await one("select role from memberships where org_id = $1 and user_id = $2", [org, user]))?.role;
/** The superuser plants or changes a membership: how a test puts a person in a role. */
const plant = (org: string, user: string, role: string) =>
  admin.query(
    "insert into memberships (org_id, user_id, role) values ($1, $2, $3) on conflict (org_id, user_id) do update set role = $3",
    [org, user, role],
  );
/**
 * A member action as `user` in `org`, through the real service and transaction as the app role, for the cases
 * that need two calls to overlap in one org. The same actions over HTTP with `X-Locksmith-Org` are in
 * `auth/org-binding.test.ts`.
 */
const inOrg = <T>(org: string, user: string, fn: (m: MembersService) => Promise<T>): Promise<T> =>
  app.get(ClsService, { strict: false }).run(() => {
    const tenant = app.get(TenantService, { strict: false });
    tenant.setOrgId(org);
    tenant.setUserId(user);
    return tenant.runInRequest(org, () => fn(app.get(MembersService, { strict: false })));
  });
const status = (e: unknown) => (e as { getStatus?: () => number }).getStatus?.();
const invite = async (who: string, email: string, role = "member") =>
  (await call("post", "/v1/orgs/current/invites", who, { email, role }).expect(201)).body as {
    invite: { id: string };
    token: string;
  };
const accept = (who: string, token: string) => call("post", "/v1/invites/accept", who, { token });

type Person = { id: string; org: string };
let alice: Person, bob: Person, carol: Person, dave: Person;

beforeAll(async () => {
  container = await new GenericContainer("postgres:18.7")
    .withEnvironment({ POSTGRES_PASSWORD: "admin-test-only" })
    .withExposedPorts(5432)
    .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
    .start();
  const hostPort = `${container.getHost()}:${container.getMappedPort(5432)}`;
  admin = new pg.Client({ connectionString: `postgres://postgres:admin-test-only@${hostPort}/postgres` });
  await admin.connect();
  for (const name of MIGRATIONS) {
    await admin.query(
      readFileSync(
        fileURLToPath(new URL(`../../../../services/control-plane/migrations/${name}`, import.meta.url)),
        "utf8",
      ),
    );
  }
  db = createKysely(`postgres://locksmith_app:locksmith-app-dev-only@${hostPort}/postgres`, 4);

  process.env["LOCKSMITH_DEV_AUTH"] = "1";
  @Module({
    imports: [TestDbModule, TenantModule, OrgsModule, MembersModule],
    providers: [{ provide: APP_FILTER, useClass: ProblemFilter }],
  })
  class M {}
  const mod = await Test.createTestingModule({ imports: [M] })
    // This database has only some migrations (no plans table): the plan check is stubbed, unlimited.
    .overrideProvider(Entitlements)
    .useValue(NO_PLAN)
    .overrideProvider(HUMAN_AUTH)
    .useValue(fakeAuth)
    .compile();
  app = mod.createNestApplication({ logger });
  await app.init();

  // First sign-ins create each person with a personal org they own.
  for (const who of ["alice", "bob", "carol", "dave"]) await call("get", "/v1/orgs/current", who).expect(200);
  const user = (subject: string) => one("select id, personal_org_id as org from users where subject = $1", [subject]);
  [alice, bob, carol, dave] = [await user("alice"), await user("bob"), await user("carol"), await user("dave")];
}, 180_000);

afterAll(async () => {
  await app?.close();
  await db?.destroy();
  await admin?.end();
  await container?.stop();
});

beforeEach(() => {
  sink.events.length = 0;
  sink.fail = false;
  sink.delayMs = 0;
  core.down = false;
});

it("role rules: an owner manages everyone, an admin never touches or makes an owner, a member nobody", () => {
  for (const target of ["owner", "admin", "member"] as const)
    for (const next of [undefined, "owner", "admin", "member"] as const) {
      expect(mayManage("owner", target, next)).toBe(true);
      expect(mayManage("admin", target, next)).toBe(target !== "owner" && next !== "owner");
      expect(mayManage("member", target, next)).toBe(false);
      expect(mayManage(undefined, target, next)).toBe(false);
    }
});

// Bob's personal org is the org under test: he is the caller, in whatever role the superuser gives him; alice is a
// second owner and carol a member. Dave belongs to his own org only.
describe("member role and removal", () => {
  const member = (id: string) => `/v1/orgs/current/members/${id}`;
  beforeEach(async () => {
    await plant(bob.org, alice.id, "owner");
    await plant(bob.org, carol.id, "member");
    await plant(bob.org, bob.id, "owner");
  });

  it("a member can read the list but cannot change a role, remove anyone or touch invites", async () => {
    await plant(bob.org, bob.id, "member");
    await call("get", "/v1/orgs/current/members", "bob").expect(200);
    const refused = [
      await call("patch", member(carol.id), "bob", { role: "admin" }),
      await call("delete", member(carol.id), "bob"),
      await call("post", "/v1/orgs/current/invites", "bob", { email: "dave@acme.test", role: "member" }),
      await call("get", "/v1/orgs/current/invites", "bob"),
      await call("delete", `/v1/orgs/current/invites/${alice.id}`, "bob"),
    ];
    for (const res of refused) {
      expect(res.status).toBe(403);
      expect(res.headers["content-type"]).toMatch(/application\/problem\+json/);
      expect(res.body.type).toBe("urn:locksmith:problem:forbidden");
    }
    expect(await roleOf(bob.org, carol.id)).toBe("member");
    expect(sink.events).toEqual([]);
  });

  it("an admin changes and removes members, but cannot make, change or remove an owner", async () => {
    await plant(bob.org, bob.id, "admin");
    const res = await call("patch", member(carol.id), "bob", { role: "admin" }).expect(200);
    expect(res.body).toMatchObject({ user_id: carol.id, email: "carol@acme.test", role: "admin" });
    expect(Object.keys(res.body).sort()).toEqual(["created_at", "email", "role", "user_id"]);
    expect(sink.events).toEqual([
      {
        kind: "member.role_changed",
        orgId: bob.org,
        actor: { type: "user", id: bob.id },
        target: { type: "org", id: bob.org },
        attrs: { member_id: carol.id, role: "admin" },
      },
    ]);
    await call("patch", member(carol.id), "bob", { role: "owner" }).expect(403);
    await call("patch", member(alice.id), "bob", { role: "member" }).expect(403);
    await call("delete", member(alice.id), "bob").expect(403);
    await call("post", "/v1/orgs/current/invites", "bob", { email: "dave@acme.test", role: "owner" }).expect(403);
    expect(await roleOf(bob.org, alice.id)).toBe("owner");
    expect(await roleOf(bob.org, carol.id)).toBe("admin");

    sink.events.length = 0;
    await call("delete", member(carol.id), "bob").expect(204);
    expect(await roleOf(bob.org, carol.id)).toBeUndefined();
    expect(sink.events).toMatchObject([{ kind: "member.removed", orgId: bob.org, attrs: { member_id: carol.id } }]);
  });

  it("an owner promotes to owner and demotes another owner; an unchanged role writes no event", async () => {
    await call("patch", member(carol.id), "bob", { role: "owner" }).expect(200);
    await call("patch", member(alice.id), "bob", { role: "admin" }).expect(200);
    expect(sink.events.map((e) => e.attrs)).toEqual([
      { member_id: carol.id, role: "owner" },
      { member_id: alice.id, role: "admin" },
    ]);
    await call("patch", member(alice.id), "bob", { role: "admin" }).expect(200);
    expect(sink.events).toHaveLength(2);
  });

  it("the last owner cannot be demoted, removed or leave: 409 and nothing changes", async () => {
    await plant(bob.org, alice.id, "admin");
    for (const res of [
      await call("patch", member(bob.id), "bob", { role: "member" }),
      await call("delete", member(bob.id), "bob"),
    ]) {
      expect(res.status).toBe(409);
      expect(res.body.type).toBe("urn:locksmith:problem:conflict");
    }
    // With a second owner bob is no longer the last one, but the org is his personal one, which he acts in by
    // default with no membership check: he still cannot be removed from it or leave it.
    await plant(bob.org, alice.id, "owner");
    await expect(inOrg(bob.org, alice.id, (m) => m.remove(bob.id))).rejects.toSatisfy((e) => status(e) === 409);
    await call("delete", member(bob.id), "bob").expect(409);
    expect(await roleOf(bob.org, bob.id)).toBe("owner");
    expect(sink.events).toEqual([]);
  });

  it("two owners demoting each other at once leave exactly one owner, and the loser gets 409", async () => {
    // A slow ledger keeps the first transaction open while the second arrives and waits on the owner lock.
    sink.delayMs = 300;
    const results = await Promise.allSettled([
      inOrg(bob.org, alice.id, (m) => m.setRole(bob.id, "admin")),
      inOrg(bob.org, bob.id, (m) => m.setRole(alice.id, "admin")),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
    const lost = results.find((r) => r.status === "rejected") as PromiseRejectedResult;
    expect(status(lost.reason)).toBe(409);
    const owners = await rows("select user_id from memberships where org_id = $1 and role = 'owner'", [bob.org]);
    expect(owners).toHaveLength(1);
    expect(sink.events).toHaveLength(1);
  });

  it("a member leaves an org that is not their personal one, and the last owner of it cannot", async () => {
    await inOrg(bob.org, carol.id, (m) => m.remove(carol.id));
    expect(await roleOf(bob.org, carol.id)).toBeUndefined();
    expect(sink.events).toEqual([
      {
        kind: "member.left",
        orgId: bob.org,
        actor: { type: "user", id: carol.id },
        target: { type: "org", id: bob.org },
        attrs: { member_id: carol.id },
      },
    ]);
    // Alice alone owns it now: she cannot leave, and bob (a member) cannot be the reason the org has no owner.
    await plant(bob.org, bob.id, "member");
    await expect(inOrg(bob.org, alice.id, (m) => m.remove(alice.id))).rejects.toSatisfy((e) => status(e) === 409);
    expect(await roleOf(bob.org, alice.id)).toBe("owner");
  });

  it("answers 404 for someone who is not a member or a malformed id, and 400 for a bad body", async () => {
    await call("patch", member(dave.id), "bob", { role: "admin" }).expect(404);
    await call("delete", member(dave.id), "bob").expect(404);
    await call("patch", member("nope"), "bob", { role: "admin" }).expect(404);
    await call("delete", member("nope"), "bob").expect(404);
    await call("patch", member(carol.id), "bob", { role: "boss" }).expect(400);
    await call("patch", member(carol.id), "bob", {}).expect(400);
    await call("patch", member(carol.id), "bob", { role: "admin", extra: 1 }).expect(400);
    expect(sink.events).toEqual([]);
  });

  it("needs a signed-in person: the dev header and a missing or bad credential are 401", async () => {
    const http = () => request(app.getHttpServer());
    await http().patch(member(carol.id)).set(DEV_ORG, bob.org).send({ role: "admin" }).expect(401);
    await http().delete(member(carol.id)).set(DEV_ORG, bob.org).expect(401);
    await http()
      .post("/v1/orgs/current/invites")
      .set(DEV_ORG, bob.org)
      .send({ email: "a@b.test", role: "member" })
      .expect(401);
    await http().get("/v1/orgs/current/invites").set(DEV_ORG, bob.org).expect(401);
    await http()
      .post("/v1/invites/accept")
      .set(DEV_ORG, bob.org)
      .send({ token: "A".repeat(43) })
      .expect(401);
    await http().patch(member(carol.id)).send({ role: "admin" }).expect(401);
    await call("delete", member(carol.id), "NOT-A-TOKEN").expect(401);
    expect(await roleOf(bob.org, carol.id)).toBe("member");
  });

  it("is undone when the ledger append fails", async () => {
    sink.fail = true;
    await call("patch", member(carol.id), "bob", { role: "admin" }).expect(503);
    await call("delete", member(carol.id), "bob").expect(503);
    expect(await roleOf(bob.org, carol.id)).toBe("member");
  });

  it("cannot reach another org: a stranger changes, removes and reads nothing of it", async () => {
    // Carol is a member of bob's org, not of dave's: to dave she does not exist.
    await call("patch", member(carol.id), "dave", { role: "admin" }).expect(404);
    await call("delete", member(carol.id), "dave").expect(404);
    await call("patch", member(bob.id), "dave", { role: "member" }).expect(404);
    expect(await roleOf(bob.org, carol.id)).toBe("member");
    expect(await roleOf(bob.org, bob.id)).toBe("owner");
    const own = await call("get", "/v1/orgs/current/members", "dave").expect(200);
    expect(own.body.items.map((m: { user_id: string }) => m.user_id)).toEqual([dave.id]);
    expect(sink.events).toEqual([]);
  });
});

// Alice's personal org is the org under test: she is its owner and the caller who invites.
describe("invites", () => {
  it("creates an invite whose token is returned once and stored only as its SHA-256", async () => {
    const res = await call("post", "/v1/orgs/current/invites", "alice", { email: "  Bob@Acme.Test ", role: "member" });
    expect(res.status).toBe(201);
    expect(res.headers["cache-control"]).toBe("no-store");
    const { invite: created, token } = res.body;
    expect(token).toMatch(TOKEN);
    expect(Object.keys(res.body).sort()).toEqual(["invite", "token"]);
    expect(created).toMatchObject({
      email: "bob@acme.test",
      role: "member",
      invited_by: alice.id,
      accepted_at: null,
      revoked_at: null,
    });
    const days = (Date.parse(created.expires_at) - Date.parse(created.created_at)) / 86_400_000;
    expect(days).toBeCloseTo(7, 3);

    const row = await one("select org_id, encode(token_hash, 'hex') as hash from invites where id = $1", [created.id]);
    expect(row).toEqual({ org_id: alice.org, hash: sha256(token) });
    expect(sink.events).toEqual([
      {
        kind: "member.invited",
        orgId: alice.org,
        actor: { type: "user", id: alice.id },
        target: { type: "org", id: alice.org },
        attrs: { invite_id: created.id, role: "member" },
      },
    ]);

    // Listed without the token or its hash; and neither the database, the ledger nor a log line holds the token.
    const list = await call("get", "/v1/orgs/current/invites", "alice").expect(200);
    expect(list.body.items).toEqual([created]);
    const dump = await rows("select row_to_json(i)::text as t from invites i");
    const everywhere = JSON.stringify([list.body, dump, sink.events, logged]);
    expect(everywhere).not.toContain(token);
    expect(JSON.stringify(list.body)).not.toMatch(/token|hash/);
    expect(JSON.stringify(list.body)).not.toContain(sha256(token));
    // The ledger names the invite, never the invited address.
    expect(JSON.stringify(sink.events)).not.toContain("acme.test");
  });

  it("refuses a bad address or body with 400, and writes nothing", async () => {
    const before = (await one("select count(*)::int as n from invites")).n;
    for (const body of [
      { email: "not-an-address", role: "member" },
      { email: "", role: "member" },
      { email: "a@b.test", role: "boss" },
      { email: "a@b.test" },
      { email: "a@b.test", role: "member", token: "x" },
    ])
      await call("post", "/v1/orgs/current/invites", "alice", body).expect(400);
    expect((await one("select count(*)::int as n from invites")).n).toBe(before);
    await call("get", "/v1/orgs/current/invites?limit=0", "alice").expect(400);
  });

  it("pages the list by id", async () => {
    await invite("alice", "page@acme.test");
    const first = await call("get", "/v1/orgs/current/invites?limit=1", "alice").expect(200);
    expect(first.body.items).toHaveLength(1);
    const rest = await call("get", `/v1/orgs/current/invites?limit=50&cursor=${first.body.next}`, "alice").expect(200);
    expect(rest.body.items.length).toBeGreaterThanOrEqual(1);
    expect(rest.body.items.map((i: { id: string }) => i.id)).not.toContain(first.body.items[0].id);
  });

  it("is accepted once by the invited, verified address, and by nobody else", async () => {
    const { invite: created, token } = await invite("alice", "bob@acme.test", "admin");
    sink.events.length = 0;
    // Every refusal is the same 404 body: a wrong address, an unknown token, a malformed one.
    const refusals = [
      await accept("carol", token),
      await accept("bob", randomBytes(32).toString("base64url")),
      await accept("bob", "short"),
      await accept("bob", `${token}x`),
    ];
    for (const r of refusals) {
      expect(r.status).toBe(404);
      expect(r.body).toEqual(refusals[0]!.body);
    }
    expect(await roleOf(alice.org, carol.id)).toBeUndefined();
    expect(await roleOf(alice.org, bob.id)).toBeUndefined();
    expect(sink.events).toEqual([]);
    await call("post", "/v1/invites/accept", "bob", {}).expect(400);

    // An unverified address is refused before any invite is looked at (as on every route).
    await accept("xbob", token).expect(403);

    const ok = await accept("bob", token).expect(200);
    expect(ok.body).toEqual({ org_id: alice.org, role: "admin" });
    expect(await roleOf(alice.org, bob.id)).toBe("admin");
    expect((await one("select accepted_at from invites where id = $1", [created.id])).accepted_at).not.toBeNull();
    expect(sink.events).toEqual([
      {
        kind: "invite.accepted",
        orgId: alice.org,
        actor: { type: "user", id: bob.id },
        target: { type: "org", id: alice.org },
        attrs: { invite_id: created.id, member_id: bob.id, role: "admin" },
      },
    ]);
    // Bob now shows in alice's member list; the token is spent for him and for everyone.
    const members = await call("get", "/v1/orgs/current/members", "alice").expect(200);
    expect(members.body.items.map((m: { user_id: string }) => m.user_id)).toContain(bob.id);
    expect((await accept("bob", token)).body).toEqual(refusals[0]!.body);
    await accept("carol", token).expect(404);
    expect(JSON.stringify([sink.events, logged])).not.toContain(token);
  });

  it("refuses an expired, a revoked and an already-a-member invite with the same 404", async () => {
    const expired = await invite("alice", "carol@acme.test");
    await admin.query("update invites set expires_at = now() - interval '1 second' where id = $1", [expired.invite.id]);
    const revoked = await invite("alice", "carol@acme.test");
    sink.events.length = 0;
    await call("delete", `/v1/orgs/current/invites/${revoked.invite.id}`, "alice").expect(204);
    expect(sink.events).toMatchObject([
      { kind: "invite.revoked", orgId: alice.org, attrs: { invite_id: revoked.invite.id } },
    ]);
    // Bob joined in the test above: a second invite cannot make him a member twice or change his role.
    const again = await invite("alice", "bob@acme.test", "owner");

    const unknown = await accept("carol", randomBytes(32).toString("base64url"));
    for (const r of [
      await accept("carol", expired.token),
      await accept("carol", revoked.token),
      await accept("bob", again.token),
    ]) {
      expect(r.status).toBe(404);
      expect(r.body).toEqual(unknown.body);
    }
    expect(await roleOf(alice.org, carol.id)).toBeUndefined();
    expect(await roleOf(alice.org, bob.id)).toBe("admin");
    // Revoking is for an open invite of this org only.
    await call("delete", `/v1/orgs/current/invites/${revoked.invite.id}`, "alice").expect(404);
    await call("delete", `/v1/orgs/current/invites/${alice.id}`, "alice").expect(404);
    await call("delete", "/v1/orgs/current/invites/nope", "alice").expect(404);
    const listed = await call("get", "/v1/orgs/current/invites", "alice").expect(200);
    const of = (id: string) => listed.body.items.find((i: { id: string }) => i.id === id);
    expect(of(revoked.invite.id).revoked_at).not.toBeNull();
    expect(of(expired.invite.id).accepted_at).toBeNull();
  });

  it("two accepts of one token at once make one membership", async () => {
    const { token } = await invite("alice", "dave@acme.test");
    sink.delayMs = 200;
    const both = await Promise.all([accept("dave", token), accept("dave", token)]);
    expect(both.map((r) => r.status).sort()).toEqual([200, 404]);
    expect(
      await rows("select 1 from memberships where org_id = $1 and user_id = $2", [alice.org, dave.id]),
    ).toHaveLength(1);
  });

  it("is undone when the ledger append or the core fails", async () => {
    const count = async () => (await one("select count(*)::int as n from invites where org_id = $1", [alice.org])).n;
    const before = await count();
    sink.fail = true;
    await call("post", "/v1/orgs/current/invites", "alice", { email: "carol@acme.test", role: "member" }).expect(503);
    expect(await count()).toBe(before);

    sink.fail = false;
    const { invite: created, token } = await invite("alice", "carol@acme.test");
    sink.fail = true;
    await call("delete", `/v1/orgs/current/invites/${created.id}`, "alice").expect(503);
    await accept("carol", token).expect(503);
    const row = await one("select accepted_at, revoked_at from invites where id = $1", [created.id]);
    expect(row).toEqual({ accepted_at: null, revoked_at: null });
    expect(await roleOf(alice.org, carol.id)).toBeUndefined();

    // The core being down is 503 too, never a token made or hashed in Node.
    sink.fail = false;
    core.down = true;
    await call("post", "/v1/orgs/current/invites", "alice", { email: "carol@acme.test", role: "member" }).expect(503);
    await accept("carol", token).expect(503);
    core.down = false;
    // Nothing was spent by the failures: the invite still works.
    await accept("carol", token).expect(200);
    expect(await roleOf(alice.org, carol.id)).toBe("member");
  });

  it("stays inside its org: another org cannot list, revoke or be invited into", async () => {
    const { invite: created } = await invite("alice", "erin@acme.test");
    // Dave is bound to his own org (his membership of alice's org does not select it).
    const list = await call("get", "/v1/orgs/current/invites", "dave").expect(200);
    expect(list.body.items).toEqual([]);
    await call("delete", `/v1/orgs/current/invites/${created.id}`, "dave").expect(404);
    expect((await one("select revoked_at from invites where id = $1", [created.id])).revoked_at).toBeNull();
    const mine = await invite("dave", "erin@acme.test");
    expect((await one("select org_id from invites where id = $1", [mine.invite.id])).org_id).toBe(dave.org);
    // As the app role with dave's org bound, no invite or membership row of alice's org is visible or writable.
    const seen = await db.transaction().execute(async (tx) => {
      await sql`select set_config('app.org_id', ${dave.org}, true)`.execute(tx);
      const invites = await tx.selectFrom("invites").select("org_id").execute();
      const members = await tx.selectFrom("memberships").select("org_id").execute();
      const hit = await tx
        .updateTable("invites")
        .set({ revoked_at: new Date() })
        .where("id", "=", created.id)
        .executeTakeFirst();
      return { orgs: new Set([...invites, ...members].map((r) => r.org_id)), updated: hit.numUpdatedRows };
    });
    expect([...seen.orgs]).toEqual([dave.org]);
    expect(seen.updated).toBe(0n);
    await expect(
      db.transaction().execute(async (tx) => {
        await sql`select set_config('app.org_id', ${dave.org}, true)`.execute(tx);
        await tx.insertInto("memberships").values({ org_id: alice.org, user_id: dave.id, role: "owner" }).execute();
      }),
    ).rejects.toThrow(/row-level security/);
  });
});
