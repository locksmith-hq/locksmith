import "reflect-metadata";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Global, Module, type INestApplication } from "@nestjs/common";
import { APP_FILTER } from "@nestjs/core";
import { Test } from "@nestjs/testing";
import pg from "pg";
import request from "supertest";
import { GenericContainer, Wait, type StartedTestContainer } from "testcontainers";
import { afterAll, beforeAll, beforeEach, expect, it } from "vitest";
import { AUDIT_SINK, type AdminAuditEvent } from "../audit/audit-sink.js";
import { CORE_CLIENT } from "../core/core.tokens.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { MembersModule } from "../orgs/members.module.js";
import { OrgsModule } from "../orgs/orgs.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { Entitlements, NO_PLAN } from "../tenant/entitlements.js";
import { HUMAN_AUTH } from "./auth.guard.js";
import type { HumanIdentity } from "./human-auth.js";

// T6 task 4.1: `X-Locksmith-Org` chooses the org of a signed-in person's request, after a membership check in the
// tenant transaction. Real Postgres as the app role, so the policies of migration 0023 decide every answer.
const MIGRATIONS = [
  "0001_roles.sql",
  "0002_tenancy_schema.sql",
  "0011_users.sql",
  "0023_memberships.sql",
  "0024_org_member_read.sql",
  "0025_member_emails.sql",
  "0027_org_deleted_at.sql",
];
const ORG = "x-locksmith-org";
const DEV_ORG = "x-locksmith-dev-org";
const NOT_FOUND = { type: "urn:locksmith:problem:not-found", title: "Resource not found", status: 404 };

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;
let app: INestApplication;

const sink = {
  events: [] as AdminAuditEvent[],
  append: async () => {},
  async appendAdmin(e: AdminAuditEvent) {
    this.events.push(e);
  },
};
const sha256 = (token: string) => createHash("sha256").update(token).digest("hex");
const core = {
  async mintInviteToken() {
    const token = randomBytes(32).toString("base64url");
    return { token, token_hash: sha256(token) };
  },
  hashInviteToken: async (token: string) => ({ token_hash: sha256(token) }),
};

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

// The bearer token is the subject.
const fakeAuth = {
  verify: async (token: string): Promise<HumanIdentity> => {
    if (!/^[a-z]+$/.test(token)) throw new Error("bad token");
    return {
      issuer: "https://id.example.test/realms/acme",
      subject: token,
      email: `${token}@acme.test`,
      emailVerified: true,
    };
  },
};

type Verb = "get" | "post" | "patch" | "delete";
/** A request as `who`, in `org` when one is given. */
const call = (verb: Verb, path: string, who: string, org?: string, body?: object) => {
  let r = request(app.getHttpServer())[verb](path).set("authorization", `Bearer ${who}`);
  if (org !== undefined) r = r.set(ORG, org);
  return body ? r.send(body) : r;
};
const rows = async (text: string, values: unknown[] = []) => (await admin.query(text, values)).rows;
const one = async (text: string, values: unknown[] = []) => (await rows(text, values))[0];
const plant = (org: string, user: string, role: string) =>
  admin.query(
    "insert into memberships (org_id, user_id, role) values ($1, $2, $3) on conflict (org_id, user_id) do update set role = $3",
    [org, user, role],
  );
const memberIds = (res: { body: { items: { user_id: string }[] } }) => res.body.items.map((m) => m.user_id).sort();

type Person = { id: string; org: string };
let alice: Person, bob: Person, carol: Person;
let team: string;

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
  app = mod.createNestApplication({ logger: false });
  await app.init();

  // First sign-ins create each person with a personal org they own.
  for (const who of ["alice", "bob", "carol"]) await call("get", "/v1/orgs/current", who).expect(200);
  const user = (subject: string) => one("select id, personal_org_id as org from users where subject = $1", [subject]);
  [alice, bob, carol] = [await user("alice"), await user("bob"), await user("carol")];
  team = (await one("insert into orgs (name) values ('Team') returning id")).id;
}, 180_000);

afterAll(async () => {
  await app?.close();
  await db?.destroy();
  await admin?.end();
  await container?.stop();
});

// Alice owns the team and bob is a member of it; carol belongs to her personal org only.
beforeEach(async () => {
  sink.events.length = 0;
  await admin.query("delete from invites");
  await plant(team, alice.id, "owner");
  await plant(team, bob.id, "member");
});

it("a member with the header acts in the team org and sees its data, not the personal org's", async () => {
  const current = await call("get", "/v1/orgs/current", "bob", team).expect(200);
  expect(current.body).toMatchObject({ id: team, name: "Team" });
  expect(memberIds(await call("get", "/v1/orgs/current/members", "bob", team).expect(200))).toEqual(
    [alice.id, bob.id].sort(),
  );
  await call("get", `/v1/orgs/${team}`, "bob", team).expect(200);
  // The personal org is not readable under the team's binding. The header is case-insensitive in its value.
  await call("get", `/v1/orgs/${bob.org}`, "bob", team).expect(404);
  await call("get", "/v1/orgs/current", "bob", team.toUpperCase()).expect(200);
});

it("with no header, or with the personal org named, the person acts in their personal org", async () => {
  for (const org of [undefined, bob.org]) {
    expect((await call("get", "/v1/orgs/current", "bob", org).expect(200)).body).toMatchObject({
      id: bob.org,
      name: "Personal",
    });
    expect(memberIds(await call("get", "/v1/orgs/current/members", "bob", org).expect(200))).toEqual([bob.id]);
  }
});

it("answers a non-member, an unknown org and a malformed value with byte-identical 404s", async () => {
  const unknown = "01890000-0000-7000-8000-000000000001";
  const answers = [
    await call("get", "/v1/orgs/current", "carol", team),
    await call("get", "/v1/orgs/current", "carol", unknown),
    await call("get", "/v1/orgs/current", "carol", bob.org),
    await call("get", "/v1/orgs/current", "carol", "not-a-uuid"),
    await call("get", "/v1/orgs/current", "carol", ""),
    await call("get", "/v1/orgs/current", "carol", `${team}, ${carol.org}`),
  ];
  for (const res of answers) {
    expect(res.status).toBe(404);
    expect(res.text).toBe(answers[0]!.text);
    expect(res.headers["content-type"]).toBe(answers[0]!.headers["content-type"]);
  }
  expect(answers[0]!.body).toEqual(NOT_FOUND);
});

it("a member of one org who names another reads and writes nothing of it", async () => {
  // Alice is in the team and not in bob's personal org; carol is in neither.
  for (const [who, org] of [
    ["alice", bob.org],
    ["carol", team],
  ] as const) {
    for (const path of ["/v1/orgs", "/v1/orgs/current", "/v1/orgs/current/members", "/v1/orgs/current/invites"]) {
      expect((await call("get", path, who, org).expect(404)).body, path).toEqual(NOT_FOUND);
    }
    await call("get", `/v1/orgs/${org}`, who, org).expect(404);
    await call("post", "/v1/orgs/current/invites", who, org, { email: "x@acme.test", role: "member" }).expect(404);
    await call("delete", `/v1/orgs/current/members/${bob.id}`, who, org).expect(404);
  }
  expect(await rows("select id from invites")).toEqual([]);
  expect(await one("select role from memberships where org_id = $1 and user_id = $2", [team, bob.id])).toEqual({
    role: "member",
  });
  expect(sink.events).toEqual([]);
});

it("a removed member is refused on the next request, and is not moved to another org", async () => {
  await call("get", "/v1/orgs/current", "bob", team).expect(200);
  await call("delete", `/v1/orgs/current/members/${bob.id}`, "alice", team).expect(204);
  expect((await call("get", "/v1/orgs/current", "bob", team).expect(404)).body).toEqual(NOT_FOUND);
  await call("get", "/v1/orgs/current/members", "bob", team).expect(404);
  // The personal org still works without the header.
  expect((await call("get", "/v1/orgs/current", "bob").expect(200)).body.id).toBe(bob.org);
});

it("the dev header path is unchanged and ignores X-Locksmith-Org; the header alone authenticates nothing", async () => {
  const http = () => request(app.getHttpServer());
  expect((await http().get("/v1/orgs/current").set(DEV_ORG, team).expect(200)).body.id).toBe(team);
  for (const other of [alice.org, "not-a-uuid"]) {
    expect((await http().get("/v1/orgs/current").set(DEV_ORG, team).set(ORG, other).expect(200)).body.id).toBe(team);
  }
  await http().get("/v1/orgs/current").set(ORG, team).expect(401);
  // A bad token is refused before the header is looked at.
  await call("get", "/v1/orgs/current", "NOT-A-TOKEN", team).expect(401);
  await call("get", "/v1/orgs/current", "NOT-A-TOKEN", "not-a-uuid").expect(401);
});

it("the caller's role in the bound org decides member management there", async () => {
  // Bob owns his personal org but is only a member of the team.
  const invite = { email: "new@acme.test", role: "member" };
  await call("post", "/v1/orgs/current/invites", "bob", team, invite).expect(403);
  await call("get", "/v1/orgs/current/invites", "bob", team).expect(403);
  await call("post", "/v1/orgs/current/invites", "alice", team, invite).expect(201);
  expect(await rows("select org_id from invites")).toEqual([{ org_id: team }]);
  // A role change is seen on the next request.
  await call("patch", `/v1/orgs/current/members/${bob.id}`, "alice", team, { role: "admin" }).expect(200);
  await call("get", "/v1/orgs/current/invites", "bob", team).expect(200);
});

it("a member leaves a team org over HTTP, and the last owner of it cannot leave or step down", async () => {
  const self = (p: Person) => `/v1/orgs/current/members/${p.id}`;
  await call("delete", self(bob), "bob", team).expect(204);
  expect(await one("select role from memberships where org_id = $1 and user_id = $2", [team, bob.id])).toBeUndefined();
  expect(sink.events).toEqual([
    {
      kind: "member.left",
      orgId: team,
      actor: { type: "user", id: bob.id },
      target: { type: "org", id: team },
      attrs: { member_id: bob.id },
    },
  ]);
  await call("delete", self(alice), "alice", team).expect(409);
  await call("patch", self(alice), "alice", team, { role: "admin" }).expect(409);
  expect(await one("select role from memberships where org_id = $1 and user_id = $2", [team, alice.id])).toEqual({
    role: "owner",
  });
  // With a second owner she may leave.
  await plant(team, bob.id, "owner");
  await call("delete", self(alice), "alice", team).expect(204);
  await call("get", "/v1/orgs/current", "alice", team).expect(404);
  await plant(team, alice.id, "owner");
});
