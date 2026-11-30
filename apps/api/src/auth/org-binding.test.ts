import "reflect-metadata";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Global, Module, type INestApplication } from "@nestjs/common";
import { APP_FILTER } from "@nestjs/core";
import { Test } from "@nestjs/testing";
import pg from "pg";
import request from "supertest";
import { GenericContainer, Wait, type StartedTestContainer } from "testcontainers";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { AUDIT_SINK } from "../audit/audit-sink.js";
import { HUMAN_AUTH } from "../auth/auth.guard.js";
import type { HumanIdentity } from "../auth/human-auth.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { TenantService } from "../tenant/tenant.service.js";
import { OrgsModule } from "../orgs/orgs.module.js";
import { OrgsService } from "../orgs/orgs.service.js";

// T6 4.1: `X-Locksmith-Org` against a real Postgres as the app role. The membership policies of migrations
// 0023 to 0025 decide every answer; a miss is one 404 whatever the reason.
const MIGRATIONS = [
  "0001_roles.sql",
  "0002_tenancy_schema.sql",
  "0011_users.sql",
  "0023_memberships.sql",
  "0024_org_member_read.sql",
  "0025_member_emails.sql",
];
const DEV_ORG = "x-locksmith-dev-org";

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;
let app: INestApplication;

@Global()
@Module({
  providers: [
    { provide: KYSELY, useFactory: () => db },
    { provide: AUDIT_SINK, useValue: { append: async () => {} } },
  ],
  exports: [KYSELY, AUDIT_SINK],
})
class TestDbModule {}

// The bearer token is the subject: verification itself is covered by `human-auth.test.ts`.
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

const get = (path: string, who: string) => request(app.getHttpServer()).get(path).set("authorization", `Bearer ${who}`);
const one = async (text: string, values: unknown[]) => (await admin.query(text, values)).rows[0];

let alice: { id: string; org: string };
let bob: { id: string; org: string };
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
    imports: [TestDbModule, TenantModule, OrgsModule],
    providers: [{ provide: APP_FILTER, useClass: ProblemFilter }],
  })
  class M {}
  const mod = await Test.createTestingModule({ imports: [M] })
    .overrideProvider(HUMAN_AUTH)
    .useValue(fakeAuth)
    .compile();
  app = mod.createNestApplication({ logger: false });
  await app.init();

  // First sign-ins create alice, bob and carol with a personal org each. Invites are not built yet, so
  // the superuser plants the team: alice owns it, bob is a member, carol is in neither.
  for (const who of ["alice", "bob", "carol"]) await get("/v1/orgs/current", who).expect(200);
  const user = (subject: string) => one("select id, personal_org_id as org from users where subject = $1", [subject]);
  [alice, bob] = [await user("alice"), await user("bob")];
  team = (await one("insert into orgs (name) values ('Team') returning id", [])).id;
  await admin.query("insert into memberships (org_id, user_id, role) values ($1, $2, 'owner'), ($1, $3, 'member')", [
    team,
    alice.id,
    bob.id,
  ]);
  // Bob also joined alice's personal org as an admin.
  await admin.query("insert into memberships (org_id, user_id, role) values ($1, $2, 'admin')", [alice.org, bob.id]);
}, 180_000);

afterAll(async () => {
  await app?.close();
  await db?.destroy();
  await admin?.end();
  await container?.stop();
});

const ORG = "x-locksmith-org";
const NIL = "00000000-0000-0000-0000-000000000000";
const inOrg = (path: string, who: string, org: string) => get(path, who).set(ORG, org);

describe("X-Locksmith-Org", () => {
  it("defaults to the personal org, where the caller is owner", async () => {
    const res = await get("/v1/orgs/current", "bob").expect(200);
    expect(res.body.id).toBe(bob.org);
  });

  it("binds the named org for a member, with a case-insensitive id", async () => {
    const res = await inOrg("/v1/orgs/current", "bob", team).expect(200);
    expect(res.body).toMatchObject({ id: team, name: "Team" });
    await inOrg("/v1/orgs/current", "bob", team.toUpperCase()).expect(200);
    // Bob is an admin of alice's personal org: the members listed are that org's.
    const m = await inOrg("/v1/orgs/current/members", "bob", alice.org).expect(200);
    expect(m.body.items.map((x: { user_id: string }) => x.user_id).sort()).toEqual([alice.id, bob.id].sort());
  });

  it("answers a non-member, an unknown org and a malformed id with the same 404", async () => {
    const miss = [
      await inOrg("/v1/orgs/current", "carol", team), // exists, not a member
      await inOrg("/v1/orgs/current", "carol", NIL), // does not exist
      await inOrg("/v1/orgs/current", "carol", "not-a-uuid"),
      await inOrg("/v1/orgs/current", "carol", " "),
    ];
    for (const r of miss) expect(r.status).toBe(404);
    expect(new Set(miss.map((r) => JSON.stringify(r.body))).size).toBe(1);
    // Nothing falls back to the personal org, and the list route refuses the same way.
    await inOrg("/v1/orgs", "carol", team).expect(404);
  });

  it("refuses a removed member at once", async () => {
    await inOrg("/v1/orgs/current", "bob", team).expect(200);
    await admin.query("delete from memberships where org_id = $1 and user_id = $2", [team, bob.id]);
    await inOrg("/v1/orgs/current", "bob", team).expect(404);
    await get("/v1/orgs/current", "bob").expect(200); // the personal org stays
    await admin.query("insert into memberships (org_id, user_id, role) values ($1, $2, 'member')", [team, bob.id]);
  });

  it("puts the caller's role on the tenant context", async () => {
    const tenant = app.get(TenantService);
    const seen: (string | undefined)[] = [];
    const spy = vi.spyOn(OrgsService.prototype, "bound").mockImplementation(async function (this: unknown, id) {
      seen.push(tenant.role());
      return { id, name: "", region: "", created_at: "", updated_at: "" };
    });
    try {
      await inOrg("/v1/orgs/current", "bob", team).expect(200);
      await inOrg("/v1/orgs/current", "bob", alice.org).expect(200);
      await get("/v1/orgs/current", "bob").expect(200);
    } finally {
      spy.mockRestore();
    }
    expect(seen).toEqual(["member", "admin", "owner"]);
  });

  it("leaves the dev-header path alone, and ignores the org header without a bearer", async () => {
    const dev = await request(app.getHttpServer()).get("/v1/orgs/current").set(DEV_ORG, team).expect(200);
    expect(dev.body.id).toBe(team);
    // The dev header wins: the person header names an org only for a verified person.
    const both = await request(app.getHttpServer()).get("/v1/orgs/current").set(DEV_ORG, team).set(ORG, alice.org);
    expect(both.status).toBe(200);
    expect(both.body.id).toBe(team);
  });

  it("does not downgrade a bad token, whatever org it names", async () => {
    await inOrg("/v1/orgs/current", "NOT-A-TOKEN", team).expect(401);
  });
});
