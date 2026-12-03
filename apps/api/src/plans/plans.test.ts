import "reflect-metadata";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Global, Module, type INestApplication } from "@nestjs/common";
import { APP_FILTER } from "@nestjs/core";
import { Test } from "@nestjs/testing";
import pg from "pg";
import request from "supertest";
import { GenericContainer, Wait, type StartedTestContainer } from "testcontainers";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AgentsModule } from "../agents/agents.module.js";
import { AUDIT_SINK } from "../audit/audit-sink.js";
import { CORE_CLIENT } from "../core/core.tokens.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { OrgsModule } from "../orgs/orgs.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { ProjectsModule } from "../projects/projects.module.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { PlansModule } from "./plans.module.js";

// T12: plans and limits against a real Postgres with every migration, as the app role (row-level security applies).
const DIR = new URL("../../../../services/control-plane/migrations/", import.meta.url);
const DEV_ORG = "x-locksmith-dev-org";

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;
let app: INestApplication;

const core = {
  generateEnrollmentSecret: async (r: { agent_id: string }) => ({
    enrollment_secret: `lse_${r.agent_id}`,
    enrollment_hash: "$argon2id$stub",
  }),
};

@Global()
@Module({
  providers: [
    { provide: KYSELY, useFactory: () => db },
    { provide: AUDIT_SINK, useValue: { append: async () => {}, appendAdmin: async () => {} } },
    { provide: CORE_CLIENT, useValue: core },
  ],
  exports: [KYSELY, AUDIT_SINK, CORE_CLIENT],
})
class TestDbModule {}

beforeAll(async () => {
  container = await new GenericContainer("postgres:18.7")
    .withEnvironment({ POSTGRES_PASSWORD: "admin-test-only" })
    .withExposedPorts(5432)
    .withWaitStrategy(Wait.forLogMessage(/database system is ready to accept connections/, 2))
    .start();
  const hostPort = `${container.getHost()}:${container.getMappedPort(5432)}`;
  admin = new pg.Client({ connectionString: `postgres://postgres:admin-test-only@${hostPort}/postgres` });
  await admin.connect();
  for (const name of readdirSync(DIR)
    .filter((n) => n.endsWith(".sql"))
    .sort())
    await admin.query(readFileSync(fileURLToPath(new URL(name, DIR)), "utf8"));
  db = createKysely(`postgres://locksmith_app:locksmith-app-dev-only@${hostPort}/postgres`, 4);
  process.env["LOCKSMITH_DEV_AUTH"] = "1";
  @Module({
    imports: [TestDbModule, TenantModule, OrgsModule, ProjectsModule, AgentsModule, PlansModule],
    providers: [{ provide: APP_FILTER, useClass: ProblemFilter }],
  })
  class M {}
  const mod = await Test.createTestingModule({ imports: [M] }).compile();
  app = mod.createNestApplication({ logger: false });
  await app.init();
}, 180_000);

afterAll(async () => {
  await app?.close();
  await db?.destroy();
  await admin?.end();
  await container?.stop();
});

// The catalog is shared: each test starts from the open build's, which has no limits.
beforeEach(async () => {
  await admin.query("UPDATE plans SET limits = '{}'");
});

const http = () => request(app.getHttpServer());
const newOrg = async (name = "W") => (await http().post("/v1/orgs").send({ name }).expect(201)).body.id as string;
const project = (org: string, name: string) => http().post("/v1/projects").set(DEV_ORG, org).send({ name });
const setLimits = (plan: string, limits: object) =>
  admin.query("UPDATE plans SET limits = $2 WHERE id = $1", [plan, JSON.stringify(limits)]);

describe("plans and limits", () => {
  it("seeds Free, Team and Enterprise, each including the one before it", async () => {
    const { rows } = await admin.query("SELECT id, rank, features, limits FROM plans ORDER BY rank");
    expect(rows.map((r) => r.id)).toEqual(["free", "team", "enterprise"]);
    expect(rows[0].features).toEqual([]);
    for (const f of rows[1].features) expect(rows[2].features).toContain(f);
    expect(rows[1].features).toContain("groups");
    expect(rows[2].features).toContain("scim");
    expect(rows[1].features).not.toContain("scim");
  });

  it("puts a workspace with no plan on Free, with no limit in the open build", async () => {
    const org = await newOrg();
    for (const n of ["a", "b", "c", "d"]) await project(org, n).expect(201);
    const r = await http().get("/v1/entitlements").set(DEV_ORG, org).expect(200);
    expect(r.body).toMatchObject({ plan: { id: "free", name: "Free", rank: 0 }, source: "default", features: [] });
    expect(Object.values(r.body.limits).every((v) => v === null)).toBe(true);
    expect(r.body.usage).toEqual({ users: 0, projects: 4, agents: 0, workload_identities: 0 });
    await http().get("/v1/entitlements").expect(401);
  });

  it("refuses one project over the limit with plan-limit, and keeps every project that exists", async () => {
    const org = await newOrg();
    await project(org, "a").expect(201);
    await project(org, "b").expect(201);
    await setLimits("free", { projects: 2 });
    const over = await project(org, "c").expect(403);
    expect(over.body).toMatchObject({ type: "urn:locksmith:problem:plan-limit", status: 403 });
    expect(over.body.detail).toBe("The Free plan includes 2 projects");
    const list = await http().get("/v1/projects").set(DEV_ORG, org).expect(200);
    expect(list.body.items.map((p: { name: string }) => p.name)).toEqual(["a", "b"]);
    // Lowering the limit below what the workspace has hides nothing and removes nothing.
    await setLimits("free", { projects: 1 });
    expect((await http().get("/v1/projects").set(DEV_ORG, org).expect(200)).body.items).toHaveLength(2);
    const p = list.body.items[0].id as string;
    await http().patch(`/v1/projects/${p}`).set(DEV_ORG, org).send({ description: "still mine" }).expect(200);
    // Another workspace counts its own projects.
    await project(await newOrg(), "a").expect(201);
  });

  it("limits environments per project, and a new project gets only as many default environments", async () => {
    const org = await newOrg();
    const p = (await project(org, "a").expect(201)).body.id as string;
    await setLimits("free", { environments_per_project: 3 });
    const env = await http().post(`/v1/projects/${p}/environments`).set(DEV_ORG, org).send({ name: "qa" }).expect(403);
    expect(env.body.type).toBe("urn:locksmith:problem:plan-limit");
    const four = ["one", "two", "three", "four"].map((name) => ({ name }));
    await http().put("/v1/orgs/current/default-environments").set(DEV_ORG, org).send({ items: four }).expect(403);
    await setLimits("free", {});
    await http().put("/v1/orgs/current/default-environments").set(DEV_ORG, org).send({ items: four }).expect(200);
    await setLimits("free", { environments_per_project: 2 });
    const q = (await project(org, "b").expect(201)).body.id as string;
    const envs = await http().get(`/v1/projects/${q}/environments`).set(DEV_ORG, org).expect(200);
    expect(envs.body.items.map((e: { name: string }) => e.name)).toEqual(["one", "two"]);
  });

  it("limits agents", async () => {
    const org = await newOrg();
    await setLimits("free", { agents: 1 });
    await http().post("/v1/agents").set(DEV_ORG, org).send({ name: "one" }).expect(201);
    const over = await http().post("/v1/agents").set(DEV_ORG, org).send({ name: "two" }).expect(403);
    expect(over.body.detail).toBe("The Free plan includes 1 agent");
  });

  it("reads an assigned plan, its features, and seats as the user limit, until it ends", async () => {
    const org = await newOrg();
    await setLimits("team", { projects: 100, users: 999 });
    await admin.query("INSERT INTO org_plans (org_id, plan_id, seats, source) VALUES ($1, 'team', 4, 'assigned')", [
      org,
    ]);
    const r = await http().get("/v1/entitlements").set(DEV_ORG, org).expect(200);
    expect(r.body.plan).toEqual({ id: "team", name: "Team", rank: 1 });
    expect(r.body).toMatchObject({ source: "assigned", seats: 4, ends_at: null });
    expect(r.body.features).toContain("groups");
    expect(r.body.limits).toMatchObject({ projects: 100, users: 4, agents: null });
    // A plan whose end has passed is Free again.
    await admin.query("UPDATE org_plans SET ends_at = now() - interval '1 minute' WHERE org_id = $1", [org]);
    const after = await http().get("/v1/entitlements").set(DEV_ORG, org).expect(200);
    expect(after.body).toMatchObject({ plan: { id: "free" }, source: "default", features: [] });
  });

  it("keeps a workspace's plan to itself, and lets the app read but not add plans", async () => {
    const a = await newOrg("A");
    const b = await newOrg("B");
    await admin.query("INSERT INTO org_plans (org_id, plan_id) VALUES ($1, 'enterprise')", [a]);
    expect((await http().get("/v1/entitlements").set(DEV_ORG, b).expect(200)).body.plan.id).toBe("free");
    expect((await http().get("/v1/entitlements").set(DEV_ORG, a).expect(200)).body.plan.id).toBe("enterprise");
    const hostPort = `${container.getHost()}:${container.getMappedPort(5432)}`;
    const appRole = new pg.Client({
      connectionString: `postgres://locksmith_app:locksmith-app-dev-only@${hostPort}/postgres`,
    });
    await appRole.connect();
    try {
      await expect(appRole.query("INSERT INTO plans (id, name, rank) VALUES ('x', 'X', 9)")).rejects.toThrow(
        /permission denied/,
      );
      await expect(appRole.query("DELETE FROM plans")).rejects.toThrow(/permission denied/);
      // With no org bound, the app sees no workspace's plan.
      expect((await appRole.query("SELECT * FROM org_plans")).rowCount).toBe(0);
    } finally {
      await appRole.end();
    }
  });
});
