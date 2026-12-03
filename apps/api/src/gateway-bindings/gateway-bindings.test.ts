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
import { AUDIT_SINK, type AdminAuditEvent } from "../audit/audit-sink.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { OrgsModule } from "../orgs/orgs.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { GatewayBindingsModule } from "./gateway-bindings.module.js";

// GW-1 (change g1-multi-tenant-gateway, task 3): an org's bindings as data, and the shared gateway's read of them,
// against a real Postgres as the app role (row-level security applies).
const DIR = new URL("../../../../services/control-plane/migrations/", import.meta.url);
const DEV_ORG = "x-locksmith-dev-org";
const MISSING = "00000000-0000-4000-8000-000000000000";
const TOKEN = "gateway-service-token-0123456789abcdef";
const INTERNAL = "/internal/v1/gateway/org-bindings";

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;
let events: AdminAuditEvent[] = [];
let failAudit = false;

@Global()
@Module({
  providers: [
    { provide: KYSELY, useFactory: () => db },
    {
      provide: AUDIT_SINK,
      useValue: {
        append: async () => {},
        appendAdmin: async (e: AdminAuditEvent) => {
          if (failAudit) throw new Error("audit down");
          events.push(e);
        },
      },
    },
  ],
  exports: [KYSELY, AUDIT_SINK],
})
class TestDbModule {}

async function app(): Promise<INestApplication> {
  process.env["LOCKSMITH_DEV_AUTH"] = "1";
  process.env["LOCKSMITH_GATEWAY_SERVICE_TOKEN"] = TOKEN;
  @Module({
    imports: [TestDbModule, TenantModule, OrgsModule, GatewayBindingsModule],
    providers: [{ provide: APP_FILTER, useClass: ProblemFilter }],
  })
  class M {}
  const mod = await Test.createTestingModule({ imports: [M] }).compile();
  const a = mod.createNestApplication({ logger: false });
  await a.init();
  return a;
}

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
}, 180_000);

afterAll(async () => {
  await db?.destroy();
  await admin?.end();
  await container?.stop();
});

beforeEach(() => {
  events = [];
  failAudit = false;
});

/** An org with two secrets, as the superuser (no RLS). */
async function orgWithSecrets(http: ReturnType<typeof request>, name: string) {
  const org = (await http.post("/v1/orgs").send({ name }).expect(201)).body.id as string;
  const project = (
    await admin.query<{ id: string }>("INSERT INTO projects (org_id, name) VALUES ($1, 'p') RETURNING id", [org])
  ).rows[0]!.id;
  const env = (
    await admin.query<{ id: string }>(
      "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'dev') RETURNING id",
      [org, project],
    )
  ).rows[0]!.id;
  const secret = async (n: string) =>
    (
      await admin.query<{ id: string }>(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, $4) RETURNING id",
        [org, project, env, n],
      )
    ).rows[0]!.id;
  return { org, s1: await secret("one"), s2: await secret("two") };
}

const http = (s: string) => ({
  kind: "http",
  name: "stripe",
  spec: { secret_id: s, origin: "https://api.stripe.com", header: "Authorization", template: "Bearer {secret}" },
});

describe("gateway bindings", () => {
  it("creates, lists, replaces and deletes a binding, with a ledger event for each change", async () => {
    const a = await app();
    const h = request(a.getHttpServer());
    const x = await orgWithSecrets(h, "crud-x");
    const made = (await h.post("/v1/gateway-bindings").set(DEV_ORG, x.org).send(http(x.s1)).expect(201)).body;
    expect(made).toMatchObject({ kind: "http", name: "stripe", spec: http(x.s1).spec });

    const list = (await h.get("/v1/gateway-bindings").set(DEV_ORG, x.org).expect(200)).body.items;
    expect(list.map((b: { id: string }) => b.id)).toEqual([made.id]);

    const spec = { ...http(x.s2).spec, template: "token {secret}" };
    const put = await h
      .put(`/v1/gateway-bindings/${made.id}`)
      .set(DEV_ORG, x.org)
      .send({ name: "stripe-live", spec })
      .expect(200);
    expect(put.body).toMatchObject({ kind: "http", name: "stripe-live", spec });

    await h.delete(`/v1/gateway-bindings/${made.id}`).set(DEV_ORG, x.org).expect(204);
    await h.delete(`/v1/gateway-bindings/${made.id}`).set(DEV_ORG, x.org).expect(404);
    expect((await h.get("/v1/gateway-bindings").set(DEV_ORG, x.org).expect(200)).body.items).toEqual([]);
    // Nothing is deleted for real.
    const kept = await admin.query(
      "SELECT 1 FROM deleted_rows WHERE table_name = 'gateway_binding_defs' AND org_id = $1",
      [x.org],
    );
    expect(kept.rowCount).toBe(1);

    const actor = { type: "service", code: "dev_auth" };
    const target = { type: "org", id: x.org };
    expect(events).toEqual([
      {
        kind: "binding.created",
        orgId: x.org,
        actor,
        target,
        attrs: { binding_id: made.id, binding_kind: "http", secret_id: x.s1 },
      },
      {
        kind: "binding.updated",
        orgId: x.org,
        actor,
        target,
        attrs: { binding_id: made.id, binding_kind: "http", secret_id: x.s2 },
      },
      {
        kind: "binding.deleted",
        orgId: x.org,
        actor,
        target,
        attrs: { binding_id: made.id, binding_kind: "http", secret_id: x.s2 },
      },
    ]);
    // No event carries the origin, header or template.
    expect(JSON.stringify(events)).not.toMatch(/stripe\.com|Bearer|Authorization/);
    await a.close();
  });

  it("refuses another org's secret, a second binding of a secret in a kind, a taken name and bad specs", async () => {
    const a = await app();
    const h = request(a.getHttpServer());
    const x = await orgWithSecrets(h, "refuse-x");
    const y = await orgWithSecrets(h, "refuse-y");
    const post = (body: object) => h.post("/v1/gateway-bindings").set(DEV_ORG, x.org).send(body);

    await post(http(y.s1)).expect(400);
    await post(http(MISSING)).expect(400);
    await post(http(x.s1)).expect(201);
    await post({ ...http(x.s1), name: "other" }).expect(409); // same secret, same kind
    await post({ ...http(x.s2) }).expect(409); // same name
    for (const spec of [
      { ...http(x.s2).spec, origin: "http://api.stripe.com" },
      { ...http(x.s2).spec, origin: "https://api.stripe.com/v1" },
      { ...http(x.s2).spec, template: "Bearer" },
      { ...http(x.s2).spec, template: "{secret}{secret}" },
      { ...http(x.s2).spec, header: "X Bad" },
      { ...http(x.s2).spec, allow_private_hosts: true },
    ])
      await post({ kind: "http", name: "bad", spec }).expect(400);
    await post({
      kind: "git",
      name: "gh",
      spec: { secret_id: x.s2, host: "github.com", repo_prefix: "acme", services: ["fetch"], plain_http: true },
    }).expect(400);
    // The same secret may be bound once per kind.
    await post({
      kind: "git",
      name: "gh",
      spec: { secret_id: x.s1, host: "github.com", repo_prefix: "acme/app", services: ["fetch", "push"] },
    }).expect(201);
    expect(events.map((e) => e.kind)).toEqual(["binding.created", "binding.created"]);
    await a.close();
  });

  it("rolls the write back when the ledger refuses it", async () => {
    const a = await app();
    const h = request(a.getHttpServer());
    const x = await orgWithSecrets(h, "audit-x");
    failAudit = true;
    const r = await h.post("/v1/gateway-bindings").set(DEV_ORG, x.org).send(http(x.s1));
    expect(r.status).toBeGreaterThanOrEqual(500);
    failAudit = false;
    expect((await h.get("/v1/gateway-bindings").set(DEV_ORG, x.org).expect(200)).body.items).toEqual([]);
    await a.close();
  });

  it("never shows or changes another org's binding", async () => {
    const a = await app();
    const h = request(a.getHttpServer());
    const x = await orgWithSecrets(h, "iso-x");
    const y = await orgWithSecrets(h, "iso-y");
    const theirs = (await h.post("/v1/gateway-bindings").set(DEV_ORG, y.org).send(http(y.s1)).expect(201)).body;
    expect((await h.get("/v1/gateway-bindings").set(DEV_ORG, x.org).expect(200)).body.items).toEqual([]);
    await h
      .put(`/v1/gateway-bindings/${theirs.id}`)
      .set(DEV_ORG, x.org)
      .send({ name: "mine", spec: http(x.s1).spec })
      .expect(404);
    await h.delete(`/v1/gateway-bindings/${theirs.id}`).set(DEV_ORG, x.org).expect(404);
    await h.get("/v1/gateway-bindings").expect(401);
    await a.close();
  });
});

describe("GET /internal/v1/gateway/org-bindings", () => {
  it("serves the named org's bindings as the gateway's document, and nothing of another org", async () => {
    const a = await app();
    const h = request(a.getHttpServer());
    const x = await orgWithSecrets(h, "doc-x");
    const y = await orgWithSecrets(h, "doc-y");
    const post = (org: string, body: object) => h.post("/v1/gateway-bindings").set(DEV_ORG, org).send(body).expect(201);
    await post(x.org, http(x.s1));
    await post(x.org, {
      kind: "mcp",
      name: "linear",
      spec: {
        url: "https://mcp.linear.app/mcp",
        secret_id: x.s2,
        header: "Authorization",
        template: "Bearer {secret}",
        tools: { list_issues: "allow" },
      },
    });
    await post(x.org, {
      kind: "aws",
      name: "deploy",
      spec: { secret_id: x.s1, role_arn: "arn:aws:iam::123456789012:role/deploy", region: "us-east-1" },
    });
    await post(y.org, http(y.s1));

    const r = await h.get(INTERNAL).set("Authorization", `Bearer ${TOKEN}`).set("X-Locksmith-Org", x.org).expect(200);
    expect(r.body).toEqual({
      org_id: x.org,
      binding: [http(x.s1).spec],
      git_binding: [],
      aws_binding: [{ secret_id: x.s1, role_arn: "arn:aws:iam::123456789012:role/deploy", region: "us-east-1" }],
      mcp_upstream: [
        {
          name: "linear",
          url: "https://mcp.linear.app/mcp",
          secret_id: x.s2,
          header: "Authorization",
          template: "Bearer {secret}",
          tools: { list_issues: "allow" },
        },
      ],
    });
    expect(JSON.stringify(r.body)).not.toContain(y.s1);
    await a.close();
  });

  it("refuses a missing or wrong token, a bad org header and the dev header, all as 401", async () => {
    const a = await app();
    const h = request(a.getHttpServer());
    const x = await orgWithSecrets(h, "doc-auth");
    await h.get(INTERNAL).set("X-Locksmith-Org", x.org).expect(401);
    await h.get(INTERNAL).set("Authorization", "Bearer wrong").set("X-Locksmith-Org", x.org).expect(401);
    await h.get(INTERNAL).set("Authorization", `Bearer ${TOKEN}`).expect(401);
    await h.get(INTERNAL).set(DEV_ORG, x.org).expect(401);
    await a.close();
  });
});
