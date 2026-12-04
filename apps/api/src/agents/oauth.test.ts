import "reflect-metadata";
import { createHash, randomBytes } from "node:crypto";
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
import { CORE_CLIENT } from "../core/core.tokens.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { OrgsModule } from "../orgs/orgs.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { ProjectAccess, type ProjectAccessSource } from "../tenant/project-access.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { AgentsModule } from "./agents.module.js";
import { codeOrg, decodeClient, newCode, pkceMatches, redirectAllowed, register } from "./oauth-clients.js";

// Change c1-connect-agent: the agent sign-in for MCP clients, against a real Postgres as the app role. The core is
// a stub: an enrollment secret's hash is "$argon2id$stub:" + the secret; a minted token is a canary string.
const DIR = new URL("../../../../services/control-plane/migrations/", import.meta.url);
const DEV_ORG = "x-locksmith-dev-org";
const CONSOLE = "https://console.example";
const ISS = `${CONSOLE}/v1/oauth`;
const REDIRECT = "http://localhost:53682/callback";

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;
let events: AdminAuditEvent[] = [];
let n = 0;

const core = {
  generateEnrollmentSecret: async (r: { org_id: string; agent_id: string }) => {
    const raw = Buffer.concat([
      Buffer.from(r.org_id.replaceAll("-", ""), "hex"),
      Buffer.from(r.agent_id.replaceAll("-", ""), "hex"),
      randomBytes(32),
    ]);
    const secret = `lse_${raw.toString("base64url")}`;
    return { enrollment_secret: secret, enrollment_hash: `$argon2id$stub:${secret}` };
  },
  verifyEnrollmentSecret: async (r: { enrollment_secret: string; enrollment_hash: string | null }) => ({
    valid: r.enrollment_hash === `$argon2id$stub:${r.enrollment_secret}`,
  }),
  mintAgentToken: async (r: { org_id: string; agent_id: string }) => ({
    token: `jwt.${r.org_id}.${r.agent_id}.${++n}`,
    token_type: "Bearer" as const,
    expires_in: 900,
    expires_at: "2026-12-04T12:15:00Z",
  }),
  getAgentTokenJwks: async () => ({ keys: [] }),
};

@Global()
@Module({
  providers: [
    { provide: KYSELY, useFactory: () => db },
    {
      provide: AUDIT_SINK,
      useValue: { append: async () => {}, appendAdmin: async (e: AdminAuditEvent) => void events.push(e) },
    },
    { provide: CORE_CLIENT, useValue: core },
  ],
  exports: [KYSELY, AUDIT_SINK, CORE_CLIENT],
})
class TestDbModule {}

async function app(source?: ProjectAccessSource): Promise<INestApplication> {
  process.env["LOCKSMITH_DEV_AUTH"] = "1";
  process.env["LOCKSMITH_CONSOLE_URL"] = `${CONSOLE}/`;
  @Module({
    imports: [TestDbModule, TenantModule, OrgsModule, AgentsModule],
    providers: [{ provide: APP_FILTER, useClass: ProblemFilter }],
  })
  class M {}
  const mod = await Test.createTestingModule({ imports: [M] }).compile();
  const a = mod.createNestApplication({ logger: false });
  if (source) a.get(ProjectAccess).use(source);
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
    .filter((f) => f.endsWith(".sql"))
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
});

/** An org with two projects; `a` has a secret in development and one in production, `b` one secret. */
async function org(h: ReturnType<typeof request>, name: string) {
  const id = (await h.post("/v1/orgs").send({ name }).expect(201)).body.id as string;
  const project = async (p: string) =>
    (await admin.query<{ id: string }>("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id", [id, p]))
      .rows[0]!.id;
  const env = async (project: string, e: string, production: boolean) =>
    (
      await admin.query<{ id: string }>(
        "INSERT INTO environments (org_id, project_id, name, production) VALUES ($1, $2, $3, $4) RETURNING id",
        [id, project, e, production],
      )
    ).rows[0]!.id;
  const secret = async (project: string, environment: string, s: string) =>
    (
      await admin.query<{ id: string }>(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, $4) RETURNING id",
        [id, project, environment, s],
      )
    ).rows[0]!.id;
  const a = await project("a");
  const b = await project("b");
  const aDev = await env(a, "development", false);
  const aProd = await env(a, "production", true);
  const bDev = await env(b, "development", false);
  return {
    id,
    a,
    b,
    aDevKey: await secret(a, aDev, "DEV_KEY"),
    aProdKey: await secret(a, aProd, "PROD_KEY"),
    bKey: await secret(b, bDev, "B_KEY"),
  };
}

function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

async function registerClient(h: ReturnType<typeof request>, name = "Claude Code") {
  const r = await h
    .post("/v1/oauth/register")
    .send({ client_name: name, redirect_uris: ["http://localhost/callback"], token_endpoint_auth_method: "none" })
    .expect(201);
  return r.body.client_id as string;
}

async function authorize(h: ReturnType<typeof request>, orgId: string, clientId: string, extra: object = {}) {
  const p = pkce();
  const r = await h
    .post("/v1/oauth/authorize")
    .set(DEV_ORG, orgId)
    .send({ client_id: clientId, redirect_uri: REDIRECT, code_challenge: p.challenge, state: "st-1", ...extra })
    .expect(200);
  const back = new URL(r.body.redirect_to as string);
  return { ...p, body: r.body, code: back.searchParams.get("code")!, back };
}

describe("oauth client helpers", () => {
  it("registers a public client whose id carries its name and redirect URIs", () => {
    const { clientId } = register({
      client_name: "Claude\u0000 Code ",
      redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
    });
    expect(decodeClient(clientId)).toEqual({
      name: "Claude Code",
      redirectUris: ["https://claude.ai/api/mcp/auth_callback"],
    });
    expect(decodeClient("lsc_bm9wZQ")).toBeNull();
    expect(decodeClient("someone-else")).toBeNull();
  });

  it("refuses non-https redirect URIs except loopback, and confidential clients", () => {
    expect(() => register({ redirect_uris: ["http://evil.example/cb"] })).toThrow(/https/);
    expect(() => register({ redirect_uris: ["https://x.example/cb#frag"] })).toThrow();
    expect(() => register({ redirect_uris: [] })).toThrow();
    expect(() =>
      register({ redirect_uris: ["https://x.example/cb"], token_endpoint_auth_method: "client_secret_basic" }),
    ).toThrow(/public/);
    expect(register({ redirect_uris: ["http://127.0.0.1:9999/cb"] }).client.name).toBe("MCP client");
  });

  it("matches a loopback redirect on any port, everything else exactly", () => {
    const c = { name: "x", redirectUris: ["http://localhost/callback", "https://app.example/cb"] };
    expect(redirectAllowed(c, "http://localhost:61234/callback")).toBe(true);
    expect(redirectAllowed(c, "http://localhost:61234/other")).toBe(false);
    expect(redirectAllowed(c, "http://127.0.0.1:61234/callback")).toBe(false);
    expect(redirectAllowed(c, "https://app.example/cb")).toBe(true);
    expect(redirectAllowed(c, "https://app.example/cb?x=1")).toBe(false);
  });

  it("routes a code to its org and checks S256", () => {
    const org = "0190f0e0-0000-7000-8000-000000000001";
    const { code } = newCode(org);
    expect(codeOrg(code)).toBe(org);
    expect(codeOrg("lsac_short")).toBeNull();
    const p = pkce();
    expect(pkceMatches(p.verifier, p.challenge)).toBe(true);
    expect(pkceMatches(pkce().verifier, p.challenge)).toBe(false);
    expect(pkceMatches("short", p.challenge)).toBe(false);
  });
});

describe("agent sign-in for MCP clients", () => {
  it("serves its metadata where MCP clients look for it", async () => {
    const h = request((await app()).getHttpServer());
    for (const path of [
      "/v1/oauth/.well-known/oauth-authorization-server",
      "/v1/oauth/.well-known/openid-configuration",
      "/.well-known/oauth-authorization-server/v1/oauth",
      "/.well-known/openid-configuration/v1/oauth",
    ]) {
      const m = (await h.get(path).expect(200)).body;
      expect(m).toMatchObject({
        issuer: ISS,
        authorization_endpoint: `${CONSOLE}/connect`,
        token_endpoint: `${ISS}/token`,
        registration_endpoint: `${ISS}/register`,
        code_challenge_methods_supported: ["S256"],
      });
    }
  });

  it("names another front door as issuer when LOCKSMITH_OAUTH_ISSUER is set", async () => {
    process.env["LOCKSMITH_OAUTH_ISSUER"] = "https://gw.example/v1/oauth/";
    try {
      const h = request((await app()).getHttpServer());
      const m = (await h.get("/v1/oauth/.well-known/oauth-authorization-server").expect(200)).body;
      expect(m).toMatchObject({
        issuer: "https://gw.example/v1/oauth",
        authorization_endpoint: `${CONSOLE}/connect`,
        token_endpoint: "https://gw.example/v1/oauth/token",
      });
    } finally {
      delete process.env["LOCKSMITH_OAUTH_ISSUER"];
    }
  });

  it("connects a client: one agent named after it, the person's secrets granted, tokens for a code", async () => {
    const h = request((await app()).getHttpServer());
    const o = await org(h, "connect-1");
    const clientId = await registerClient(h);
    const a = await authorize(h, o.id, clientId);
    expect(a.back.origin + a.back.pathname).toBe(REDIRECT);
    expect(a.back.searchParams.get("state")).toBe("st-1");
    expect(a.back.searchParams.get("iss")).toBe(ISS);
    expect(a.body.agent.name).toBe("Claude Code");
    expect(a.body.granted).toBe(3); // the open build: every member is admin of every project

    const grants = await admin.query("SELECT secret_id FROM agent_grants WHERE agent_id = $1", [a.body.agent.id]);
    expect(grants.rows.map((r) => r.secret_id).sort()).toEqual([o.aDevKey, o.aProdKey, o.bKey].sort());

    const tok = await h
      .post("/v1/oauth/token")
      .type("form")
      .send({
        grant_type: "authorization_code",
        code: a.code,
        code_verifier: a.verifier,
        redirect_uri: REDIRECT,
        client_id: clientId,
      })
      .expect(200);
    expect(tok.headers["cache-control"]).toBe("no-store");
    expect(tok.body).toMatchObject({ token_type: "Bearer", expires_in: 900 });
    expect(tok.body.access_token).toMatch(new RegExp(`^jwt\\.${o.id}\\.${a.body.agent.id}\\.`));
    expect(tok.body.refresh_token).toMatch(/^lse_/);
    expect(events.map((e) => e.kind)).toContain("agent.rotated");

    // The code is good once.
    const again = await h
      .post("/v1/oauth/token")
      .type("form")
      .send({ grant_type: "authorization_code", code: a.code, code_verifier: a.verifier, redirect_uri: REDIRECT })
      .expect(400);
    expect(again.body).toEqual({ error: "invalid_grant", error_description: "the code is not valid" });

    // Refresh: a new access token, the same refresh token.
    const r = await h
      .post("/v1/oauth/token")
      .type("form")
      .send({ grant_type: "refresh_token", refresh_token: tok.body.refresh_token })
      .expect(200);
    expect(r.body.access_token).not.toBe(tok.body.access_token);
    expect(r.body.refresh_token).toBe(tok.body.refresh_token);

    // Deleting the agent ends the connection.
    await h.delete(`/v1/agents/${a.body.agent.id}`).set(DEV_ORG, o.id).expect(204);
    await h
      .post("/v1/oauth/token")
      .type("form")
      .send({ grant_type: "refresh_token", refresh_token: tok.body.refresh_token })
      .expect(400);
  });

  it("refuses a wrong verifier, redirect or client, and an unknown grant type", async () => {
    const h = request((await app()).getHttpServer());
    const o = await org(h, "connect-2");
    const clientId = await registerClient(h);
    const a = await authorize(h, o.id, clientId);
    const send = (body: object) => h.post("/v1/oauth/token").type("form").send(body);
    const base = { grant_type: "authorization_code", code: a.code, code_verifier: a.verifier, redirect_uri: REDIRECT };
    expect((await send({ ...base, code_verifier: pkce().verifier }).expect(400)).body.error).toBe("invalid_grant");
    expect((await send({ ...base, redirect_uri: "http://localhost:1/callback" }).expect(400)).body.error).toBe(
      "invalid_grant",
    );
    expect((await send({ ...base, client_id: await registerClient(h, "Other") }).expect(400)).body.error).toBe(
      "invalid_grant",
    );
    expect((await send({ ...base, code: "lsac_garbage" }).expect(400)).body.error).toBe("invalid_grant");
    expect((await send({ grant_type: "password" }).expect(400)).body.error).toBe("unsupported_grant_type");
    expect((await send({ grant_type: "refresh_token", refresh_token: "lse_nope" }).expect(400)).body.error).toBe(
      "invalid_grant",
    );
    // The refused attempts did not spend the code: its holder still exchanges it.
    await send(base).expect(200);
  });

  it("refuses an authorize for an unregistered redirect or without S256", async () => {
    const h = request((await app()).getHttpServer());
    const o = await org(h, "connect-3");
    const clientId = await registerClient(h);
    const p = pkce();
    const post = (body: object) => h.post("/v1/oauth/authorize").set(DEV_ORG, o.id).send(body);
    await post({ client_id: clientId, redirect_uri: "https://evil.example/cb", code_challenge: p.challenge }).expect(
      400,
    );
    await post({ client_id: "nope", redirect_uri: REDIRECT, code_challenge: p.challenge }).expect(400);
    await post({
      client_id: clientId,
      redirect_uri: REDIRECT,
      code_challenge: p.challenge,
      code_challenge_method: "plain",
    }).expect(400);
    await h
      .post("/v1/oauth/authorize")
      .send({ client_id: clientId, redirect_uri: REDIRECT, code_challenge: p.challenge })
      .expect(401);
    expect(
      (await admin.query("SELECT count(*)::int AS n FROM agent_oauth_codes WHERE org_id = $1", [o.id])).rows[0].n,
    ).toBe(0);
  });

  it("grants only what the person may use: developer or admin projects, never viewer ones", async () => {
    let projects = new Map<string, "admin" | "developer" | "viewer">();
    const h = request((await app({ scope: async () => ({ everywhere: undefined, projects }) })).getHttpServer());
    const o = await org(h, "connect-4");
    projects = new Map([
      [o.a, "developer"],
      [o.b, "viewer"],
    ]);
    const clientId = await registerClient(h);
    const a = await authorize(h, o.id, clientId);
    expect(a.body.granted).toBe(2);
    const grants = await admin.query("SELECT secret_id FROM agent_grants WHERE agent_id = $1", [a.body.agent.id]);
    expect(grants.rows.map((r) => r.secret_id).sort()).toEqual([o.aDevKey, o.aProdKey].sort());

    // Narrowing to chosen secrets works inside that reach, and a secret outside it is refused.
    const narrow = await authorize(h, o.id, clientId, { secret_ids: [o.aDevKey] });
    expect(narrow.body.granted).toBe(1);
    expect(narrow.body.agent.name).toBe("Claude Code 2");
    const p = pkce();
    await h
      .post("/v1/oauth/authorize")
      .set(DEV_ORG, o.id)
      .send({ client_id: clientId, redirect_uri: REDIRECT, code_challenge: p.challenge, secret_ids: [o.bKey] })
      .expect(404);
  });
});
