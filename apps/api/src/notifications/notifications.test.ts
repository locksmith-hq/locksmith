import "reflect-metadata";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Global, Module, type INestApplication } from "@nestjs/common";
import { ConfigModule } from "@nestjs/config";
import { APP_FILTER } from "@nestjs/core";
import { Test } from "@nestjs/testing";
import pg from "pg";
import request from "supertest";
import { GenericContainer, Wait, type StartedTestContainer } from "testcontainers";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AUDIT_SINK, type AdminAuditEvent } from "../audit/audit-sink.js";
import { HUMAN_AUTH } from "../auth/auth.guard.js";
import type { HumanIdentity } from "../auth/human-auth.js";
import { createKysely, KYSELY, type Database } from "../db/db.module.js";
import { OrgsModule } from "../orgs/orgs.module.js";
import { ProblemFilter } from "../platform/problem.js";
import { TenantModule } from "../tenant/tenant.module.js";
import { MAX_ATTEMPTS } from "./email-delivery.js";
import { MAILER, MailError, type Mailer, type OutboundMail } from "./mailer.js";
import { NotificationsModule } from "./notifications.module.js";

// N1 groups 3 to 5 against a real Postgres as the app role (row-level security applies): fan-out from committed
// ledger rows, the inbox, rules and channels, and email delivery through a stand-in mailer. The SMTP and queue
// mailers themselves are in mailer.test.ts.
const DIR = new URL("../../../../services/control-plane/migrations/", import.meta.url);
const CANARY = "canary-9f2c-not-a-secret-but-must-not-leak";

let container: StartedTestContainer;
let db: Database;
let admin: pg.Client;

const sink = {
  events: [] as AdminAuditEvent[],
  append: async () => {},
  async appendAdmin(e: AdminAuditEvent) {
    this.events.push(e);
  },
};

/** A mailer that keeps what it was given, and can be told to fail. */
const mailer: Mailer & { sent: OutboundMail[]; fail: MailError | null } = {
  kind: "test",
  sent: [],
  fail: null,
  async send(m: OutboundMail) {
    if (this.fail) throw this.fail;
    this.sent.push(m);
  },
};

@Global()
@Module({
  providers: [
    { provide: KYSELY, useFactory: () => db },
    { provide: AUDIT_SINK, useValue: sink },
  ],
  exports: [KYSELY, AUDIT_SINK],
})
class TestDbModule {}

const fakeAuth = {
  verify: async (token: string): Promise<HumanIdentity> => ({
    issuer: "https://id.example.test/realms/acme",
    subject: token,
    email: `${token}@acme.test`,
    emailVerified: true,
  }),
};

async function build(withMailer: boolean): Promise<INestApplication> {
  process.env["LOCKSMITH_DEV_AUTH"] = "1";
  process.env["LOCKSMITH_CONSOLE_URL"] = "https://console.example.test";
  @Module({
    imports: [
      ConfigModule.forRoot({ isGlobal: true, ignoreEnvFile: true }),
      TestDbModule,
      TenantModule,
      OrgsModule,
      NotificationsModule,
    ],
    providers: [{ provide: APP_FILTER, useClass: ProblemFilter }],
  })
  class M {}
  const mod = await Test.createTestingModule({ imports: [M] })
    .overrideProvider(HUMAN_AUTH)
    .useValue(fakeAuth)
    .overrideProvider(MAILER)
    .useValue(withMailer ? mailer : null)
    .compile();
  const a = mod.createNestApplication({ logger: false });
  await a.init();
  return a;
}

let app: INestApplication;
let quiet: INestApplication;
type Person = { id: string; org: string };
let bob: Person, alice: Person, carol: Person;

const call = (a: INestApplication, verb: "get" | "post" | "put", path: string, who: string, org?: string) => {
  const r = request(a.getHttpServer())[verb](path).set("authorization", `Bearer ${who}`);
  return org ? r.set("x-locksmith-org", org) : r;
};
const one = async (text: string, values: unknown[] = []) => (await admin.query(text, values)).rows[0];

/** Appends a ledger row the way the core would (the chain hashes are not checked here). */
async function ledger(org: string, kind: string, actor: string, target: string | null, attrs: object = {}) {
  const head = await one("select coalesce(max(seq), 0) + 1 as seq from audit_events where org_id = $1", [org]);
  await admin.query(
    `insert into audit_events (org_id, seq, id, at, kind, actor, target, outcome, attrs, prev_hash, hash)
     values ($1, $2, uuidv7(), now(), $3, $4, $5, 'ok', $6, $7, $7)`,
    [org, head.seq, kind, actor, target, JSON.stringify(attrs), Buffer.alloc(32)],
  );
}
const inbox = async (who: string, org?: string) =>
  (await call(app, "get", "/v1/notifications", who, org).expect(200)).body as {
    items: { id: string; kind: string; title: string; body: string; level: string; payload: Record<string, unknown> }[];
    unread_count: number;
  };
const deliveries = (org: string, channel = "email") =>
  admin
    .query(
      "select state, attempts, last_error_code from notification_deliveries where org_id = $1 and channel = $2 order by created_at",
      [org, channel],
    )
    .then((r) => r.rows);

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
  db = createKysely(`postgres://locksmith_app:locksmith-app-dev-only@${hostPort}/postgres`, 6);
  app = await build(true);
  quiet = await build(false);
  // First sign-ins create each person with a personal org they own.
  for (const who of ["bob", "alice", "carol"]) await call(app, "get", "/v1/orgs/current", who).expect(200);
  const user = (s: string) => one("select id, personal_org_id as org from users where subject = $1", [s]);
  [bob, alice, carol] = [await user("bob"), await user("alice"), await user("carol")];
  // Carol is a plain member of Bob's org.
  await admin.query("insert into memberships (org_id, user_id, role) values ($1, $2, 'member')", [bob.org, carol.id]);
}, 180_000);

afterAll(async () => {
  await app?.close();
  await quiet?.close();
  await db?.destroy();
  await admin?.end();
  await container?.stop();
});

beforeEach(async () => {
  sink.events.length = 0;
  mailer.sent.length = 0;
  mailer.fail = null;
  // Each test starts with every earlier email settled, so it sees only its own.
  await admin.query("update notification_deliveries set state = 'sent' where state = 'pending'");
  await admin.query("update notification_deliveries set sent_at = now() - interval '1 hour' where sent_at is not null");
});

describe("fan-out and inbox", () => {
  it("a pause reaches the owners' inbox and email, with the same words, and nobody else", async () => {
    await ledger(bob.org, "agents.paused", `user:${bob.id}`, `org:${bob.org}`, { note: { text: CANARY } });
    const page = await inbox("bob");
    const item = page.items.find((i) => i.kind === "agents.paused")!;
    expect(item.title).toBe("All agents are paused");
    expect(item.body).toContain("bob@acme.test paused every agent");
    expect(item.level).toBe("urgent");
    expect(item.payload["link"]).toBe("/access/agents");
    expect(page.unread_count).toBeGreaterThanOrEqual(1);

    // The member sees nothing; the email went to the owner only, once.
    expect((await inbox("carol", bob.org)).items.some((i) => i.kind === "agents.paused")).toBe(false);
    expect(mailer.sent.map((m) => m.to)).toEqual(["bob@acme.test"]);
    const mail = mailer.sent[0]!;
    expect(mail.subject).toBe("Action needed: All agents are paused");
    expect(mail.html).toContain("All agents are paused");
    expect(mail.text).toContain("https://console.example.test/#/access/agents");
    expect((await deliveries(bob.org)).at(-1)).toMatchObject({ state: "sent", attempts: 1 });

    // Nothing outside the allow-list reached the inbox, the email or the stored row.
    const stored = await one(
      "select payload::text as p from notifications where org_id = $1 order by created_at desc",
      [bob.org],
    );
    for (const text of [JSON.stringify(page), mail.html, mail.text, stored.p]) expect(text).not.toContain(CANARY);
  });

  it("ignores kinds that are not notifiable and never writes an item twice", async () => {
    const before = (await inbox("bob")).items.length;
    await ledger(bob.org, "secret.read", `user:${bob.id}`, null);
    await ledger(bob.org, "agents.resumed", `user:${bob.id}`, `org:${bob.org}`);
    const once = await inbox("bob");
    const twice = await inbox("bob");
    expect(once.items.length).toBe(before + 1);
    expect(twice.items.length).toBe(before + 1);
    expect(once.items[0]!.kind).toBe("agents.resumed");
    // A resume is inbox only by default.
    expect(mailer.sent).toEqual([]);
  });

  it("names the agent of a one-session revoke and counts a revoke-all", async () => {
    const agent = (
      await one(
        "insert into agents (org_id, name, enrollment_hash) values ($1, 'claude-laptop', '$argon2id$stub') returning id",
        [bob.org],
      )
    ).id;
    await ledger(bob.org, "session.revoked", `user:${bob.id}`, `agent:${agent}`, { session_id: { id: agent } });
    await ledger(bob.org, "session.revoked", `user:${bob.id}`, `org:${bob.org}`, { sessions_revoked: { int: 3 } });
    const [all, single] = (await inbox("bob")).items;
    expect(single!.title).toBe("A session of claude-laptop was revoked");
    expect(all!.title).toBe("Every live agent session was revoked");
    expect(all!.body).toContain("ended 3 live sessions");
  });

  it("keeps each org's items to itself", async () => {
    await ledger(alice.org, "agents.paused", `user:${alice.id}`, `org:${alice.org}`);
    const mine = await inbox("alice");
    expect(mine.items.length).toBe(1);
    expect((await inbox("bob")).items.every((i) => !mine.items.some((m) => m.id === i.id))).toBe(true);
    // Bob cannot mark Alice's item read: it does not exist for him.
    await call(app, "post", `/v1/notifications/${mine.items[0]!.id}/read`, "bob").expect(404);
  });

  it("marks one or all read, for the caller only", async () => {
    await ledger(bob.org, "agents.resumed", `user:${bob.id}`, `org:${bob.org}`);
    const page = await inbox("bob");
    await call(app, "post", `/v1/notifications/${page.items[0]!.id}/read`, "bob").expect(204);
    expect((await inbox("bob")).unread_count).toBe(page.unread_count - 1);
    await call(app, "post", "/v1/notifications/read-all", "bob").expect(204);
    expect((await inbox("bob")).unread_count).toBe(0);
    const unread = await call(app, "get", "/v1/notifications?unread=true", "bob").expect(200);
    expect(unread.body.items).toEqual([]);
    await call(app, "get", "/v1/notifications?unread=maybe", "bob").expect(400);
  });
});

describe("rules and channels", () => {
  it("only owners and admins read or change them", async () => {
    await call(app, "get", "/v1/notification-rules", "carol", bob.org).expect(403);
    await call(app, "put", "/v1/notification-channels", "carol", bob.org)
      .send({ email: { enabled: false } })
      .expect(403);
    const rules = (await call(app, "get", "/v1/notification-rules", "bob").expect(200)).body.rules as {
      kind: string;
      channel: string;
      enabled: boolean;
    }[];
    expect(rules).toContainEqual({ kind: "agents.paused", channel: "email", enabled: true });
    expect(rules).toContainEqual({ kind: "agents.resumed", channel: "email", enabled: false });
  });

  it("a rule switched off stops that email, and records one ledger event", async () => {
    await call(app, "put", "/v1/notification-rules", "bob")
      .send({ rules: [{ kind: "agents.paused", channel: "email", enabled: false }] })
      .expect(200);
    expect(sink.events.map((e) => e.kind)).toEqual(["notification.rules_changed"]);
    // The same state again records nothing.
    await call(app, "put", "/v1/notification-rules", "bob")
      .send({ rules: [{ kind: "agents.paused", channel: "email", enabled: false }] })
      .expect(200);
    expect(sink.events.length).toBe(1);
    await ledger(bob.org, "agents.paused", `user:${bob.id}`, `org:${bob.org}`);
    expect((await inbox("bob")).items[0]!.kind).toBe("agents.paused");
    expect(mailer.sent).toEqual([]);
    await call(app, "put", "/v1/notification-rules", "bob")
      .send({ rules: [{ kind: "agents.paused", channel: "slack", enabled: true }] })
      .expect(422);
  });

  it("email off and on for the whole org, and a test email", async () => {
    const off = await call(app, "put", "/v1/notification-channels", "bob")
      .send({ email: { enabled: false } })
      .expect(200);
    expect(off.body.email).toMatchObject({ available: true, enabled: false });
    const on = await call(app, "put", "/v1/notification-channels", "bob")
      .send({ email: { enabled: true } })
      .expect(200);
    expect(on.body.email.enabled).toBe(true);
    expect(on.body.slack).toEqual({ configured: false });
    const test = await call(app, "post", "/v1/notification-channels/test", "bob").expect(200);
    expect(test.body).toEqual({ state: "queued" });
    await inbox("bob");
    expect(mailer.sent.at(-1)).toMatchObject({ to: "bob@acme.test", subject: "Email alerts work" });
  });

  it("without a mail transport there is no email channel and no email row", async () => {
    const channels = await call(quiet, "get", "/v1/notification-channels", "alice").expect(200);
    expect(channels.body.email.available).toBe(false);
    expect((await call(quiet, "post", "/v1/notification-channels/test", "alice").expect(200)).body.state).toBe(
      "unavailable",
    );
    const before = (await deliveries(alice.org)).length;
    await ledger(alice.org, "agents.paused", `user:${alice.id}`, `org:${alice.org}`);
    await call(quiet, "get", "/v1/notifications", "alice").expect(200);
    expect((await deliveries(alice.org)).length).toBe(before);
  });
});

describe("email delivery", () => {
  it("retries with backoff, then fails once with a fixed slug and one ledger event", async () => {
    mailer.fail = new MailError("email.unreachable", false);
    await ledger(alice.org, "agents.paused", `user:${alice.id}`, `org:${alice.org}`);
    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      await inbox("alice");
      // Not due again until the backoff passes.
      await admin.query(
        "update notification_deliveries set next_attempt_at = now() where org_id = $1 and state = 'pending'",
        [alice.org],
      );
    }
    const last = (await deliveries(alice.org)).at(-1);
    expect(last).toEqual({ state: "failed", attempts: MAX_ATTEMPTS, last_error_code: "email.unreachable" });
    expect(sink.events.filter((e) => e.kind === "notification.delivery_failed")).toHaveLength(1);
    expect(sink.events[0]!.attrs).toEqual({ channel: "email", reason: "unreachable" });
    // Nothing more is tried, and the owner sees the failure.
    await inbox("alice");
    expect(sink.events).toHaveLength(1);
    expect((await call(app, "get", "/v1/notification-channels", "alice").expect(200)).body.email.delivery_failed).toBe(
      true,
    );
  });

  it("a refusal that cannot change fails at once", async () => {
    mailer.fail = new MailError("email.rejected", true);
    await ledger(alice.org, "agents.paused", `user:${alice.id}`, `org:${alice.org}`);
    await inbox("alice");
    expect((await deliveries(alice.org)).at(-1)).toEqual({
      state: "failed",
      attempts: 1,
      last_error_code: "email.rejected",
    });
  });
});
