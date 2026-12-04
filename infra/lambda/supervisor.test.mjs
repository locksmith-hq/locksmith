// `node --test infra/lambda/*.test.mjs` (no dependencies). Values below are fixtures, never real credentials.
import assert from "node:assert/strict";
import { createHash, createHmac, pbkdf2Sync } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  REQUIRED,
  childEnvs,
  forwardHeaders,
  nestMatchers,
  ownerOf,
  roleStatements,
  scramVerifier,
  sigv4,
} from "./supervisor.mjs";

test("routes follow apps/api/route-table.json", () => {
  const table = JSON.parse(readFileSync(new URL("../../apps/api/route-table.json", import.meta.url), "utf8"));
  const m = nestMatchers(table);
  for (const r of table.routes) {
    const concrete = r.path.replace(/\{[^}]+\}/g, "x1");
    // A path some method gives to nest goes to nest (the path alone picks the server, as in the dev server).
    const nestOwnsPath = table.routes.some((o) => o.path === r.path && o.owner === "nest");
    assert.equal(ownerOf(m, `${concrete}?a=b`), nestOwnsPath ? "nest" : "rust", r.path);
  }
  assert.equal(ownerOf(m, "/v1/unknown/thing"), "rust");
});

test("a path parameter matches one segment only", () => {
  const m = nestMatchers({ routes: [{ path: "/v1/orgs/{org}/projects", owner: "nest" }] });
  assert.equal(ownerOf(m, "/v1/orgs/acme/projects"), "nest");
  assert.equal(ownerOf(m, "/v1/orgs/a/b/projects"), "rust");
  assert.equal(ownerOf(m, "/v1/orgs/acme/projects/extra"), "rust");
});

test("sigv4 matches AWS's documented example", () => {
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html (IAM ListUsers example).
  const h = sigv4({
    method: "GET",
    path: "/",
    query: "Action=ListUsers&Version=2010-05-08",
    headers: { host: "iam.amazonaws.com", "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    body: "",
    region: "us-east-1",
    service: "iam",
    credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" },
    now: new Date("2015-08-30T12:36:00Z"),
  });
  assert.equal(
    h.authorization,
    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
  );
  assert.equal(h["x-amz-date"], "20150830T123600Z");
});

test("sigv4 signs the session token", () => {
  const h = sigv4({
    method: "POST",
    path: "/",
    headers: { host: "ssm.us-east-1.api.aws" },
    body: "{}",
    region: "us-east-1",
    service: "ssm",
    credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "fixture", sessionToken: "fixture-token" },
  });
  assert.match(h.authorization, /SignedHeaders=host;x-amz-date;x-amz-security-token,/);
  assert.equal(h["x-amz-security-token"], "fixture-token");
});

test("scram verifier is what PostgreSQL computes", () => {
  const salt = Buffer.alloc(16, 7);
  const v = scramVerifier("fixture-password", salt);
  const [head, keys] = v.split("$").slice(1);
  assert.equal(head, `4096:${salt.toString("base64")}`);
  const salted = pbkdf2Sync("fixture-password", salt, 4096, 32, "sha256");
  const stored = createHash("sha256")
    .update(createHmac("sha256", salted).update("Client Key").digest())
    .digest("base64");
  const server = createHmac("sha256", salted).update("Server Key").digest("base64");
  assert.equal(keys, `${stored}:${server}`);
  assert.ok(!v.includes("fixture-password"));
});

test("role statements carry no plaintext password and close idle sessions", () => {
  const sql = roleStatements({
    ownerPassword: "owner-fixture",
    appPassword: "app-fixture",
    migrator: "locksmith_admin",
  }).join("\n");
  assert.ok(!sql.includes("owner-fixture") && !sql.includes("app-fixture"));
  assert.match(sql, /ALTER ROLE locksmith_app SET idle_session_timeout = '60s'/);
  assert.match(sql, /GRANT locksmith_owner TO locksmith_admin/);
  assert.throws(() => roleStatements({ ownerPassword: "a", appPassword: "b", migrator: "x; DROP" }));
});

test("each server gets only what it reads", () => {
  const p = Object.fromEntries(REQUIRED.map((k) => [k, `${k}-fixture`]));
  const e = childEnvs(p, {
    PATH: "/bin",
    DB_HOST: "db.internal",
    LOCKSMITH_OIDC_ISSUER: "https://issuer",
    LOCKSMITH_OIDC_AUDIENCE: "aud",
  });
  assert.equal(e.core.LOCKSMITH_CORE_BIND, "127.0.0.1:8090");
  assert.equal(e.core.DATABASE_OWNER_URL, undefined);
  assert.equal(e.nest.DATABASE_OWNER_URL, undefined);
  assert.equal(
    e.rust.DATABASE_OWNER_URL,
    "postgres://locksmith_admin:db-master-password-fixture@db.internal:5432/locksmith?sslmode=verify-full&sslrootcert=/etc/ssl/certs/rds-global-bundle.pem",
  );
  assert.equal(e.nest.LOCKSMITH_CORE_URL, "http://127.0.0.1:8090");
  // No mail queue: the API holds no AWS credentials.
  assert.equal(e.nest.AWS_ACCESS_KEY_ID, undefined);
  assert.equal(e.nest.LOCKSMITH_MAIL_QUEUE_URL, undefined);
  assert.match(e.nest.JOBS_DATABASE_URL, /^postgres:\/\/locksmith_owner:db-owner-password-fixture@/);
  assert.match(
    e.rust.DATABASE_URL,
    /^postgres:\/\/locksmith_app:db-app-password-fixture@db\.internal:5432\/locksmith\?sslmode=verify-full&sslrootcert=\/etc\/ssl\/certs\/rds-global-bundle\.pem$/,
  );
  for (const env of Object.values(e)) assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined);
  assert.equal(e.nest.LOCKSMITH_DEV_AUTH, undefined);
  assert.equal(e.rust.LOCKSMITH_OIDC_AUDIENCE, "aud");
  // The seal-signing key is optional, and only the core gets it.
  assert.ok(!("LOCKSMITH_CORE_SEAL_SIGNING_KEY" in e.core));
  const sealed = childEnvs({ ...p, "seal-signing-key": "seal-fixture" }, { DB_HOST: "db" });
  assert.equal(sealed.core.LOCKSMITH_CORE_SEAL_SIGNING_KEY, "seal-fixture");
  for (const env of [sealed.rust, sealed.nest]) assert.ok(!JSON.stringify(env).includes("seal-fixture"));
});

test("with a KMS key, only the two Rust servers get it and the role's credentials", () => {
  const p = Object.fromEntries(REQUIRED.map((k) => [k, "fixture"]));
  const e = childEnvs(p, {
    DB_HOST: "db",
    LOCKSMITH_AWS_KMS_KEY_ARN: "arn:kms",
    AWS_REGION: "us-east-1",
    AWS_ACCESS_KEY_ID: "AKIDFIXTURE",
    AWS_SECRET_ACCESS_KEY: "secret-fixture",
    AWS_SESSION_TOKEN: "session-fixture",
  });
  assert.equal(e.core.LOCKSMITH_CORE_AWS_KMS_KEY_ARN, "arn:kms");
  assert.equal(e.rust.LOCKSMITH_AWS_KMS_KEY_ARN, "arn:kms");
  for (const s of [e.core, e.rust]) {
    assert.equal(s.AWS_REGION, "us-east-1");
    assert.equal(s.AWS_SECRET_ACCESS_KEY, "secret-fixture");
    assert.equal(s.AWS_SESSION_TOKEN, "session-fixture");
  }
  assert.equal(e.nest.AWS_SECRET_ACCESS_KEY, undefined);
  assert.equal(e.nest.LOCKSMITH_AWS_KMS_KEY_ARN, undefined);
});

test("the audience and JWKS URL may come from parameters", () => {
  const p = {
    ...Object.fromEntries(REQUIRED.map((k) => [k, "fixture"])),
    "oidc-audience": "client",
    "oidc-jwks-url": "https://cdn/jwks.json",
  };
  const e = childEnvs(p, { DB_HOST: "db", LOCKSMITH_OIDC_ISSUER: "https://issuer" });
  for (const s of [e.rust, e.nest]) {
    assert.equal(s.LOCKSMITH_OIDC_AUDIENCE, "client");
    assert.equal(s.LOCKSMITH_OIDC_JWKS_URL, "https://cdn/jwks.json");
  }
});

test("the bearer token comes back from its own header; CloudFront's signature is dropped", () => {
  assert.deepEqual(
    forwardHeaders({ authorization: "AWS4-HMAC-SHA256 fixture", "x-locksmith-authorization": "Bearer t", accept: "a" }),
    {
      authorization: "Bearer t",
      accept: "a",
    },
  );
  assert.deepEqual(forwardHeaders({ authorization: "AWS4-HMAC-SHA256 fixture" }), {});
});

test("the API gets the mail queue and the credentials to reach it only when one is set", () => {
  const e = childEnvs(
    { "db-app-password": "a", "db-owner-password": "o", "db-master-password": "m" },
    {
      DB_HOST: "db.internal",
      AWS_REGION: "us-east-1",
      AWS_ACCESS_KEY_ID: "AKIDFIXTURE",
      AWS_SECRET_ACCESS_KEY: "secret-fixture",
      LOCKSMITH_MAIL_QUEUE_URL: "https://sqs.us-east-1.amazonaws.com/1/mail",
      LOCKSMITH_CONSOLE_URL: "https://console.example.test",
    },
  );
  assert.equal(e.nest.LOCKSMITH_MAIL_QUEUE_URL, "https://sqs.us-east-1.amazonaws.com/1/mail");
  assert.equal(e.nest.AWS_ACCESS_KEY_ID, "AKIDFIXTURE");
  assert.equal(e.nest.LOCKSMITH_CONSOLE_URL, "https://console.example.test");
  assert.equal(e.rust.LOCKSMITH_MAIL_QUEUE_URL, undefined);
  // The console's address may come from a plain parameter instead.
  const p = childEnvs({ "console-url": "https://d1.cloudfront.net" }, { DB_HOST: "db.internal" });
  assert.equal(p.nest.LOCKSMITH_CONSOLE_URL, "https://d1.cloudfront.net");
  assert.equal(p.nest.LOCKSMITH_OAUTH_ISSUER, undefined);
  // The agent sign-in's issuer, when the gateway fronts it, comes from a parameter too.
  const o = childEnvs({ "oauth-issuer": "https://gw.example/v1/oauth" }, { DB_HOST: "db.internal" });
  assert.equal(o.nest.LOCKSMITH_OAUTH_ISSUER, "https://gw.example/v1/oauth");
  assert.equal(o.rust.LOCKSMITH_OAUTH_ISSUER, undefined);
});
