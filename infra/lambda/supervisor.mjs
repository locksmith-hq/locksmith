// Runs the API servers in one AWS Lambda container (the dev console's backend), behind the Lambda Web Adapter.
//
// One process starts three servers on loopback and puts one HTTP port in front of them:
//   locksmith-core  (Rust core, 127.0.0.1:8090)    reached only by the NestJS API, never routed from outside
//   locksmith-api   (Rust control plane, :8080)    every /v1 route apps/api/route-table.json gives to "rust"
//   NestJS API      (apps/api, :3000)              every route the table gives to "nest"
// The router (:8000) picks the server by path alone, the same rule the console's dev server uses
// (apps/web/vite.config.ts). The Lambda Web Adapter forwards each invocation to :8000 and the process is frozen
// between requests, so nothing runs while nobody uses the console.
//
// Secrets come from SSM Parameter Store (SecureString) under CONSOLE_PARAM_PREFIX at start, never from the image
// or the function's configuration, and are handed to the children in their environment only. The function runs in
// the VPC (for Aurora) with no NAT and no interface endpoints, so it calls SSM's dual-stack endpoint over IPv6.
// No value is printed: log lines name parameters and roles, never what they hold.
//
// Every database connection uses TLS with the RDS CA bundle shipped in the image (sslmode=verify-full).
//
// Before the servers start, the database roles get their real passwords (as SCRAM verifiers, so no plaintext
// password reaches the server's logs), so migration 0001 never creates them with the local dev-only passwords.

import { spawn } from "node:child_process";
import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

// ---- Routing ---------------------------------------------------------------------------------------------------

const ports = { router: 8000, rust: 8080, nest: 3000, core: 8090 };

/** Path patterns owned by NestJS, from the route table. `{param}` matches one path segment. */
export function nestMatchers(table) {
  const paths = [...new Set(table.routes.filter((r) => r.owner === "nest").map((r) => r.path))];
  return paths.map(
    (p) => new RegExp(`^${p.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\\?\{[^}]+\\?\}/g, "[^/?]+")}$`),
  );
}

/** Which server answers this request path: "nest" or "rust". Query strings are ignored. */
export function ownerOf(matchers, url) {
  const path = url.split("?")[0];
  return matchers.some((m) => m.test(path)) ? "nest" : "rust";
}

/**
 * Headers for the server behind the router. CloudFront's origin access control signs every request to the function
 * URL and so owns the Authorization header; the console sends the person's bearer token in X-Locksmith-Authorization
 * instead (apps/web/src/console/signed-origin.ts), and it goes back into Authorization here. CloudFront's own
 * signature is never passed on.
 */
export function forwardHeaders(incoming) {
  const out = { ...incoming };
  delete out.authorization;
  const token = out["x-locksmith-authorization"];
  delete out["x-locksmith-authorization"];
  if (typeof token === "string" && token) out.authorization = token;
  return out;
}

// ---- SigV4 (one signed POST to SSM) ------------------------------------------------------------------------------

const sha256hex = (data) => createHash("sha256").update(data).digest("hex");
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();

/**
 * Sign a request with AWS Signature Version 4 and return the headers to send. `headers` must hold `host`; every
 * header passed is signed. `query` is an already-canonical query string ("" for none).
 */
export function sigv4({ method, path, query = "", headers, body, region, service, credentials, now = new Date() }) {
  const amzDate = now
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}/, "");
  const date = amzDate.slice(0, 8);
  const all = { ...headers, "x-amz-date": amzDate };
  if (credentials.sessionToken) all["x-amz-security-token"] = credentials.sessionToken;
  const names = Object.keys(all)
    .map((k) => k.toLowerCase())
    .sort();
  const lower = Object.fromEntries(Object.entries(all).map(([k, v]) => [k.toLowerCase(), String(v).trim()]));
  const signedHeaders = names.join(";");
  const canonical = [
    method,
    path,
    query,
    ...names.map((n) => `${n}:${lower[n]}`),
    "",
    signedHeaders,
    sha256hex(body),
  ].join("\n");
  const scope = `${date}/${region}/${service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256hex(canonical)].join("\n");
  let key = hmac(`AWS4${credentials.secretAccessKey}`, date);
  for (const part of [region, service, "aws4_request"]) key = hmac(key, part);
  const signature = createHmac("sha256", key).update(toSign).digest("hex");
  return {
    ...all,
    authorization: `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

/** Every parameter under `prefix`, decrypted: a map from the last path segment to its value. */
async function readParameters(prefix, region, env = process.env) {
  const credentials = {
    accessKeyId: env.AWS_ACCESS_KEY_ID,
    secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
    sessionToken: env.AWS_SESSION_TOKEN,
  };
  if (!credentials.accessKeyId || !credentials.secretAccessKey)
    throw new Error("no AWS credentials in the environment");
  // Dual-stack: reachable over IPv6 with no NAT. CONSOLE_SSM_ENDPOINT points a local smoke run at a stand-in.
  const endpoint = new URL(env.CONSOLE_SSM_ENDPOINT ?? `https://ssm.${region}.api.aws/`);
  const host = endpoint.host;
  const out = {};
  let nextToken;
  do {
    const body = JSON.stringify({
      Path: prefix,
      Recursive: false,
      WithDecryption: true,
      ...(nextToken ? { NextToken: nextToken } : {}),
    });
    const headers = sigv4({
      method: "POST",
      path: "/",
      headers: { host, "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParametersByPath" },
      body,
      region,
      service: "ssm",
      credentials,
    });
    const res = await fetch(endpoint, { method: "POST", headers, body, signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`SSM GetParametersByPath answered HTTP ${res.status}`);
    const page = await res.json();
    for (const p of page.Parameters ?? []) out[p.Name.slice(p.Name.lastIndexOf("/") + 1)] = p.Value;
    nextToken = page.NextToken;
  } while (nextToken);
  return out;
}

// ---- Database roles ------------------------------------------------------------------------------------------------

/** A PostgreSQL SCRAM-SHA-256 verifier for `password`, so the server stores and logs no plaintext. */
export function scramVerifier(password, salt = randomBytes(16), iterations = 4096) {
  const salted = pbkdf2Sync(password.normalize("NFKC"), salt, iterations, 32, "sha256");
  const storedKey = createHash("sha256").update(hmac(salted, "Client Key")).digest("base64");
  const serverKey = hmac(salted, "Server Key").toString("base64");
  return `SCRAM-SHA-256$${iterations}:${salt.toString("base64")}$${storedKey}:${serverKey}`;
}

const ident = (s) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error("bad role name");
  return s;
};
const literal = (s) => `'${s.replace(/'/g, "''")}'`;

/**
 * Make sure the roles migration 0001 expects exist with real passwords, before the control plane migrates, and
 * that the migrating login may SET ROLE to the owner. The app and owner roles close idle sessions after a minute,
 * so a frozen Lambda's open connection never keeps Aurora from pausing.
 */
export function roleStatements({ ownerPassword, appPassword, migrator }) {
  const roles = [
    ["locksmith_owner", ownerPassword],
    ["locksmith_app", appPassword],
    // Nobody here uses the audit verifier's login; a random password keeps 0008's dev-only one out.
    ["audit_verifier", randomBytes(32).toString("base64")],
  ];
  const out = [];
  for (const [role, pw] of roles) {
    const v = literal(scramVerifier(pw));
    out.push(
      `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${ident(role)}') THEN ` +
        `CREATE ROLE ${ident(role)} LOGIN PASSWORD ${v} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE; ` +
        `ELSE ALTER ROLE ${ident(role)} PASSWORD ${v}; END IF; END $$`,
    );
  }
  out.push(`ALTER ROLE locksmith_app SET idle_session_timeout = '60s'`);
  out.push(`ALTER ROLE locksmith_owner SET idle_session_timeout = '60s'`);
  out.push(`GRANT USAGE, CREATE ON SCHEMA public TO locksmith_owner`);
  // pg-boss (the API's job queue) creates its own schema at start; it runs as the owner role (JOBS_DATABASE_URL).
  out.push(`DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO locksmith_owner', current_database()); END $$`);
  out.push(`GRANT USAGE ON SCHEMA public TO locksmith_app`);
  out.push(`GRANT locksmith_owner TO ${ident(migrator)}`);
  return out;
}

export const RDS_CA = "/etc/ssl/certs/rds-global-bundle.pem";

/** A Postgres URL to the cluster for `user`, verified TLS against the RDS CA bundle. */
export function dbUrl(user, password, env = process.env) {
  if (!env.DB_HOST) throw new Error("DB_HOST is not set");
  const db = env.DB_NAME ?? "locksmith";
  const auth = `${encodeURIComponent(user)}:${encodeURIComponent(password)}`;
  return `postgres://${auth}@${env.DB_HOST}:5432/${db}?sslmode=verify-full&sslrootcert=${RDS_CA}`;
}

/** The cluster's master login (the migrating role): its name is not secret, its password is a parameter. */
const masterUser = (env = process.env) => env.DB_MASTER_USER ?? "locksmith_admin";

async function prepareRoles(masterUrl, ownerPassword, appPassword) {
  // `pg` comes from the API's own dependencies (apps/api), already in the image.
  const require = createRequire(new URL("../../apps/api/package.json", import.meta.url));
  const { Client } = require("pg");
  const client = new Client({
    connectionString: masterUrl, // sslmode=verify-full with the RDS CA
    connectionTimeoutMillis: 60_000,
  });
  await client.connect();
  try {
    const migrator = (await client.query("SELECT current_user AS u")).rows[0].u;
    for (const sql of roleStatements({ ownerPassword, appPassword, migrator })) await client.query(sql);
  } finally {
    await client.end();
  }
}

// ---- Children ------------------------------------------------------------------------------------------------------

/** The environment of each server. Only the values a server reads are passed to it. */
export function childEnvs(p, env = process.env) {
  const appUrl = dbUrl("locksmith_app", p["db-app-password"], env);
  const base = {
    PATH: env.PATH,
    HOME: "/tmp",
    RUST_LOG: env.RUST_LOG ?? "info",
    SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
  };
  // The audience and the JWKS URL may come from plain (String) parameters instead: the infrastructure writes them
  // there when they depend on resources that themselves depend on this function.
  const oidc = {
    LOCKSMITH_OIDC_ISSUER: env.LOCKSMITH_OIDC_ISSUER,
    LOCKSMITH_OIDC_AUDIENCE: env.LOCKSMITH_OIDC_AUDIENCE ?? p["oidc-audience"],
    LOCKSMITH_OIDC_JWKS_URL: env.LOCKSMITH_OIDC_JWKS_URL ?? p["oidc-jwks-url"],
  };
  // AWS KMS wraps data keys when the function names a key: both Rust servers get the key and the function role's
  // credentials, which Lambda puts in the environment. Neither gets them otherwise.
  const kms = (arnVar) =>
    env.LOCKSMITH_AWS_KMS_KEY_ARN
      ? {
          [arnVar]: env.LOCKSMITH_AWS_KMS_KEY_ARN,
          AWS_REGION: env.AWS_REGION,
          AWS_ACCESS_KEY_ID: env.AWS_ACCESS_KEY_ID,
          AWS_SECRET_ACCESS_KEY: env.AWS_SECRET_ACCESS_KEY,
          ...(env.AWS_SESSION_TOKEN ? { AWS_SESSION_TOKEN: env.AWS_SESSION_TOKEN } : {}),
        }
      : {};
  return {
    core: {
      ...base,
      ...kms("LOCKSMITH_CORE_AWS_KMS_KEY_ARN"),
      LOCKSMITH_CORE_BIND: `127.0.0.1:${ports.core}`,
      LOCKSMITH_CORE_SERVICE_TOKEN: p["core-service-token"],
      LOCKSMITH_CORE_DATABASE_URL: appUrl,
      LOCKSMITH_CORE_AGENT_SIGNING_KEY: p["agent-signing-key"],
      // Signs environment seal keys (t7), so the console can encrypt a value in the browser. Optional: without it
      // the console cannot add a secret value, and nothing else changes.
      ...(p["seal-signing-key"] ? { LOCKSMITH_CORE_SEAL_SIGNING_KEY: p["seal-signing-key"] } : {}),
    },
    rust: {
      ...base,
      ...oidc,
      ...kms("LOCKSMITH_AWS_KMS_KEY_ARN"),
      LOCKSMITH_BIND: `127.0.0.1:${ports.rust}`,
      DATABASE_URL: appUrl,
      DATABASE_OWNER_URL: dbUrl(masterUser(env), p["db-master-password"], env),
      LOCKSMITH_AGENT_SIGNING_KEY: p["agent-signing-key"],
      LOCKSMITH_GATEWAY_SERVICE_TOKEN: p["gateway-service-token"],
    },
    nest: {
      ...base,
      ...oidc,
      NODE_ENV: "production",
      PORT: String(ports.nest),
      DATABASE_URL: appUrl,
      JOBS_DATABASE_URL: dbUrl("locksmith_owner", p["db-owner-password"], env),
      LOCKSMITH_CORE_URL: `http://127.0.0.1:${ports.core}`,
      LOCKSMITH_CORE_SERVICE_TOKEN: p["core-service-token"],
      LOCKSMITH_GATEWAY_SERVICE_TOKEN: p["gateway-service-token"],
      // Email (n1): the API hands each rendered email to this queue, and a mailer function outside the VPC sends
      // it. The API gets the function role's credentials only to reach the queue; without a queue it has none.
      ...(env.LOCKSMITH_MAIL_QUEUE_URL
        ? {
            LOCKSMITH_MAIL_QUEUE_URL: env.LOCKSMITH_MAIL_QUEUE_URL,
            AWS_REGION: env.AWS_REGION,
            AWS_ACCESS_KEY_ID: env.AWS_ACCESS_KEY_ID,
            AWS_SECRET_ACCESS_KEY: env.AWS_SECRET_ACCESS_KEY,
            ...(env.AWS_SESSION_TOKEN ? { AWS_SESSION_TOKEN: env.AWS_SESSION_TOKEN } : {}),
          }
        : {}),
      // Where the console is, for the link in each email: a plain parameter when it depends on the distribution.
      ...((env.LOCKSMITH_CONSOLE_URL ?? p["console-url"])
        ? { LOCKSMITH_CONSOLE_URL: env.LOCKSMITH_CONSOLE_URL ?? p["console-url"] }
        : {}),
      // The agent sign-in's issuer when MCP clients reach it through the gateway (c1-connect-agent): a parameter,
      // since the gateway's URL depends on this function.
      ...((env.LOCKSMITH_OAUTH_ISSUER ?? p["oauth-issuer"])
        ? { LOCKSMITH_OAUTH_ISSUER: env.LOCKSMITH_OAUTH_ISSUER ?? p["oauth-issuer"] }
        : {}),
    },
  };
}

export const REQUIRED = [
  "db-master-password",
  "db-owner-password",
  "db-app-password",
  "core-service-token",
  "gateway-service-token",
  "agent-signing-key",
];

function start(name, cmd, args, env, cwd) {
  const child = spawn(cmd, args, { env, cwd, stdio: ["ignore", "inherit", "inherit"] });
  child.on("exit", (code, signal) => {
    // A server that dies takes the environment with it, so Lambda starts a fresh one on the next request.
    console.error(JSON.stringify({ msg: "server exited", server: name, code, signal }));
    process.exit(1);
  });
  return child;
}

const listening = (port) =>
  new Promise((resolve) => {
    const s = net.connect({ host: "127.0.0.1", port }, () => (s.destroy(), resolve(true)));
    s.on("error", () => resolve(false));
  });

// ---- Main ----------------------------------------------------------------------------------------------------------

async function main() {
  const root = fileURLToPath(new URL("../../", import.meta.url));
  const table = JSON.parse(readFileSync(new URL("../../apps/api/route-table.json", import.meta.url), "utf8"));
  const matchers = nestMatchers(table);
  const region = process.env.AWS_REGION ?? "us-east-1";
  const prefix = process.env.CONSOLE_PARAM_PREFIX;
  if (!prefix) throw new Error("CONSOLE_PARAM_PREFIX is not set");

  const params = await readParameters(prefix, region);
  const missing = REQUIRED.filter((k) => !params[k]);
  if (missing.length) throw new Error(`missing parameters under ${prefix}: ${missing.join(", ")}`);
  console.log(JSON.stringify({ msg: "parameters read", count: Object.keys(params).length }));

  // Aurora may be paused: this waits for it to resume (about 15 s), once per cold start.
  const master = dbUrl(masterUser(), params["db-master-password"]);
  await prepareRoles(master, params["db-owner-password"], params["db-app-password"]);
  console.log(JSON.stringify({ msg: "database roles ready" }));

  const envs = childEnvs(params);
  start("core", "/usr/local/bin/locksmith-core", [], envs.core, root);
  start("rust", "/usr/local/bin/locksmith-api", [], envs.rust, root);
  start("nest", "node", ["--import", "tsx", "src/main.ts"], envs.nest, `${root}apps/api`);

  const server = http.createServer(async (req, res) => {
    if (req.url === "/_lambda/ready") {
      const up = await Promise.all([ports.core, ports.rust, ports.nest].map(listening));
      res.writeHead(up.every(Boolean) ? 200 : 503).end();
      return;
    }
    const port = ports[ownerOf(matchers, req.url ?? "/")];
    const upstream = http.request(
      { host: "127.0.0.1", port, method: req.method, path: req.url, headers: forwardHeaders(req.headers) },
      (r) => {
        res.writeHead(r.statusCode ?? 502, r.headers);
        r.pipe(res);
      },
    );
    upstream.on("error", () => {
      if (!res.headersSent) res.writeHead(502, { "content-type": "application/problem+json" });
      res.end(JSON.stringify({ title: "upstream unavailable", status: 502 }));
    });
    req.pipe(upstream);
  });
  server.listen(ports.router, "127.0.0.1");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(JSON.stringify({ msg: "start failed", error: e instanceof Error ? e.message : "unknown" }));
    process.exit(1);
  });
}
