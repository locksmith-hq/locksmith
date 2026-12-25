// The stacks the projects run against. A stack is what a script brings up before Playwright runs: the local
// development stack (scripts/e2e-dev.sh), the self-hosted bundle (scripts/bundle-smoke.sh --e2e), the same bundle
// upgraded from the previous release (scripts/upgrade-smoke.sh), the docs site (built and served by Playwright), the
// console on its sample data (no API: Playwright starts its dev server), the emails (nothing is brought up), and later
// the desktop app. E2E_STACK picks one; the
// config then runs only the projects that need it.
import { readFileSync } from "node:fs";

const STACKS = ["dev", "selfhost", "upgrade", "desktop", "docs", "sample", "emails"] as const;
export type Stack = (typeof STACKS)[number];

/** The stack this run targets (E2E_STACK, default `dev`). */
export function currentStack(): Stack {
  const s = process.env.E2E_STACK ?? "dev";
  if (!(STACKS as readonly string[]).includes(s))
    throw new Error(`E2E_STACK=${s}: expected one of ${STACKS.join(", ")}`);
  return s as Stack;
}

/** Where each part of the local development stack listens (scripts/e2e-dev.sh, infra/compose/compose.yaml). */
export const DEV = {
  /** The console's dev server, started by Playwright. The Keycloak client allows localhost:5173 only. */
  console: "http://localhost:5173",
  /** The Rust API (`locksmith-api`), started by scripts/e2e-dev.sh. */
  api: process.env.E2E_API_URL ?? "http://127.0.0.1:8080",
  /** The agent gateway (`locksmith-gateway`, its default bind), when a run starts one. */
  gateway: process.env.E2E_GATEWAY_URL ?? "http://127.0.0.1:8090",
  /** Keycloak's own port, for its admin API (the console reaches Keycloak through the dev server). */
  keycloak: process.env.E2E_KEYCLOAK_ADMIN_URL ?? "http://127.0.0.1:8180",
  /** Mailpit's API, where Keycloak's emails land. */
  mail: "http://127.0.0.1:8025/api/v1",
  issuer: process.env.LOCKSMITH_OIDC_ISSUER ?? "http://localhost:5173/realms/locksmith",
  /** Valkey from compose: the gateways' shared short-lived credential store. */
  valkey: { host: "127.0.0.1", port: Number(process.env.E2E_VALKEY_PORT) || 6379 },
} as const;

/**
 * What a gateway a test starts itself needs (fixtures/gateways.ts): the compose services it talks to and the dev-only
 * values of infra/compose/.env.example.
 */
export const GATEWAY_ENV = {
  bin:
    process.env.LOCKSMITH_GATEWAY_BIN ??
    `${process.env.CARGO_TARGET_DIR ?? new URL("../../../target", import.meta.url).pathname}/debug/locksmith-gateway`,
  DATABASE_URL: "postgres://locksmith_app:locksmith-app-dev-only@127.0.0.1:5432/locksmith",
  LOCKSMITH_GATEWAY_SERVICE_TOKEN: "dev-only-gateway-service-token-0123456789",
  OPENBAO_ADDR: "http://127.0.0.1:8200",
  OPENBAO_GATEWAY_TOKEN: "dev-only-gateway",
} as const;

/** The `smith` command that scripts/e2e-dev.sh builds beside the gateway. */
export const SMITH_BIN =
  process.env.LOCKSMITH_SMITH_BIN ??
  `${process.env.CARGO_TARGET_DIR ?? new URL("../../../target", import.meta.url).pathname}/debug/smith`;

/**
 * The local certificate authority the HTTPS mocks use (stacks/mock-tls.sh makes it; it may sign only 127.0.0.1). The
 * gateway checks upstream certificates against the system's trust store, so the CA is trusted there once.
 */
export const MOCK_TLS = process.env.LOCKSMITH_DEV_MOCK_TLS ?? `${process.env.HOME}/.locksmith-dev/mock-tls`;

/** The self-hosted bundle (infra/docker/compose.yaml) as the bundle-smoke and upgrade-smoke scripts run it. */
export const SELFHOST = {
  url: process.env.SELFHOST_URL ?? "http://localhost:8080",
  /** Its own sign-in service, as browsers reach it. */
  issuer: process.env.SELFHOST_ISSUER ?? "http://localhost:8180/realms/locksmith",
} as const;

/**
 * The public half of the compose core's dev-only seal-signing seed (bytes 0x20..0x3f, the default of
 * LOCKSMITH_CORE_SEAL_SIGNING_KEY in infra/compose/compose.yaml), which the console pins. It is hybrid (Ed25519 then
 * ML-DSA-65, 1984 bytes), and Node has no ML-DSA, so it is a file: the core's test
 * `dev_seal_verifying_key_matches_the_compose_seed` checks it against the seed.
 */
export function devSealVerifyingKey(): string {
  return readFileSync(new URL("dev-seal-verifying-key.b64", import.meta.url), "utf8").trim();
}

/** The docs site (apps/docs), built and served as static files by Playwright's web server. */
export const DOCS = {
  url: process.env.DOCS_URL ?? "http://127.0.0.1:4322",
} as const;

/** The console with no API: every page shows sample data and saves nothing. */
export const SAMPLE = {
  url: "http://localhost:5175",
} as const;
