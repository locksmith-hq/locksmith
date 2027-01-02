// Checks settings.mjs against the code, so the Settings reference cannot drift from what the services read.
//   node apps/docs/settings-check.mjs        (also run by the docs build, its tests and `just docs-check`)
// - every variable the self-hosted services read (`const ENV_*: &str = "..."` in SOURCES) is documented or listed in
//   `notForSelfHosting` with a reason, and every name in either list still exists;
// - the compose rows match the `${VAR}` names of infra/docker/compose.yaml and the names in its .env.example;
// - every variable the image sets (ENV of the runtime stage of the Dockerfile) is documented.

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { groups, notForSelfHosting, settings } from "./settings.mjs";

const ROOT = join(import.meta.dirname, "..", "..");

/** The Rust files whose variables a self-hosted install reads: the `locksmith` binary and the services it runs. */
const SOURCES = [
  "services/control-plane/src/config/env.rs",
  "services/control-plane/src/install.rs",
  "services/core/src/config.rs",
  "services/gateway/src/config/env.rs",
  "services/gateway/src/gcp_trust.rs",
  "services/gateway/src/ssm_env.rs",
  "services/gateway/src/short_lived_redis.rs",
  "services/gateway/src/workload_issuer.rs",
  ...readdirSync(join(ROOT, "services/server/src"))
    .filter((f) => f.endsWith(".rs"))
    .map((f) => `services/server/src/${f}`),
];

/** Variables read without an `ENV_` constant, with the text that proves the code still reads them. */
const READ_ELSEWHERE = {
  RUST_LOG: ["crates/ls-service/src/telemetry/settings.rs", 'RUST_LOG_ENV: &str = "RUST_LOG"'],
  LOCKSMITH_ENVIRONMENT: ["crates/ls-service/src/telemetry/mod.rs", 'ENVIRONMENT_ENV: &str = "LOCKSMITH_ENVIRONMENT"'],
  LOCKSMITH_EDITION: ["crates/ls-service/src/telemetry/mod.rs", 'EDITION_ENV: &str = "LOCKSMITH_EDITION"'],
  // One pair per provider with an OAuth sign-in, built from the provider id.
  "LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_ID": ["services/gateway/src/oauth_broker.rs", 'format!("{prefix}_CLIENT_ID")'],
  "LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_SECRET": [
    "services/gateway/src/oauth_broker.rs",
    'format!("{prefix}_CLIENT_SECRET")',
  ],
  // Built from the vendor's name.
  ...Object.fromEntries(
    ["CLIENT_ID", "CLIENT_SECRET", "APP_SLUG"].map((part) => [
      `LOCKSMITH_MCP_OAUTH_GITHUB_${part}`,
      ["services/gateway/src/mcp_apps.rs", `name("${part}")`],
    ]),
  ),
  LOCKSMITH_GITHUB_APP_FILE: [
    "services/gateway/src/github_app_setup.rs",
    'ENV_FILE: &str = "LOCKSMITH_GITHUB_APP_FILE"',
  ],
  LOCKSMITH_GITHUB_APP_ID: ["services/gateway/src/github_app.rs", 'ENV_PREFIX: &str = "LOCKSMITH_GITHUB_APP"'],
  LOCKSMITH_GITHUB_APP_SLUG: ["services/gateway/src/github_app.rs", 'ENV_PREFIX: &str = "LOCKSMITH_GITHUB_APP"'],
  LOCKSMITH_GITHUB_APP_CLIENT_ID: ["services/gateway/src/github_app.rs", 'ENV_PREFIX: &str = "LOCKSMITH_GITHUB_APP"'],
  LOCKSMITH_GITHUB_APP_CLIENT_SECRET: [
    "services/gateway/src/github_app.rs",
    'ENV_PREFIX: &str = "LOCKSMITH_GITHUB_APP"',
  ],
  LOCKSMITH_GITHUB_APP_PRIVATE_KEY: ["services/gateway/src/github_app.rs", 'ENV_PREFIX: &str = "LOCKSMITH_GITHUB_APP"'],
  LOCKSMITH_LOG_REDACT_FIELDS: ["crates/ls-redact/src/shapes.rs", 'EXTRA_ENV: &str = "LOCKSMITH_LOG_REDACT_FIELDS"'],
  LOCKSMITH_LOG_PERSONAL_DATA: [
    "crates/ls-redact/src/shapes.rs",
    'PERSONAL_DATA_ENV: &str = "LOCKSMITH_LOG_PERSONAL_DATA"',
  ],
  ...Object.fromEntries(
    [
      ["LOG_ENV", "LOCKSMITH_LOG"],
      ["LOG_FORMAT_ENV", "LOCKSMITH_LOG_FORMAT"],
      ["LOG_OTLP_ENV", "LOCKSMITH_LOG_OTLP"],
      ["LOG_DIR_ENV", "LOCKSMITH_LOG_DIR"],
      ["LOG_FILE_ENV", "LOCKSMITH_LOG_FILE"],
      ["LOG_FILE_MAX_MB_ENV", "LOCKSMITH_LOG_FILE_MAX_MB"],
      ["LOG_FILE_MAX_FILES_ENV", "LOCKSMITH_LOG_FILE_MAX_FILES"],
      ["LOG_FILE_MAX_AGE_DAYS_ENV", "LOCKSMITH_LOG_FILE_MAX_AGE_DAYS"],
      ["LOG_RING_SIZE_ENV", "LOCKSMITH_LOG_RING_SIZE"],
      ["LOG_RING_ENV", "LOCKSMITH_LOG_RING"],
      ["OTLP_HEADERS_ENV", "OTEL_EXPORTER_OTLP_HEADERS"],
    ].map(([constant, name]) => [
      name,
      ["crates/ls-service/src/telemetry/settings.rs", `${constant}: &str = "${name}"`],
    ]),
  ),
};

/** Variables only the Enterprise image reads. Its code is not in this repository, so the check takes them as read. */
const ENTERPRISE_ONLY = new Set(["LOCKSMITH_SECURITY_HOOK_SEED"]);

const read = (path) => readFileSync(join(ROOT, path), "utf8");

/** Names from every `const ENV_X: &str = "NAME"` in the sources (also when the value is on the next line). */
export function codeVariables(files = SOURCES) {
  const names = new Set();
  for (const file of files) {
    for (const m of read(file).matchAll(/const\s+ENV_\w+\s*:\s*&str\s*=\s*"([A-Z][A-Z0-9_]*)"/g)) names.add(m[1]);
  }
  return names;
}

function composeVariables() {
  return new Set([...read("infra/docker/compose.yaml").matchAll(/\$\{([A-Z][A-Z0-9_]*)/g)].map((m) => m[1]));
}

function envExampleVariables() {
  return new Set([...read("infra/docker/.env.example").matchAll(/^#?\s*([A-Z][A-Z0-9_]*)=/gm)].map((m) => m[1]));
}

/** ENV names of the last stage of the image's Dockerfile. */
function imageVariables() {
  const text = read("infra/docker/locksmith.Dockerfile");
  const last = text.slice(text.lastIndexOf("\nFROM "));
  const names = new Set();
  for (const block of last.matchAll(/^ENV\s+((?:.*\\\n)*.*)$/gm)) {
    for (const m of block[1].matchAll(/([A-Z][A-Z0-9_]*)=/g)) names.add(m[1]);
  }
  return names;
}

/** Every problem found, as sentences. Empty when the reference matches the code. */
export function check({ rows = settings, excluded = notForSelfHosting } = {}) {
  const problems = [];
  const groupIds = new Set(groups.map((g) => g.id));
  const code = codeVariables();
  const compose = composeVariables();
  const example = envExampleVariables();
  const seen = new Set();
  for (const row of rows) {
    if (!groupIds.has(row.group)) problems.push(`${row.name}: unknown group ${row.group}`);
    if (!row.default || !row.meaning) problems.push(`${row.name}: needs a default and a meaning`);
    const key = `${row.group}/${row.name}`;
    if (seen.has(key)) problems.push(`${row.name} is listed twice in group ${row.group}`);
    seen.add(key);
    if (row.group === "compose") {
      if (!compose.has(row.name)) problems.push(`${row.name} is documented but compose.yaml does not use it`);
    } else if (READ_ELSEWHERE[row.name]) {
      const [file, text] = READ_ELSEWHERE[row.name];
      if (!read(file).includes(text)) problems.push(`${row.name}: ${file} no longer has ${text}`);
    } else if (ENTERPRISE_ONLY.has(row.name)) {
      if (!row.meaning.startsWith("Enterprise image only.")) problems.push(`${row.name}: say "Enterprise image only."`);
    } else if (!code.has(row.name)) {
      problems.push(`${row.name} is documented but no service reads it`);
    }
    if (excluded[row.name]) problems.push(`${row.name} is both documented and in notForSelfHosting`);
  }
  const documented = new Set(rows.filter((r) => r.group !== "compose").map((r) => r.name));
  // The compose file passes the mail and log settings through from `.env` too, empty unless set.
  const passedThrough = new Set(["compose", "mail", "logs"]);
  const composeRows = new Set(rows.filter((r) => passedThrough.has(r.group)).map((r) => r.name));
  for (const name of code) {
    if (!documented.has(name) && !excluded[name]) {
      problems.push(
        `${name} is read by a service but neither documented nor in notForSelfHosting (apps/docs/settings.mjs)`,
      );
    }
  }
  for (const [name, reason] of Object.entries(excluded)) {
    if (!code.has(name)) problems.push(`${name} is in notForSelfHosting but no service reads it any more`);
    if (!reason) problems.push(`${name}: notForSelfHosting needs a reason`);
  }
  for (const name of new Set([...compose, ...example])) {
    if (!composeRows.has(name)) problems.push(`${name} is a compose setting but has no compose row`);
  }
  for (const name of imageVariables()) {
    if (!documented.has(name)) problems.push(`${name} is set by the image but not documented`);
  }
  return problems;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const problems = check();
  for (const p of problems) console.error(`settings-check: ${p}`);
  if (problems.length) process.exit(1);
  console.log(`settings-check: ${settings.length} settings match the code`);
}
