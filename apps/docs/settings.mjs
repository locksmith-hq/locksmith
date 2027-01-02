// The settings a self-hosted install may set, for the Settings reference page (content/self-hosting/settings.md).
// settings-check.mjs compares this file with the code: every name here must exist there, and every variable the
// self-hosted services read must be here or in `notForSelfHosting` with a reason.

import { gateway } from "./settings/gateway.mjs";
import { server } from "./settings/server.mjs";

export { notForSelfHosting } from "./settings/not-for-self-hosting.mjs";

/** Groups, in page order. `where` says how a value reaches the containers. */
export const groups = [
  {
    id: "compose",
    title: "Compose file (.env)",
    where:
      "Set these in `.env` next to `compose.yaml`. The compose file passes them to the right containers, so this is where most installs change anything.",
  },
  {
    id: "server",
    title: "Server",
    where:
      "Read by `locksmith serve api` (the `locksmith` service). The compose file already sets the ones marked *compose*; set others in `compose.override.yaml` under `services.locksmith.environment`.",
  },
  {
    id: "logs",
    title: "Logs and telemetry",
    where:
      "Read by the `locksmith` and `gateway` services. Set them in `.env`: the compose file passes them to both, empty unless set. Every log goes through the same redaction, whichever of these you set: no setting logs a secret value. Nothing leaves the install unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set.",
  },
  {
    id: "mail",
    title: "Email (optional)",
    where:
      "Read by the `locksmith` service. Set them in `.env`: the compose file passes them through, empty unless set. Without them nothing is emailed, and setup and invite links still work: you send them yourself.",
  },
  {
    id: "keys",
    title: "Keys made on first start",
    where:
      "The server makes each of these once, in `/data/keys` on the `data` volume, and reads them on every start. Set one only to bring a key from elsewhere; a value set in the environment wins over its file. Three of them can be replaced on a running install, in the steps described there: the agent signing key, the seal signing key and the gateway's service token. Edit the file in `/data/keys`, or the variable if you set one, and export the keys again when you are done (`locksmith keys export`). Never change any other: data sealed with the old key can no longer be opened.",
  },
  {
    id: "gateway",
    title: "Gateway",
    where:
      "Read by `locksmith serve gateway` (the `gateway` service). Set them in `compose.override.yaml` under `services.gateway.environment`.",
  },
];

/**
 * One row per variable. `default` is what applies when it is unset: `compose` and `image` name where a default comes
 * from when it is not the program's own. `secret: true` marks values to keep out of shell history and tickets.
 */
export const settings = [
  // Compose file
  {
    name: "POSTGRES_PASSWORD",
    group: "compose",
    default: "none: required",
    meaning:
      "The database password. Letters and digits only, because it goes into a URL. Make one with `openssl rand -hex 24`. Keep it with your backups: a restored database expects it.",
    secret: true,
  },
  {
    name: "LOCKSMITH_VERSION",
    group: "compose",
    default: "the release the compose file came from",
    meaning:
      "The image tag of `locksmith` and `locksmith-keycloak`. To move to another release, download its `compose.yaml` too (see Upgrade).",
  },
  {
    name: "LOCKSMITH_URL",
    group: "compose",
    default: "`http://localhost:8080`",
    meaning:
      "The address users open: the web console and the API, on one origin. Becomes the server's `LOCKSMITH_CONSOLE_URL`, starts the setup link, and is written into the sign-in realm on the first start.",
  },
  {
    name: "LOCKSMITH_AUTH_URL",
    group: "compose",
    default: "`http://localhost:8180`",
    meaning:
      "The address of the sign-in service as the browser reaches it. Becomes Keycloak's hostname and the issuer the server checks tokens against.",
  },
  {
    name: "LOCKSMITH_GATEWAY_URL",
    group: "compose",
    default: "`http://localhost:8081`",
    meaning:
      "The gateway's address as agents and MCP clients reach it. The console shows it in the command that connects an agent. The server calls the gateway at `LOCKSMITH_GATEWAY_INTERNAL_URL` instead when that is set (compose sets it to `http://gateway:8081`).",
  },
  {
    name: "LOCKSMITH_INTERNAL_HOSTS",
    group: "compose",
    default: "empty: public addresses only",
    meaning:
      "Internal services agents may use through the gateway, separated by commas: host names (`git.corp.example`, or `*.corp.example` for every name under it), addresses (`10.0.4.12`) or private networks (`10.20.0.0/16`). Becomes the gateway's `LOCKSMITH_GATEWAY_INTERNAL_HOSTS`. See [Internal services](internal-services.md).",
  },
  {
    name: "LOCKSMITH_MCP_ALLOWED_HOSTS",
    group: "compose",
    default: "empty: only the host of `LOCKSMITH_GATEWAY_URL`",
    meaning:
      "Other host names agents reach the gateway's MCP endpoint by (`host` or `host:port`, comma-separated). Becomes the gateway's `LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS`.",
  },
  {
    name: "LOCKSMITH_WORKSPACE_NAME",
    group: "compose",
    default: "`Locksmith`",
    meaning: "The workspace's name when the owner sets the install up. It can be renamed later in the console.",
  },
  {
    name: "LOCKSMITH_PORT",
    group: "compose",
    default: "`127.0.0.1:8080`",
    meaning:
      "Host address and port of the console and API. Published on this machine only by default; `0.0.0.0:8080` publishes it on every interface. Change `LOCKSMITH_URL` with the port.",
  },
  {
    name: "LOCKSMITH_AUTH_PORT",
    group: "compose",
    default: "`127.0.0.1:8180`",
    meaning: "Host address and port of the sign-in service, as above. Change `LOCKSMITH_AUTH_URL` with the port.",
  },
  {
    name: "LOCKSMITH_GATEWAY_PORT",
    group: "compose",
    default: "`127.0.0.1:8081`",
    meaning: "Host address and port of the gateway, as above. Change `LOCKSMITH_GATEWAY_URL` with the port.",
  },
  {
    name: "LOCKSMITH_SSO_ADMIN_CLIENT_SECRET",
    group: "compose",
    default: "unset: single sign-on off",
    meaning:
      "Enterprise image only. Turns single sign-on on: the sign-in service and the server both get it. At least 32 characters; make one with `openssl rand -hex 32`. See [Single sign-on](../sign-in/single-sign-on.md).",
    secret: true,
  },

  ...server,
  // Logs and telemetry
  {
    name: "LOCKSMITH_LOG",
    group: "logs",
    default: "`RUST_LOG`, else `info`",
    meaning:
      "Which events are logged on stdout, as a level or a filter: `debug`, or `info,ls_control_plane=debug`. Each of the other places logs go has a filter of its own, which defaults to this one.",
  },
  {
    name: "RUST_LOG",
    group: "logs",
    default: "`info`",
    meaning: "The same filter, read when `LOCKSMITH_LOG` is unset. No level logs a secret value.",
  },
  {
    name: "LOCKSMITH_LOG_FORMAT",
    group: "logs",
    default: "`text`",
    meaning:
      "`json` prints one JSON object per line on stdout, with OpenTelemetry field names (`timestamp`, `severity_text`, `body`, `attributes`, `trace_id`, `span_id`, `service.name`), for a log collector to read. `text` prints a line for people.",
  },
  {
    name: "LOCKSMITH_LOG_DIR",
    group: "logs",
    default: "unset: no files",
    meaning:
      "A folder to also write logs to, one JSON object per line, in files that rotate (`locksmith-api.ndjson`, `locksmith-gateway.ndjson`). Only the service's own user can read them. In compose, use a folder on the `data` volume, such as `/data/logs`.",
  },
  {
    name: "LOCKSMITH_LOG_FILE",
    group: "logs",
    default: "`LOCKSMITH_LOG`",
    meaning: "The filter of the log files, for example `debug` to keep more on disk than on stdout.",
  },
  {
    name: "LOCKSMITH_LOG_FILE_MAX_MB",
    group: "logs",
    default: "`100`",
    meaning: "A log file this many megabytes long is closed and a new one started.",
  },
  {
    name: "LOCKSMITH_LOG_FILE_MAX_FILES",
    group: "logs",
    default: "`10`",
    meaning: "How many closed log files each service keeps. The oldest is deleted first.",
  },
  {
    name: "LOCKSMITH_LOG_FILE_MAX_AGE_DAYS",
    group: "logs",
    default: "`14`",
    meaning: "Closed log files older than this many days are deleted. `0` keeps them however old.",
  },
  {
    name: "LOCKSMITH_LOG_RING_SIZE",
    group: "logs",
    default: "`10000`",
    meaning:
      "How many recent events each service keeps in memory, for the console's Diagnostics page, the log export API and `smith support-bundle`. They are lost when the service restarts. `0` turns it off.",
  },
  {
    name: "LOCKSMITH_LOG_RING",
    group: "logs",
    default: "`LOCKSMITH_LOG`",
    meaning: "The filter of the events kept in memory.",
  },
  {
    name: "LOCKSMITH_LOG_PERSONAL_DATA",
    group: "logs",
    default: "`0`",
    meaning:
      "`1` keeps email addresses, IP addresses and user agents in logs. Unset or `0`, they are replaced with `[REDACTED]` everywhere logs go.",
  },
  {
    name: "LOCKSMITH_LOG_REDACT_FIELDS",
    group: "logs",
    default: "unset: built-in rules only",
    meaning:
      "More redaction for logs and telemetry, comma-separated: a name (any field whose name contains it is replaced with `[REDACTED]`) or `re:` and a regular expression (its matches are replaced in every message and value). It only adds to the built-in rules, which always redact passwords, tokens, keys and other secret values.",
  },
  {
    name: "OTEL_EXPORTER_OTLP_ENDPOINT",
    group: "logs",
    default: "unset: no export",
    meaning:
      "An OpenTelemetry collector to send traces, logs and metrics to, for example your own at `http://collector:4318`. Every exported value passes the same redaction as the logs.",
  },
  {
    name: "LOCKSMITH_LOG_OTLP",
    group: "logs",
    default: "`LOCKSMITH_LOG`",
    meaning: "The filter of the logs and traces sent to `OTEL_EXPORTER_OTLP_ENDPOINT`.",
  },
  {
    name: "OTEL_EXPORTER_OTLP_HEADERS",
    group: "logs",
    default: "unset",
    meaning:
      "Headers sent with every export, `name=value` pairs separated by commas, for example the collector's API key.",
    secret: true,
  },

  // Mail
  {
    name: "SMTP_HOST",
    group: "mail",
    default: "unset: no email",
    meaning: "The SMTP relay. Email is sent only when `SMTP_HOST`, `SMTP_PORT` and `SMTP_FROM` are all set.",
  },
  { name: "SMTP_PORT", group: "mail", default: "none", meaning: "The relay's port, for example `587` or `465`." },
  {
    name: "SMTP_FROM",
    group: "mail",
    default: "none",
    meaning: "The sender, for example `Locksmith <locksmith@example.com>`.",
  },
  {
    name: "SMTP_SECURE",
    group: "mail",
    default: "`0`",
    meaning:
      "`1`: TLS from the first byte (port 465). `0`: STARTTLS when a user is set; a plain connection without a user, for a local relay only.",
  },
  { name: "SMTP_USER", group: "mail", default: "unset", meaning: "User name at the relay." },
  { name: "SMTP_PASSWORD", group: "mail", default: "unset", meaning: "Password at the relay.", secret: true },

  // Keys
  {
    name: "LOCKSMITH_LOCAL_KEK",
    group: "keys",
    default: "file `local-kek`",
    meaning:
      "The key that wraps every secret's data key. Without it no secret can be opened. The gateway reads it too.",
    secret: true,
  },
  {
    name: "LOCKSMITH_AGENT_SIGNING_KEY",
    group: "keys",
    default: "file `agent-signing-key`",
    meaning:
      "Signs agent tokens, and protects the secrets of authenticator apps. To replace it without breaking anything, set two values separated by a comma for a while: the first is used, both are trusted. Start with `old,new`, then `new,old`, then `new`, and restart the server and the gateway after each step. At the second step the authenticator secrets move to the new key: wait for the log line `authenticator secrets are sealed under the current agent signing key`, and 20 minutes for the last tokens of the old key, before the third.",
    secret: true,
  },
  {
    name: "LOCKSMITH_CORE_SEAL_SIGNING_KEY",
    group: "keys",
    default: "file `seal-signing-key`",
    meaning:
      "Signs each environment's seal key. The console checks seal keys against its public half before sealing a value. Replaced in the same three steps as `LOCKSMITH_AGENT_SIGNING_KEY`; after the last one each seal key is made again when it is next needed.",
    secret: true,
  },
  {
    name: "LOCKSMITH_LOCAL_CHECKPOINT_KEY",
    group: "keys",
    default: "file `checkpoint-ed25519`",
    meaning: "Signs audit log checkpoints (Ed25519).",
    secret: true,
  },
  {
    name: "LOCKSMITH_AUDIT_CHECKPOINT_ML_DSA_SEED",
    group: "keys",
    default: "file `checkpoint-ml-dsa`",
    meaning: "Signs audit log checkpoints with the post-quantum ML-DSA-65 key, next to the Ed25519 signature.",
    secret: true,
  },
  {
    name: "LOCKSMITH_GATEWAY_SERVICE_TOKEN",
    group: "keys",
    default: "file `gateway-service-token`",
    meaning:
      "The token the gateway presents to the server. Both read the same file. At least 32 characters. Replaced in the same three steps as `LOCKSMITH_AGENT_SIGNING_KEY`, on the server and the gateway.",
    secret: true,
  },
  {
    name: "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY",
    group: "keys",
    default: "file `short-lived-store-key`",
    meaning:
      "Names and seals the agents' short-lived credentials the gateway keeps in the store (`LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL`). At least 32 characters.",
    secret: true,
  },
  {
    name: "LOCKSMITH_APP_DB_PASSWORD",
    group: "keys",
    default: "file `db-app-password`",
    meaning:
      "The request role's database password, set on the role at each start. Not used when `DATABASE_URL` is set.",
    secret: true,
  },

  ...gateway,
];
