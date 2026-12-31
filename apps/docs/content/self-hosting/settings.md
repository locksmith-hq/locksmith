---
description: Every environment variable a self-hosted install reads, its default and what it does.
nav: Settings
runs: [self-hosted]
---

# Settings reference

Locksmith reads its settings from environment variables. With the compose bundle you set only `POSTGRES_PASSWORD`;
everything else has a default that works on `localhost`.

> [!NOTE]
> This page lists the settings of 0.2.0. Release 0.1.1 has fewer: see
> [its own list](https://github.com/locksmith-hq/locksmith/blob/v0.1.1/apps/docs/content/self-hosting/settings.md).


- Put compose settings in `.env` next to `compose.yaml`.
- Put any other setting in `compose.override.yaml`, under the service that reads it, then run `docker compose up -d`:

  ```yaml
  services:
    locksmith:
      environment:
        RUST_LOG: debug
  ```

- Keep values marked *secret* out of shell history, tickets and chat.

A default marked *compose* is set by `compose.yaml`, and one marked *image* by the image itself.

<!-- settings-reference:start (generated from apps/docs/settings.mjs: npm run gen -w @locksmith/docs) -->

## Compose file (.env)

Set these in `.env` next to `compose.yaml`. The compose file passes them to the right containers, so this is where most installs change anything.

| Setting | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` *secret* | none: required | The database password. Letters and digits only, because it goes into a URL. Make one with `openssl rand -hex 24`. Keep it with your backups: a restored database expects it. |
| `LOCKSMITH_VERSION` | the release the compose file came from | The image tag of `locksmith` and `locksmith-keycloak`. To move to another release, download its `compose.yaml` too (see Upgrade). |
| `LOCKSMITH_URL` | `http://localhost:8080` | The address users open: the web console and the API, on one origin. Becomes the server's `LOCKSMITH_CONSOLE_URL`, starts the setup link, and is written into the sign-in realm on the first start. |
| `LOCKSMITH_AUTH_URL` | `http://localhost:8180` | The address of the sign-in service as the browser reaches it. Becomes Keycloak's hostname and the issuer the server checks tokens against. |
| `LOCKSMITH_GATEWAY_URL` | `http://localhost:8081` | The gateway's address as agents and MCP clients reach it. The console shows it in the command that connects an agent. The server calls the gateway at `LOCKSMITH_GATEWAY_INTERNAL_URL` instead when that is set (compose sets it to `http://gateway:8081`). |
| `LOCKSMITH_INTERNAL_HOSTS` | empty: public addresses only | Internal services agents may use through the gateway, separated by commas: host names (`git.corp.example`, or `*.corp.example` for every name under it), addresses (`10.0.4.12`) or private networks (`10.20.0.0/16`). Becomes the gateway's `LOCKSMITH_GATEWAY_INTERNAL_HOSTS`. See [Internal services](internal-services.md). |
| `LOCKSMITH_MCP_ALLOWED_HOSTS` | empty: only the host of `LOCKSMITH_GATEWAY_URL` | Other host names agents reach the gateway's MCP endpoint by (`host` or `host:port`, comma-separated). Becomes the gateway's `LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS`. |
| `LOCKSMITH_WORKSPACE_NAME` | `Locksmith` | The workspace's name when the owner sets the install up. It can be renamed later in the console. |
| `LOCKSMITH_PORT` | `127.0.0.1:8080` | Host address and port of the console and API. Published on this machine only by default; `0.0.0.0:8080` publishes it on every interface. Change `LOCKSMITH_URL` with the port. |
| `LOCKSMITH_AUTH_PORT` | `127.0.0.1:8180` | Host address and port of the sign-in service, as above. Change `LOCKSMITH_AUTH_URL` with the port. |
| `LOCKSMITH_GATEWAY_PORT` | `127.0.0.1:8081` | Host address and port of the gateway, as above. Change `LOCKSMITH_GATEWAY_URL` with the port. |
| `LOCKSMITH_SSO_ADMIN_CLIENT_SECRET` *secret* | unset: single sign-on off | Enterprise image only. Turns single sign-on on: the sign-in service and the server both get it. At least 32 characters; make one with `openssl rand -hex 32`. See [Single sign-on](../sign-in/single-sign-on.md). |

## Server

Read by `locksmith serve api` (the `locksmith` service). The compose file already sets the ones marked *compose*; set others in `compose.override.yaml` under `services.locksmith.environment`.

| Setting | Default | Meaning |
|---|---|---|
| `DATABASE_OWNER_URL` *secret* | *compose*: the `postgres` service | Postgres URL of the database's owner. The server applies migrations with it at start, gives the request role (`locksmith_app`) a password of its own and takes away the development logins (see [Database roles](database-roles.md)). |
| `DATABASE_URL` *secret* | built from `DATABASE_OWNER_URL` and `LOCKSMITH_APP_DB_PASSWORD` | Postgres URL the server uses for requests, as `locksmith_app`. Set it only when you manage that role's password yourself; the server then leaves the password alone, and does not start while it is the development password from Locksmith's source. |
| `LOCKSMITH_MIGRATE_ON_START` | `1` | `1` applies pending migrations at start. `0` skips them and needs no owner URL; then run `locksmith migrate` yourself before starting a new version. |
| `LOCKSMITH_DB_ON_DEMAND` | `0` | `1` leaves the database alone while nobody uses the server: the readiness check (after its first success), notifications, automatic syncs and audit checkpoints run only within two minutes of a request that used it. A request also waits up to 40 seconds for the database to wake, instead of 3. Use it with a database that pauses when idle, such as Aurora Serverless. |
| `LOCKSMITH_BIND` | *image*: `0.0.0.0:8080` | Address and port the console and API listen on inside the container. |
| `LOCKSMITH_DATA_DIR` | *image*: `/data` | Where the install keeps the keys it makes (`<dir>/keys`). Mount a volume here and back it up. |
| `LOCKSMITH_INSTALL` | `single` (with `locksmith serve`) | `single`: one workspace, a setup link while nobody has signed in, and invite-only sign-up after that. Leave it unset. |
| `LOCKSMITH_WORKSPACE_NAME` | *compose*: from `.env` | See the compose setting of the same name. |
| `LOCKSMITH_CONSOLE_URL` | *compose*: `LOCKSMITH_URL` | The console's public address. The setup link starts with it, and agents that sign in through MCP are sent to it. |
| `LOCKSMITH_GATEWAY_URL` | *compose*: from `.env` | See the compose setting of the same name. Needs `LOCKSMITH_GATEWAY_SERVICE_TOKEN`, which is made on first start. |
| `LOCKSMITH_AWS_TRUST_PRINCIPAL` | unset: AWS connections sign in with an access key only | The AWS identity the gateway signs in to AWS with (an IAM role or user ARN, or an account id). Set it to offer the IAM role sign-in for AWS connections, and AWS roles for agents: the console shows it as the principal a customer's role trusts, with the workspace id (a connection) or the secret's id (an agent's role) as the external id. The gateway takes its own credentials from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or from the ECS or EKS Pod Identity credentials endpoint. |
| `LOCKSMITH_AWS_TEMPLATE_URL` | unset: the template is downloaded from the console | An `https://` S3 URL where you published the role template (the console's Download CloudFormation template). The console then links to the AWS console's quick-create page with the principal and external id filled in. |
| `LOCKSMITH_GCP_TRUST_PRINCIPAL` | unset: Google Cloud connections sign in with a service account key only | The Google service account the gateway signs in to Google Cloud as (`name@project.iam.gserviceaccount.com`). Set it to offer service account impersonation for Google Cloud connections: the console shows it as the principal a customer's service account trusts, and the name that account must have. The gateway takes its own credentials from the file `GOOGLE_APPLICATION_CREDENTIALS` names, from `LOCKSMITH_GATEWAY_GCP_CREDENTIALS`, or from the metadata server on Google Cloud. |
| `LOCKSMITH_GATEWAY_INTERNAL_URL` | *compose*: `http://gateway:8081`; *Helm*: `http://127.0.0.1:8081`; otherwise `LOCKSMITH_GATEWAY_URL` | Where the server calls the gateway to share a saved secret by link or restore a version, when that is not the public address: on a container network, `localhost` inside the server's container is the server itself. |
| `LOCKSMITH_OIDC_ISSUER` | *compose*: `LOCKSMITH_AUTH_URL/realms/locksmith` | The sign-in issuer (`iss`) user tokens must carry. Set together with the audience and the JWKS URL, or not at all. |
| `LOCKSMITH_OIDC_AUDIENCE` | *compose*: `locksmith-api` | The audience (`aud`) user tokens must include. |
| `LOCKSMITH_OIDC_JWKS_URL` | *compose*: Keycloak inside the compose network | Where the server fetches the issuer's signing keys. An `http` or `https` URL the container can reach. |
| `LOCKSMITH_OIDC_CLIENT_ID` | unset | The console's client at the issuer, for cookie sign-in: set, the server signs the console in itself and keeps the issuer's tokens in a session, so the browser holds only an `HttpOnly` cookie. Needs the issuer settings, `LOCKSMITH_CONSOLE_URL`, `LOCKSMITH_OIDC_AUTHORIZE_URL` and `LOCKSMITH_OIDC_TOKEN_URL`; the issuer must allow `LOCKSMITH_CONSOLE_URL/v1/auth/callback` as a redirect. Unset: the console signs in with bearer tokens. |
| `LOCKSMITH_OIDC_CLIENT_SECRET` *secret* | unset | That client's secret, for a confidential client. Unset: a public client. |
| `LOCKSMITH_OIDC_AUTHORIZE_URL` | unset | The issuer's authorization endpoint, as the browser reaches it. Required with `LOCKSMITH_OIDC_CLIENT_ID`. |
| `LOCKSMITH_OIDC_TOKEN_URL` | unset | The issuer's token endpoint, as the server reaches it. Required with `LOCKSMITH_OIDC_CLIENT_ID`. |
| `LOCKSMITH_OIDC_REVOKE_URL` | unset | The issuer's token revocation endpoint, to end the refresh token when someone signs out. Optional. |
| `LOCKSMITH_OIDC_RESOURCE` | unset | The `resource` cookie sign-in asks the issuer for, when the issuer needs one to put the API in the audience. |
| `LOCKSMITH_REDIS_URL` *secret* | *image*: `redis://127.0.0.1:6379`, the install's Valkey | The Redis or Valkey store for the server's short-lived data: console sessions, sign-in state and 2FA codes, where cookie sign-in is on (`LOCKSMITH_OIDC_CLIENT_ID`). The gateway's store is `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL`. The compose bundle and the Helm chart run Valkey next to the server, on its own loopback, and keep its data on a volume, so a restart or an upgrade loses none of it. Set it only to use a store of your own: `rediss://user:password@host:port` (plain `redis://` only on this machine). Each use keeps its keys under its own prefix. |
| `LOCKSMITH_REDIS_KEY` *secret* | file `redis-key` | Standard base64 of at least 32 random bytes (`openssl rand -base64 32`) that name and seal every entry in that store (each use derives its own keys from it), one per environment. Made on first start, in `/data/keys`; the store sees only ciphertext. |
| `LOCKSMITH_REDIS_CA_PEM` | unset: the system's trusted CAs | PEM certificates to trust for that store, when its provider signs with its own CA. |
| `LOCKSMITH_REDIS_CLUSTER` | `false`: one server | `true` when that store speaks only the cluster protocol (ElastiCache Serverless, a Redis or Valkey cluster with cluster mode on). Leave it unset for a single server such as Valkey, Redis or Upstash. In cluster mode the URL names database 0 or none. |
| `LOCKSMITH_REDIS_IAM_CACHE` | unset: the URL's password, if any | Sign in to an Amazon ElastiCache store with IAM instead of a password: the serverless cache's name, or `replication-group:<id>`, in `AWS_REGION`. The URL then names the IAM-enabled user and no password (`rediss://<user>@<endpoint>:6379`), and each connection signs a short-lived token with the server's AWS credentials. |
| `LOCKSMITH_ISSUER_ADMIN_URL` | *compose*: Keycloak inside the compose network | Where the server reaches the sign-in service's admin API, to set a new password from a reset link. Unset: no password reset. |
| `LOCKSMITH_ISSUER_ADMIN_REALM` | *compose*: `locksmith` | The realm the server sets passwords in. |
| `LOCKSMITH_ISSUER_ADMIN_CLIENT_ID` | *compose*: `locksmith-server` | The server's admin client at the sign-in service. It may only manage users. |
| `LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET` *secret* | *Helm*: a random secret made on install | That client's secret. Set this or `LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET_FILE`. |
| `LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET_FILE` | *compose*: `/run/locksmith-issuer/client-secret` | A file that holds that client's secret. The server makes it with a new random secret when it is missing, and the bundled sign-in service reads the same file from a shared volume. |
| `LOCKSMITH_CONSOLE_OIDC_ISSUER` | `LOCKSMITH_OIDC_ISSUER` | The issuer as the browser reaches it, when that differs from the one the server checks. |
| `LOCKSMITH_CONSOLE_OIDC_CLIENT_ID` | *compose*: `locksmith-web` | The console's client id at the issuer. What only the console may do, such as making an API key or approving an export, is refused to every other client. |
| `LOCKSMITH_CONSOLE_OIDC_RESOURCE` | unset | The `resource` the console asks the issuer for, when the issuer needs one to put the API in the audience. |
| `LOCKSMITH_CONSOLE_OIDC_SIGNUP` | unset | `1` or `0` to show or hide the sign-up link on the sign-in page. |
| `LOCKSMITH_CONSOLE_FAVICONS` | off | The Bindings page shows the marks of the services it knows and a plain icon for the rest. `1` fetches the missing icons: the viewer's browser then asks Google's favicon service for the icon of each such public domain, which tells Google that domain. Private names, IP addresses and AWS accounts are never sent. |
| `LOCKSMITH_CONSOLE_OIDC_PROVIDERS` | `email` | The ways to sign in the console offers, comma-separated from `email`, `github` and `google`. Add `github` or `google` only after setting that provider up in the sign-in service. |
| `LOCKSMITH_CONSOLE_DIR` | *image*: `/usr/share/locksmith/console` | Where the built web console is. Unset and missing: only the API is served. |
| `LOCKSMITH_OAUTH_ISSUER` | `LOCKSMITH_CONSOLE_URL/v1/oauth` | The issuer of agent sign-in for MCP clients, when they reach it through another address than the console. |
| `LOCKSMITH_PUBLIC_API_URL` | the console's address | The address CI jobs and scripts call the API at, when it is another address than the console. |
| `LOCKSMITH_MCP_RESOURCE_URL` | unset: `/mcp` answers 401 | The public URL of the server's `/mcp` route, which MCP tokens must name as their audience. The console shows it as the Hub MCP's address. Needs the `LOCKSMITH_OIDC_*` settings. Where Locksmith runs its own authorization server for MCP clients, apps get their hub token from the Authorize page and the sign-in service's own tokens are refused on `/mcp`. |
| `LOCKSMITH_WEB_ORIGINS` | unset | Other origins, comma-separated, whose pages may call the API from a browser. Not needed for the console, which is served on the API's own origin. |
| `LOCKSMITH_RATE_LIMIT_PER_IP` | `1200` | Requests a minute the API accepts from one client address without a token, or with a token it refuses, before it answers `429` with `Retry-After`. Requests with a valid token count only against that token. Behind a reverse proxy the address is the right-most `X-Forwarded-For` entry; loopback, private and shared (`100.64.0.0/10`) addresses are not limited. `0` turns the limit off. |
| `LOCKSMITH_CLIENT_IP_HEADER` | unset | The header your reverse proxy writes the caller's address in, such as `X-Real-IP`, when `X-Forwarded-For` does not end with it (two proxies in a row). Set it only when every request passes a proxy that sets this header itself and overwrites what the caller sent: IP allow-lists and rate limits believe it. Unset, the address is the right-most `X-Forwarded-For` entry. |
| `LOCKSMITH_RATE_LIMIT_PER_TOKEN` | `1200` | Requests a minute the API accepts with one token or console session. `0` turns the limit off. |
| `LOCKSMITH_RATE_LIMIT_SIGN_IN` | `60` | Requests a minute from one client address to the routes that sign in or check a code (console sign-in, OAuth authorize, token and register, password reset, invites, 2FA codes; not discovery or JWKS). `0` turns the limit off. |
| `LOCKSMITH_HSTS` | `1` | `1` sends `Strict-Transport-Security: max-age=31536000` with every answer when `LOCKSMITH_CONSOLE_URL` is `https`. `0` never sends it. See [Reverse proxy and TLS](reverse-proxy.md). |
| `LOCKSMITH_WORKLOAD_RATE_PER_POLICY` | `60` | Workload token exchanges allowed per policy per minute. `0` turns the limit off. |
| `LOCKSMITH_WORKLOAD_RATE_PER_SOURCE` | `30` | Workload token exchanges allowed per source address per minute. `0` turns the limit off. |
| `LOCKSMITH_WORKLOAD_JTI_CACHE_ENTRIES` | `100000` | How many external token ids the replay check remembers. |
| `LOCKSMITH_ENVIRONMENT` | `development` | The environment name on exported telemetry (`deployment.environment.name`, also sent as `deployment.environment`), for example `production`. The critical-flow alerts are kept apart per environment by it. The gateway reads it too. |
| `LOCKSMITH_EDITION` | `free` | The edition name on exported telemetry (`locksmith.edition`). The gateway reads it too. |
| `LOCKSMITH_UPDATE_CHECK` | `1` | `1`: once a day the server reads the public list of Locksmith releases from GitHub, and the console tells owners and admins when a newer one is out. The request is an anonymous `GET` that sends nothing about the install. `0` turns it off, for example on an install with no way out to the internet. |
| `LOCKSMITH_MCP_REGISTRY` | `1` | `1`: Smith MCP's directory lists the official MCP Registry's remote servers, read when a user opens or searches it (through the gateway when there is one). Once a day the server also keeps a copy, with logos, for when the registry can't be reached. What a user searches for goes to the registry. The requests are anonymous `GET`s that send nothing else about the install. `0` turns all of it off; the directory then shows Locksmith's curated servers only. |
| `LOCKSMITH_PURGE_DELETED_AFTER_DAYS` | unset: kept | Once a day, remove for good what was deleted or replaced more than this many days ago; 30 is the least. Until you set it, the database keeps every deleted row. A workspace whose plan includes point-in-time recovery keeps its history for as far back as that goes when that is longer, up to a year. Audit events are not removed. A deleted workspace or account does not wait for this setting: it is erased [30 days after](../sign-in/delete-your-account.md) it was deleted. It cannot be undone, so take a backup before you turn it on. |
| `LOCKSMITH_MAX_OWNED_WORKSPACES` | unset: no limit | A server shared by many workspaces: the most workspaces one user may create and still own, the first one made at sign-up included. Creating one more is refused (`403`). Workspaces they joined by invite never count, even once they own one, and deleting or handing over one of theirs makes room. A self-hosted install has one workspace and ignores it. |
| `LOCKSMITH_SECURITY_HOOK_SEED` *secret* | unset: batches unsigned | Enterprise image only. 64 hex characters (`openssl rand -hex 32`) that make the key signing audit streaming batches and security webhooks. Unset or not 64 hex characters, batches go out unsigned and security webhooks are not sent. The same seed always gives the same key, so back it up. See [Audit streaming](audit-streaming.md). |

## Logs and telemetry

Read by the `locksmith` and `gateway` services. Set them in `.env`: the compose file passes them to both, empty unless set. Every log goes through the same redaction, whichever of these you set: no setting logs a secret value. Nothing leaves the install unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set.

| Setting | Default | Meaning |
|---|---|---|
| `LOCKSMITH_LOG` | `RUST_LOG`, else `info` | Which events are logged on stdout, as a level or a filter: `debug`, or `info,ls_control_plane=debug`. Each of the other places logs go has a filter of its own, which defaults to this one. |
| `RUST_LOG` | `info` | The same filter, read when `LOCKSMITH_LOG` is unset. No level logs a secret value. |
| `LOCKSMITH_LOG_FORMAT` | `text` | `json` prints one JSON object per line on stdout, with OpenTelemetry field names (`timestamp`, `severity_text`, `body`, `attributes`, `trace_id`, `span_id`, `service.name`), for a log collector to read. `text` prints a line for people. |
| `LOCKSMITH_LOG_DIR` | unset: no files | A folder to also write logs to, one JSON object per line, in files that rotate (`locksmith-api.ndjson`, `locksmith-gateway.ndjson`). Only the service's own user can read them. In compose, use a folder on the `data` volume, such as `/data/logs`. |
| `LOCKSMITH_LOG_FILE` | `LOCKSMITH_LOG` | The filter of the log files, for example `debug` to keep more on disk than on stdout. |
| `LOCKSMITH_LOG_FILE_MAX_MB` | `100` | A log file this many megabytes long is closed and a new one started. |
| `LOCKSMITH_LOG_FILE_MAX_FILES` | `10` | How many closed log files each service keeps. The oldest is deleted first. |
| `LOCKSMITH_LOG_FILE_MAX_AGE_DAYS` | `14` | Closed log files older than this many days are deleted. `0` keeps them however old. |
| `LOCKSMITH_LOG_RING_SIZE` | `10000` | How many recent events each service keeps in memory, for the console's Diagnostics page, the log export API and `smith support-bundle`. They are lost when the service restarts. `0` turns it off. |
| `LOCKSMITH_LOG_RING` | `LOCKSMITH_LOG` | The filter of the events kept in memory. |
| `LOCKSMITH_LOG_PERSONAL_DATA` | `0` | `1` keeps email addresses, IP addresses and user agents in logs. Unset or `0`, they are replaced with `[REDACTED]` everywhere logs go. |
| `LOCKSMITH_LOG_REDACT_FIELDS` | unset: built-in rules only | More redaction for logs and telemetry, comma-separated: a name (any field whose name contains it is replaced with `[REDACTED]`) or `re:` and a regular expression (its matches are replaced in every message and value). It only adds to the built-in rules, which always redact passwords, tokens, keys and other secret values. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset: no export | An OpenTelemetry collector to send traces, logs and metrics to, for example your own at `http://collector:4318`. Every exported value passes the same redaction as the logs. |
| `LOCKSMITH_LOG_OTLP` | `LOCKSMITH_LOG` | The filter of the logs and traces sent to `OTEL_EXPORTER_OTLP_ENDPOINT`. |
| `OTEL_EXPORTER_OTLP_HEADERS` *secret* | unset | Headers sent with every export, `name=value` pairs separated by commas, for example the collector's API key. |

## Email (optional)

Read by the `locksmith` service. Set them in `.env`: the compose file passes them through, empty unless set. Without them nothing is emailed, and setup and invite links still work: you send them yourself.

| Setting | Default | Meaning |
|---|---|---|
| `SMTP_HOST` | unset: no email | The SMTP relay. Email is sent only when `SMTP_HOST`, `SMTP_PORT` and `SMTP_FROM` are all set. |
| `SMTP_PORT` | none | The relay's port, for example `587` or `465`. |
| `SMTP_FROM` | none | The sender, for example `Locksmith <locksmith@example.com>`. |
| `SMTP_SECURE` | `0` | `1`: TLS from the first byte (port 465). `0`: STARTTLS when a user is set; a plain connection without a user, for a local relay only. |
| `SMTP_USER` | unset | User name at the relay. |
| `SMTP_PASSWORD` *secret* | unset | Password at the relay. |

## Keys made on first start

The server makes each of these once, in `/data/keys` on the `data` volume, and reads them on every start. Set one only to bring a key from elsewhere; a value set in the environment wins over its file. Three of them can be replaced on a running install, in the steps described there: the agent signing key, the seal signing key and the gateway's service token. Edit the file in `/data/keys`, or the variable if you set one, and export the keys again when you are done (`locksmith keys export`). Never change any other: data sealed with the old key can no longer be opened.

| Setting | Default | Meaning |
|---|---|---|
| `LOCKSMITH_LOCAL_KEK` *secret* | file `local-kek` | The key that wraps every secret's data key. Without it no secret can be opened. The gateway reads it too. |
| `LOCKSMITH_AGENT_SIGNING_KEY` *secret* | file `agent-signing-key` | Signs agent tokens, and protects the secrets of authenticator apps. To replace it without breaking anything, set two values separated by a comma for a while: the first is used, both are trusted. Start with `old,new`, then `new,old`, then `new`, and restart the server and the gateway after each step. At the second step the authenticator secrets move to the new key: wait for the log line `authenticator secrets are sealed under the current agent signing key`, and 20 minutes for the last tokens of the old key, before the third. |
| `LOCKSMITH_CORE_SEAL_SIGNING_KEY` *secret* | file `seal-signing-key` | Signs each environment's seal key. The console checks seal keys against its public half before sealing a value. Replaced in the same three steps as `LOCKSMITH_AGENT_SIGNING_KEY`; after the last one each seal key is made again when it is next needed. |
| `LOCKSMITH_LOCAL_CHECKPOINT_KEY` *secret* | file `checkpoint-ed25519` | Signs audit log checkpoints (Ed25519). |
| `LOCKSMITH_AUDIT_CHECKPOINT_ML_DSA_SEED` *secret* | file `checkpoint-ml-dsa` | Signs audit log checkpoints with the post-quantum ML-DSA-65 key, next to the Ed25519 signature. |
| `LOCKSMITH_GATEWAY_SERVICE_TOKEN` *secret* | file `gateway-service-token` | The token the gateway presents to the server. Both read the same file. At least 32 characters. Replaced in the same three steps as `LOCKSMITH_AGENT_SIGNING_KEY`, on the server and the gateway. |
| `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY` *secret* | file `short-lived-store-key` | Names and seals the agents' short-lived credentials the gateway keeps in the store (`LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL`). At least 32 characters. |
| `LOCKSMITH_APP_DB_PASSWORD` *secret* | file `db-app-password` | The request role's database password, set on the role at each start. Not used when `DATABASE_URL` is set. |

## Gateway

Read by `locksmith serve gateway` (the `gateway` service). Set them in `compose.override.yaml` under `services.gateway.environment`.

| Setting | Default | Meaning |
|---|---|---|
| `LOCKSMITH_GATEWAY_BIND` | *image*: `0.0.0.0:8081` | Address and port the gateway listens on inside the container. |
| `LOCKSMITH_CONTROL_PLANE_URL` | *compose*: `http://locksmith:8080` | Where the gateway reaches the server. |
| `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL` *secret* | *image*: `redis://127.0.0.1:6379`, the install's Valkey | Where the gateway keeps agents' short-lived credentials and their revocations, so a restart or an upgrade neither drops them nor brings a revoked one back. Set it only to use a store of your own: `rediss://user:password@host:port` (plain `redis://` only on this machine). |
| `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_CA_PEM` | unset: the system's trusted CAs | PEM certificates to trust for that store, when its provider signs with its own CA. |
| `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_CLUSTER` | `false`: one server | `true` when that store speaks only the cluster protocol (a Redis or Valkey cluster with cluster mode on). |
| `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_IAM_CACHE` | unset: the URL's password, if any | Sign in to an Amazon ElastiCache store with IAM instead of a password: the serverless cache's name, or `replication-group:<id>`, in `AWS_REGION`. |
| `LOCKSMITH_GATEWAY_ORG_MODE` | *image*: `token` | `token`: each request acts in the workspace of the agent token it carries. Leave it as it is. |
| `LOCKSMITH_GATEWAY_INTERNAL_HOSTS` | *compose*: `LOCKSMITH_INTERNAL_HOSTS`; otherwise empty | The internal hosts and networks bindings may reach (see `LOCKSMITH_INTERNAL_HOSTS`). A wrong entry stops the gateway at start, naming this setting. |
| `LOCKSMITH_GATEWAY_PG_LISTEN` | unset: no such port | The address and port, such as `0.0.0.0:5432`, where agents connect to a [dynamic secret](../secrets/dynamic-secrets.md)'s database with `psql` or another PostgreSQL client. Needs the two settings below; publish the port too. |
| `LOCKSMITH_GATEWAY_PG_TLS_CERT` | unset | The path, inside the container, of the PEM certificate chain that port presents. It must name the host agents connect to. The port accepts TLS only, because an agent's token crosses it. |
| `LOCKSMITH_GATEWAY_PG_TLS_KEY` | unset | The path of that certificate's PEM private key. The container's user must be able to read it. |
| `LOCKSMITH_GATEWAY_RATE_LIMIT_PER_IP` | `1200` | Requests a minute the gateway accepts from one client address without a token, or with a token it refuses. `0` turns the limit off. |
| `LOCKSMITH_GATEWAY_RATE_LIMIT_PER_TOKEN` | `1200` | Requests a minute the gateway accepts with one agent token. `0` turns the limit off. |
| `LOCKSMITH_GATEWAY_RATE_LIMIT_SIGN_IN` | `60` | Requests a minute from one client address to the gateway's OAuth token and register routes. `0` turns the limit off. |
| `LOCKSMITH_GATEWAY_PUBLIC_URL` | unset | The gateway's public `https` URL. Set, MCP clients that call the gateway's `/mcp` are told where to sign in, and `/mcp` accepts its host in the `Host` header. |
| `LOCKSMITH_GATEWAY_AUTHORIZATION_SERVER` | the gateway forwards `/v1/oauth` to the server | The agent sign-in issuer MCP clients should use, when they reach the server's `/v1/oauth` directly. Needs `LOCKSMITH_GATEWAY_PUBLIC_URL`. |
| `LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS` | loopback and the host of `LOCKSMITH_GATEWAY_PUBLIC_URL` | More host names (`host` or `host:port`, comma-separated) that `/mcp` accepts in the `Host` header, besides loopback and the public URL's host. |
| `LOCKSMITH_GATEWAY_CONSOLE_URL` | unset | The console's `https` address. Set, an agent whose call waits for approval gets a link to the request, and one whose server has no credential gets a link to the server's settings. |
| `LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_ID` | unset: that provider signs in with a token only | The OAuth app this install registered with a provider, so a connection to it can use **Sign in with ...** instead of a pasted token: `LOCKSMITH_OAUTH_GITLAB_CLIENT_ID`, `LOCKSMITH_OAUTH_BITBUCKET_CLIENT_ID`. Register the app with the redirect URI `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`; needs `LOCKSMITH_GATEWAY_PUBLIC_URL`. GitLab's sign-in is for gitlab.com. For Azure Key Vault (`LOCKSMITH_OAUTH_AZURE_KEY_VAULT_CLIENT_ID`), register a Microsoft Entra ID app with that address as a **Web** redirect URI and the delegated permission `user_impersonation` of Azure Key Vault. |
| `LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_SECRET` *secret* | unset | That app's client secret. Only the gateway holds it: it exchanges the code and refreshes the tokens, and seals the tokens to the project's environment key, so the server and the browser never see them. Set both halves or neither. |
| `LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_ID` | unset: an admin enters an app of their own to connect GitHub's MCP server with OAuth | The app this install signs users in to GitHub's MCP server with, so nobody types a client ID. Register a GitHub App with the callback URL `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`, expiring user tokens, and the permissions agents may need; let any account install it if your users' repositories are not all in one organization. It is not the app of `LOCKSMITH_GITHUB_APP_ID`, which syncs secrets. Needs `LOCKSMITH_GATEWAY_PUBLIC_URL` and `LOCKSMITH_GATEWAY_CONSOLE_URL`. |
| `LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_SECRET` *secret* | unset | That app's client secret. Only the gateway holds it, and sends it only to GitHub. Set both halves or neither. |
| `LOCKSMITH_MCP_OAUTH_GITHUB_APP_SLUG` | unset: users are not shown where to choose repositories | That app's name in its URL: `acme-mcp` for `https://github.com/apps/acme-mcp`. Set, users are led to choose the repositories it can reach. Leave it unset for an OAuth app, which reaches everything its user can. |
| `GOOGLE_APPLICATION_CREDENTIALS` | unset | The path of a file with the gateway's own Google credentials, for service account impersonation. The file holds the same JSON as `LOCKSMITH_GATEWAY_GCP_CREDENTIALS` and wins over it. |
| `LOCKSMITH_GATEWAY_GCP_CREDENTIALS` *secret* | unset | The gateway's own Google credentials as JSON, for service account impersonation: a service account's key, or the configuration of an external account that federates the gateway's AWS identity (`gcloud iam workload-identity-pools create-cred-config --aws`). On Google Cloud leave it unset: the gateway uses the machine's own service account. |
| `LOCKSMITH_GATEWAY_ISSUER_KEY` *secret* | unset: agents get no Google Cloud access without a stored key | The key the gateway signs identity tokens with, so a Google Cloud project can trust a workspace with no stored key: a P-256 private key as PEM (`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`; `\n` written out is read as a line break). Whoever has it can reach every Google Cloud project that trusts this install. Needs `LOCKSMITH_GATEWAY_PUBLIC_URL`, an `https` address Google can reach: each workspace's issuer is `<LOCKSMITH_GATEWAY_PUBLIC_URL>/v1/workload/<workspace id>`. |
| `LOCKSMITH_GATEWAY_ISSUER_OTHER_KEYS` | unset | Public keys (PEM, one after another) listed beside the issuer key's own while you replace it: list the new one here for a day, swap the two, and remove the old one a day later. |
| `LOCKSMITH_GITHUB_APP_ID` | unset: GitHub connects with a token only | The GitHub App this install registered by hand, so a GitHub connection can use **Install the GitHub App** instead of a pasted token. Easier: leave these unset and press **Create GitHub App** in **Settings, GitHub App**, which saves the app in `LOCKSMITH_GITHUB_APP_FILE`. To register it by hand, register it on github.com with **Request user authorization (OAuth) during installation** on, the callback URL `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`, and the permissions Secrets and Environments (repository, read and write) and Secrets and Members (organization, read and write; Members read only, to check the installer is an owner). Set all five `LOCKSMITH_GITHUB_APP_*` settings or none; needs `LOCKSMITH_GATEWAY_PUBLIC_URL` and `LOCKSMITH_GATEWAY_CONSOLE_URL`. |
| `LOCKSMITH_GITHUB_APP_SLUG` | unset | The app's name in its URL: `locksmith-acme` for `https://github.com/apps/locksmith-acme`. |
| `LOCKSMITH_GITHUB_APP_CLIENT_ID` | unset | The app's client ID, used once per install to check that the person who installed it can reach that installation. |
| `LOCKSMITH_GITHUB_APP_CLIENT_SECRET` *secret* | unset | The app's client secret. Only the gateway holds it. |
| `LOCKSMITH_GITHUB_APP_PRIVATE_KEY` *secret* | unset | The app's private key (PEM; `\n` written out is read as a line break). Only the gateway holds it: it mints a short-lived token for the connection's installation on each run. |
| `LOCKSMITH_GITHUB_APP_FILE` | `$LOCKSMITH_DATA_DIR/github-app.json` with a data volume; otherwise unset | Where the gateway keeps the GitHub App an owner or admin made with **Create GitHub App** (Settings, GitHub App), readable by the gateway only (`0600`). Read at every start; an unreadable file stops the start. To make the app again, delete it on GitHub, move this file away and restart. Self-hosted installs only (`LOCKSMITH_INSTALL=single`); the `LOCKSMITH_GITHUB_APP_*` settings win when set. |
| `LOCKSMITH_GATEWAY_MCP_STATE_KEY` *secret* | derived from the gateway's key or its service token | At least 32 random bytes, base64. Seals the state of a question a server asks through Smith MCP, so any gateway instance can take the answer. |

<!-- settings-reference:end -->

The tables on this page are generated from `apps/docs/settings.mjs`, which the docs build checks against the code: a
variable the services read that is neither documented nor explained there fails the build.
