// The server's own settings, for settings.mjs.
export const server = [
  {
    name: "DATABASE_OWNER_URL",
    group: "server",
    default: "*compose*: the `postgres` service",
    meaning:
      "Postgres URL of the database's owner. The server applies migrations with it at start, gives the request role (`locksmith_app`) a password of its own and takes away the development logins (see [Database roles](database-roles.md)).",
    secret: true,
  },
  {
    name: "DATABASE_URL",
    group: "server",
    default: "built from `DATABASE_OWNER_URL` and `LOCKSMITH_APP_DB_PASSWORD`",
    meaning:
      "Postgres URL the server uses for requests, as `locksmith_app`. Set it only when you manage that role's password yourself; the server then leaves the password alone, and does not start while it is the development password from Locksmith's source.",
    secret: true,
  },
  {
    name: "LOCKSMITH_MIGRATE_ON_START",
    group: "server",
    default: "`1`",
    meaning:
      "`1` applies pending migrations at start. `0` skips them and needs no owner URL; then run `locksmith migrate` yourself before starting a new version.",
  },
  {
    name: "LOCKSMITH_DB_ON_DEMAND",
    group: "server",
    default: "`0`",
    meaning:
      "`1` leaves the database alone while nobody uses the server: the readiness check (after its first success), notifications, automatic syncs and audit checkpoints run only within two minutes of a request that used it. A request also waits up to 40 seconds for the database to wake, instead of 3. Use it with a database that pauses when idle, such as Aurora Serverless.",
  },
  {
    name: "LOCKSMITH_BIND",
    group: "server",
    default: "*image*: `0.0.0.0:8080`",
    meaning: "Address and port the console and API listen on inside the container.",
  },
  {
    name: "LOCKSMITH_DATA_DIR",
    group: "server",
    default: "*image*: `/data`",
    meaning: "Where the install keeps the keys it makes (`<dir>/keys`). Mount a volume here and back it up.",
  },
  {
    name: "LOCKSMITH_INSTALL",
    group: "server",
    default: "`single` (with `locksmith serve`)",
    meaning:
      "`single`: one workspace, a setup link while nobody has signed in, and invite-only sign-up after that. Leave it unset.",
  },
  {
    name: "LOCKSMITH_WORKSPACE_NAME",
    group: "server",
    default: "*compose*: from `.env`",
    meaning: "See the compose setting of the same name.",
  },
  {
    name: "LOCKSMITH_CONSOLE_URL",
    group: "server",
    default: "*compose*: `LOCKSMITH_URL`",
    meaning:
      "The console's public address. The setup link starts with it, and agents that sign in through MCP are sent to it.",
  },
  {
    name: "LOCKSMITH_GATEWAY_URL",
    group: "server",
    default: "*compose*: from `.env`",
    meaning:
      "See the compose setting of the same name. Needs `LOCKSMITH_GATEWAY_SERVICE_TOKEN`, which is made on first start.",
  },
  {
    name: "LOCKSMITH_AWS_TRUST_PRINCIPAL",
    group: "server",
    default: "unset: AWS connections sign in with an access key only",
    meaning:
      "The AWS identity the gateway signs in to AWS with (an IAM role or user ARN, or an account id). Set it to offer the IAM role sign-in for AWS connections, and AWS roles for agents: the console shows it as the principal a customer's role trusts, with the workspace id (a connection) or the secret's id (an agent's role) as the external id. The gateway takes its own credentials from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or from the ECS or EKS Pod Identity credentials endpoint.",
  },
  {
    name: "LOCKSMITH_AWS_TEMPLATE_URL",
    group: "server",
    default: "unset: the template is downloaded from the console",
    meaning:
      "An `https://` S3 URL where you published the role template (the console's Download CloudFormation template). The console then links to the AWS console's quick-create page with the principal and external id filled in.",
  },
  {
    name: "LOCKSMITH_GCP_TRUST_PRINCIPAL",
    group: "server",
    default: "unset: Google Cloud connections sign in with a service account key only",
    meaning:
      "The Google service account the gateway signs in to Google Cloud as (`name@project.iam.gserviceaccount.com`). Set it to offer service account impersonation for Google Cloud connections: the console shows it as the principal a customer's service account trusts, and the name that account must have. The gateway takes its own credentials from the file `GOOGLE_APPLICATION_CREDENTIALS` names, from `LOCKSMITH_GATEWAY_GCP_CREDENTIALS`, or from the metadata server on Google Cloud.",
  },
  {
    name: "LOCKSMITH_GATEWAY_INTERNAL_URL",
    group: "server",
    default: "*compose*: `http://gateway:8081`; *Helm*: `http://127.0.0.1:8081`; otherwise `LOCKSMITH_GATEWAY_URL`",
    meaning:
      "Where the server calls the gateway to share a saved secret by link or restore a version, when that is not the public address: on a container network, `localhost` inside the server's container is the server itself.",
  },
  {
    name: "LOCKSMITH_OIDC_ISSUER",
    group: "server",
    default: "*compose*: `LOCKSMITH_AUTH_URL/realms/locksmith`",
    meaning:
      "The sign-in issuer (`iss`) user tokens must carry. Set together with the audience and the JWKS URL, or not at all.",
  },
  {
    name: "LOCKSMITH_OIDC_AUDIENCE",
    group: "server",
    default: "*compose*: `locksmith-api`",
    meaning: "The audience (`aud`) user tokens must include.",
  },
  {
    name: "LOCKSMITH_OIDC_JWKS_URL",
    group: "server",
    default: "*compose*: Keycloak inside the compose network",
    meaning: "Where the server fetches the issuer's signing keys. An `http` or `https` URL the container can reach.",
  },
  {
    name: "LOCKSMITH_OIDC_CLIENT_ID",
    group: "server",
    default: "unset",
    meaning:
      "The console's client at the issuer, for cookie sign-in: set, the server signs the console in itself and keeps the issuer's tokens in a session, so the browser holds only an `HttpOnly` cookie. Needs the issuer settings, `LOCKSMITH_CONSOLE_URL`, `LOCKSMITH_OIDC_AUTHORIZE_URL` and `LOCKSMITH_OIDC_TOKEN_URL`; the issuer must allow `LOCKSMITH_CONSOLE_URL/v1/auth/callback` as a redirect. Unset: the console signs in with bearer tokens.",
  },
  {
    name: "LOCKSMITH_OIDC_CLIENT_SECRET",
    group: "server",
    secret: true,
    default: "unset",
    meaning: "That client's secret, for a confidential client. Unset: a public client.",
  },
  {
    name: "LOCKSMITH_OIDC_AUTHORIZE_URL",
    group: "server",
    default: "unset",
    meaning:
      "The issuer's authorization endpoint, as the browser reaches it. Required with `LOCKSMITH_OIDC_CLIENT_ID`.",
  },
  {
    name: "LOCKSMITH_OIDC_TOKEN_URL",
    group: "server",
    default: "unset",
    meaning: "The issuer's token endpoint, as the server reaches it. Required with `LOCKSMITH_OIDC_CLIENT_ID`.",
  },
  {
    name: "LOCKSMITH_OIDC_REVOKE_URL",
    group: "server",
    default: "unset",
    meaning: "The issuer's token revocation endpoint, to end the refresh token when someone signs out. Optional.",
  },
  {
    name: "LOCKSMITH_OIDC_RESOURCE",
    group: "server",
    default: "unset",
    meaning:
      "The `resource` cookie sign-in asks the issuer for, when the issuer needs one to put the API in the audience.",
  },
  {
    name: "LOCKSMITH_REDIS_URL",
    group: "server",
    secret: true,
    default: "*image*: `redis://127.0.0.1:6379`, the install's Valkey",
    meaning:
      "The Redis or Valkey store for the server's short-lived data: console sessions, sign-in state and 2FA codes, where cookie sign-in is on (`LOCKSMITH_OIDC_CLIENT_ID`). The gateway's store is `LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL`. The compose bundle and the Helm chart run Valkey next to the server, on its own loopback, and keep its data on a volume, so a restart or an upgrade loses none of it. Set it only to use a store of your own: `rediss://user:password@host:port` (plain `redis://` only on this machine). Each use keeps its keys under its own prefix.",
  },
  {
    name: "LOCKSMITH_REDIS_KEY",
    group: "server",
    secret: true,
    default: "file `redis-key`",
    meaning:
      "Standard base64 of at least 32 random bytes (`openssl rand -base64 32`) that name and seal every entry in that store (each use derives its own keys from it), one per environment. Made on first start, in `/data/keys`; the store sees only ciphertext.",
  },
  {
    name: "LOCKSMITH_REDIS_CA_PEM",
    group: "server",
    default: "unset: the system's trusted CAs",
    meaning: "PEM certificates to trust for that store, when its provider signs with its own CA.",
  },
  {
    name: "LOCKSMITH_REDIS_CLUSTER",
    group: "server",
    default: "`false`: one server",
    meaning:
      "`true` when that store speaks only the cluster protocol (ElastiCache Serverless, a Redis or Valkey cluster with cluster mode on). Leave it unset for a single server such as Valkey, Redis or Upstash. In cluster mode the URL names database 0 or none.",
  },
  {
    name: "LOCKSMITH_REDIS_IAM_CACHE",
    group: "server",
    default: "unset: the URL's password, if any",
    meaning:
      "Sign in to an Amazon ElastiCache store with IAM instead of a password: the serverless cache's name, or `replication-group:<id>`, in `AWS_REGION`. The URL then names the IAM-enabled user and no password (`rediss://<user>@<endpoint>:6379`), and each connection signs a short-lived token with the server's AWS credentials.",
  },
  {
    name: "LOCKSMITH_ISSUER_ADMIN_URL",
    group: "server",
    default: "*compose*: Keycloak inside the compose network",
    meaning:
      "Where the server reaches the sign-in service's admin API, to set a new password from a reset link. Unset: no password reset.",
  },
  {
    name: "LOCKSMITH_ISSUER_ADMIN_REALM",
    group: "server",
    default: "*compose*: `locksmith`",
    meaning: "The realm the server sets passwords in.",
  },
  {
    name: "LOCKSMITH_ISSUER_ADMIN_CLIENT_ID",
    group: "server",
    default: "*compose*: `locksmith-server`",
    meaning: "The server's admin client at the sign-in service. It may only manage users.",
  },
  {
    name: "LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET",
    group: "server",
    secret: true,
    default: "*Helm*: a random secret made on install",
    meaning: "That client's secret. Set this or `LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET_FILE`.",
  },
  {
    name: "LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET_FILE",
    group: "server",
    default: "*compose*: `/run/locksmith-issuer/client-secret`",
    meaning:
      "A file that holds that client's secret. The server makes it with a new random secret when it is missing, and the bundled sign-in service reads the same file from a shared volume.",
  },
  {
    name: "LOCKSMITH_CONSOLE_OIDC_ISSUER",
    group: "server",
    default: "`LOCKSMITH_OIDC_ISSUER`",
    meaning: "The issuer as the browser reaches it, when that differs from the one the server checks.",
  },
  {
    name: "LOCKSMITH_CONSOLE_OIDC_CLIENT_ID",
    group: "server",
    default: "*compose*: `locksmith-web`",
    meaning:
      "The console's client id at the issuer. What only the console may do, such as making an API key or approving an export, is refused to every other client.",
  },
  {
    name: "LOCKSMITH_CONSOLE_OIDC_RESOURCE",
    group: "server",
    default: "unset",
    meaning:
      "The `resource` the console asks the issuer for, when the issuer needs one to put the API in the audience.",
  },
  {
    name: "LOCKSMITH_CONSOLE_OIDC_SIGNUP",
    group: "server",
    default: "unset",
    meaning: "`1` or `0` to show or hide the sign-up link on the sign-in page.",
  },
  {
    name: "LOCKSMITH_CONSOLE_FAVICONS",
    group: "server",
    default: "off",
    meaning:
      "The Bindings page shows the marks of the services it knows and a plain icon for the rest. `1` fetches the missing icons: the viewer's browser then asks Google's favicon service for the icon of each such public domain, which tells Google that domain. Private names, IP addresses and AWS accounts are never sent.",
  },
  {
    name: "LOCKSMITH_CONSOLE_OIDC_PROVIDERS",
    group: "server",
    default: "`email`",
    meaning:
      "The ways to sign in the console offers, comma-separated from `email`, `github` and `google`. Add `github` or `google` only after setting that provider up in the sign-in service.",
  },
  {
    name: "LOCKSMITH_CONSOLE_DIR",
    group: "server",
    default: "*image*: `/usr/share/locksmith/console`",
    meaning: "Where the built web console is. Unset and missing: only the API is served.",
  },
  {
    name: "LOCKSMITH_OAUTH_ISSUER",
    group: "server",
    default: "`LOCKSMITH_CONSOLE_URL/v1/oauth`",
    meaning:
      "The issuer of agent sign-in for MCP clients, when they reach it through another address than the console.",
  },
  {
    name: "LOCKSMITH_PUBLIC_API_URL",
    group: "server",
    default: "the console's address",
    meaning: "The address CI jobs and scripts call the API at, when it is another address than the console.",
  },
  {
    name: "LOCKSMITH_MCP_RESOURCE_URL",
    group: "server",
    default: "unset: `/mcp` answers 401",
    meaning:
      "The public URL of the server's `/mcp` route, which MCP tokens must name as their audience. The console shows it as the Hub MCP's address. Needs the `LOCKSMITH_OIDC_*` settings. Where Locksmith runs its own authorization server for MCP clients, apps get their hub token from the Authorize page and the sign-in service's own tokens are refused on `/mcp`.",
  },
  {
    name: "LOCKSMITH_WEB_ORIGINS",
    group: "server",
    default: "unset",
    meaning:
      "Other origins, comma-separated, whose pages may call the API from a browser. Not needed for the console, which is served on the API's own origin.",
  },
  {
    name: "LOCKSMITH_RATE_LIMIT_PER_IP",
    group: "server",
    default: "`1200`",
    meaning:
      "Requests a minute the API accepts from one client address without a token, or with a token it refuses, before it answers `429` with `Retry-After`. Requests with a valid token count only against that token. Behind a reverse proxy the address is the right-most `X-Forwarded-For` entry; loopback, private and shared (`100.64.0.0/10`) addresses are not limited. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_CLIENT_IP_HEADER",
    group: "server",
    default: "unset",
    meaning:
      "The header your reverse proxy writes the caller's address in, such as `X-Real-IP`, when `X-Forwarded-For` does not end with it (two proxies in a row). Set it only when every request passes a proxy that sets this header itself and overwrites what the caller sent: IP allow-lists and rate limits believe it. Unset, the address is the right-most `X-Forwarded-For` entry.",
  },
  {
    name: "LOCKSMITH_RATE_LIMIT_PER_TOKEN",
    group: "server",
    default: "`1200`",
    meaning: "Requests a minute the API accepts with one token or console session. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_RATE_LIMIT_SIGN_IN",
    group: "server",
    default: "`60`",
    meaning:
      "Requests a minute from one client address to the routes that sign in or check a code (console sign-in, OAuth authorize, token and register, password reset, invites, 2FA codes; not discovery or JWKS). `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_HSTS",
    group: "server",
    default: "`1`",
    meaning:
      "`1` sends `Strict-Transport-Security: max-age=31536000` with every answer when `LOCKSMITH_CONSOLE_URL` is `https`. `0` never sends it. See [Reverse proxy and TLS](reverse-proxy.md).",
  },
  {
    name: "LOCKSMITH_WORKLOAD_RATE_PER_POLICY",
    group: "server",
    default: "`60`",
    meaning: "Workload token exchanges allowed per policy per minute. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_WORKLOAD_RATE_PER_SOURCE",
    group: "server",
    default: "`30`",
    meaning: "Workload token exchanges allowed per source address per minute. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_WORKLOAD_JTI_CACHE_ENTRIES",
    group: "server",
    default: "`100000`",
    meaning: "How many external token ids the replay check remembers.",
  },
  {
    name: "LOCKSMITH_ENVIRONMENT",
    group: "server",
    default: "`development`",
    meaning:
      "The environment name on exported telemetry (`deployment.environment.name`, also sent as `deployment.environment`), for example `production`. The critical-flow alerts are kept apart per environment by it. The gateway reads it too.",
  },
  {
    name: "LOCKSMITH_EDITION",
    group: "server",
    default: "`free`",
    meaning: "The edition name on exported telemetry (`locksmith.edition`). The gateway reads it too.",
  },
  {
    name: "LOCKSMITH_UPDATE_CHECK",
    group: "server",
    default: "`1`",
    meaning:
      "`1`: once a day the server reads the public list of Locksmith releases from GitHub, and the console tells owners and admins when a newer one is out. The request is an anonymous `GET` that sends nothing about the install. `0` turns it off, for example on an install with no way out to the internet.",
  },
  {
    name: "LOCKSMITH_MCP_REGISTRY",
    group: "server",
    default: "`1`",
    meaning:
      "`1`: Smith MCP's directory lists the official MCP Registry's remote servers, read when a user opens or searches it (through the gateway when there is one). Once a day the server also keeps a copy, with logos, for when the registry can't be reached. What a user searches for goes to the registry. The requests are anonymous `GET`s that send nothing else about the install. `0` turns all of it off; the directory then shows Locksmith's curated servers only.",
  },
  {
    name: "LOCKSMITH_PURGE_DELETED_AFTER_DAYS",
    group: "server",
    default: "unset: kept",
    meaning:
      "Once a day, remove for good what was deleted or replaced more than this many days ago; 30 is the least. Until you set it, the database keeps every deleted row. A workspace whose plan includes point-in-time recovery keeps its history for as far back as that goes when that is longer, up to a year. Audit events are not removed. A deleted workspace or account does not wait for this setting: it is erased [30 days after](../sign-in/delete-your-account.md) it was deleted. It cannot be undone, so take a backup before you turn it on.",
  },
  {
    name: "LOCKSMITH_MAX_OWNED_WORKSPACES",
    group: "server",
    default: "unset: no limit",
    meaning:
      "A server shared by many workspaces: the most workspaces one user may create and still own, the first one made at sign-up included. Creating one more is refused (`403`). Workspaces they joined by invite never count, even once they own one, and deleting or handing over one of theirs makes room. A self-hosted install has one workspace and ignores it.",
  },
  {
    name: "LOCKSMITH_SECURITY_HOOK_SEED",
    group: "server",
    default: "unset: batches unsigned",
    meaning:
      "Enterprise image only. 64 hex characters (`openssl rand -hex 32`) that make the key signing audit streaming batches and security webhooks. Unset or not 64 hex characters, batches go out unsigned and security webhooks are not sent. The same seed always gives the same key, so back it up. See [Audit streaming](audit-streaming.md).",
    secret: true,
  },
];
