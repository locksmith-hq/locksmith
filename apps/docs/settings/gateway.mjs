// The gateway's settings, for settings.mjs.
export const gateway = [
  {
    name: "LOCKSMITH_GATEWAY_BIND",
    group: "gateway",
    default: "*image*: `0.0.0.0:8081`",
    meaning: "Address and port the gateway listens on inside the container.",
  },
  {
    name: "LOCKSMITH_CONTROL_PLANE_URL",
    group: "gateway",
    default: "*compose*: `http://locksmith:8080`",
    meaning: "Where the gateway reaches the server.",
  },
  {
    name: "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL",
    group: "gateway",
    secret: true,
    default: "*image*: `redis://127.0.0.1:6379`, the install's Valkey",
    meaning:
      "Where the gateway keeps agents' short-lived credentials and their revocations, so a restart or an upgrade neither drops them nor brings a revoked one back. Set it only to use a store of your own: `rediss://user:password@host:port` (plain `redis://` only on this machine).",
  },
  {
    name: "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_CA_PEM",
    group: "gateway",
    default: "unset: the system's trusted CAs",
    meaning: "PEM certificates to trust for that store, when its provider signs with its own CA.",
  },
  {
    name: "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_CLUSTER",
    group: "gateway",
    default: "`false`: one server",
    meaning:
      "`true` when that store speaks only the cluster protocol (a Redis or Valkey cluster with cluster mode on).",
  },
  {
    name: "LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_IAM_CACHE",
    group: "gateway",
    default: "unset: the URL's password, if any",
    meaning:
      "Sign in to an Amazon ElastiCache store with IAM instead of a password: the serverless cache's name, or `replication-group:<id>`, in `AWS_REGION`.",
  },
  {
    name: "LOCKSMITH_GATEWAY_ORG_MODE",
    group: "gateway",
    default: "*image*: `token`",
    meaning: "`token`: each request acts in the workspace of the agent token it carries. Leave it as it is.",
  },
  {
    name: "LOCKSMITH_GATEWAY_INTERNAL_HOSTS",
    group: "gateway",
    default: "*compose*: `LOCKSMITH_INTERNAL_HOSTS`; otherwise empty",
    meaning:
      "The internal hosts and networks bindings may reach (see `LOCKSMITH_INTERNAL_HOSTS`). A wrong entry stops the gateway at start, naming this setting.",
  },
  {
    name: "LOCKSMITH_GATEWAY_PG_LISTEN",
    group: "gateway",
    default: "unset: no such port",
    meaning:
      "The address and port, such as `0.0.0.0:5432`, where agents connect to a [dynamic secret](../secrets/dynamic-secrets.md)'s database with `psql` or another PostgreSQL client. Needs the two settings below; publish the port too.",
  },
  {
    name: "LOCKSMITH_GATEWAY_PG_TLS_CERT",
    group: "gateway",
    default: "unset",
    meaning:
      "The path, inside the container, of the PEM certificate chain that port presents. It must name the host agents connect to. The port accepts TLS only, because an agent's token crosses it.",
  },
  {
    name: "LOCKSMITH_GATEWAY_PG_TLS_KEY",
    group: "gateway",
    default: "unset",
    meaning: "The path of that certificate's PEM private key. The container's user must be able to read it.",
  },
  {
    name: "LOCKSMITH_GATEWAY_RATE_LIMIT_PER_IP",
    group: "gateway",
    default: "`1200`",
    meaning:
      "Requests a minute the gateway accepts from one client address without a token, or with a token it refuses. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_GATEWAY_RATE_LIMIT_PER_TOKEN",
    group: "gateway",
    default: "`1200`",
    meaning: "Requests a minute the gateway accepts with one agent token. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_GATEWAY_RATE_LIMIT_SIGN_IN",
    group: "gateway",
    default: "`60`",
    meaning:
      "Requests a minute from one client address to the gateway's OAuth token and register routes. `0` turns the limit off.",
  },
  {
    name: "LOCKSMITH_GATEWAY_PUBLIC_URL",
    group: "gateway",
    default: "unset",
    meaning:
      "The gateway's public `https` URL. Set, MCP clients that call the gateway's `/mcp` are told where to sign in, and `/mcp` accepts its host in the `Host` header.",
  },
  {
    name: "LOCKSMITH_GATEWAY_AUTHORIZATION_SERVER",
    group: "gateway",
    default: "the gateway forwards `/v1/oauth` to the server",
    meaning:
      "The agent sign-in issuer MCP clients should use, when they reach the server's `/v1/oauth` directly. Needs `LOCKSMITH_GATEWAY_PUBLIC_URL`.",
  },
  {
    name: "LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS",
    group: "gateway",
    default: "loopback and the host of `LOCKSMITH_GATEWAY_PUBLIC_URL`",
    meaning:
      "More host names (`host` or `host:port`, comma-separated) that `/mcp` accepts in the `Host` header, besides loopback and the public URL's host.",
  },
  {
    name: "LOCKSMITH_GATEWAY_CONSOLE_URL",
    group: "gateway",
    default: "unset",
    meaning:
      "The console's `https` address. Set, an agent whose call waits for approval gets a link to the request, and one whose server has no credential gets a link to the server's settings.",
  },
  {
    name: "LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_ID",
    group: "gateway",
    default: "unset: that provider signs in with a token only",
    meaning:
      "The OAuth app this install registered with a provider, so a connection to it can use **Sign in with ...** instead of a pasted token: `LOCKSMITH_OAUTH_GITLAB_CLIENT_ID`, `LOCKSMITH_OAUTH_BITBUCKET_CLIENT_ID`. Register the app with the redirect URI `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`; needs `LOCKSMITH_GATEWAY_PUBLIC_URL`. GitLab's sign-in is for gitlab.com. For Azure Key Vault (`LOCKSMITH_OAUTH_AZURE_KEY_VAULT_CLIENT_ID`), register a Microsoft Entra ID app with that address as a **Web** redirect URI and the delegated permission `user_impersonation` of Azure Key Vault.",
  },
  {
    name: "LOCKSMITH_OAUTH_<PROVIDER>_CLIENT_SECRET",
    group: "gateway",
    secret: true,
    default: "unset",
    meaning:
      "That app's client secret. Only the gateway holds it: it exchanges the code and refreshes the tokens, and seals the tokens to the project's environment key, so the server and the browser never see them. Set both halves or neither.",
  },
  {
    name: "LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_ID",
    group: "gateway",
    default: "unset: an admin enters an app of their own to connect GitHub's MCP server with OAuth",
    meaning:
      "The app this install signs users in to GitHub's MCP server with, so nobody types a client ID. Register a GitHub App with the callback URL `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`, expiring user tokens, and the permissions agents may need; let any account install it if your users' repositories are not all in one organization. It is not the app of `LOCKSMITH_GITHUB_APP_ID`, which syncs secrets. Needs `LOCKSMITH_GATEWAY_PUBLIC_URL` and `LOCKSMITH_GATEWAY_CONSOLE_URL`.",
  },
  {
    name: "LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_SECRET",
    group: "gateway",
    secret: true,
    default: "unset",
    meaning:
      "That app's client secret. Only the gateway holds it, and sends it only to GitHub. Set both halves or neither.",
  },
  {
    name: "LOCKSMITH_MCP_OAUTH_GITHUB_APP_SLUG",
    group: "gateway",
    default: "unset: users are not shown where to choose repositories",
    meaning:
      "That app's name in its URL: `acme-mcp` for `https://github.com/apps/acme-mcp`. Set, users are led to choose the repositories it can reach. Leave it unset for an OAuth app, which reaches everything its user can.",
  },
  {
    name: "GOOGLE_APPLICATION_CREDENTIALS",
    group: "gateway",
    default: "unset",
    meaning:
      "The path of a file with the gateway's own Google credentials, for service account impersonation. The file holds the same JSON as `LOCKSMITH_GATEWAY_GCP_CREDENTIALS` and wins over it.",
  },
  {
    name: "LOCKSMITH_GATEWAY_GCP_CREDENTIALS",
    group: "gateway",
    secret: true,
    default: "unset",
    meaning:
      "The gateway's own Google credentials as JSON, for service account impersonation: a service account's key, or the configuration of an external account that federates the gateway's AWS identity (`gcloud iam workload-identity-pools create-cred-config --aws`). On Google Cloud leave it unset: the gateway uses the machine's own service account.",
  },
  {
    name: "LOCKSMITH_GATEWAY_ISSUER_KEY",
    group: "gateway",
    secret: true,
    default: "unset: agents get no Google Cloud access without a stored key",
    meaning:
      "The key the gateway signs identity tokens with, so a Google Cloud project can trust a workspace with no stored key: a P-256 private key as PEM (`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`; `\\n` written out is read as a line break). Whoever has it can reach every Google Cloud project that trusts this install. Needs `LOCKSMITH_GATEWAY_PUBLIC_URL`, an `https` address Google can reach: each workspace's issuer is `<LOCKSMITH_GATEWAY_PUBLIC_URL>/v1/workload/<workspace id>`.",
  },
  {
    name: "LOCKSMITH_GATEWAY_ISSUER_OTHER_KEYS",
    group: "gateway",
    default: "unset",
    meaning:
      "Public keys (PEM, one after another) listed beside the issuer key's own while you replace it: list the new one here for a day, swap the two, and remove the old one a day later.",
  },
  {
    name: "LOCKSMITH_GITHUB_APP_ID",
    group: "gateway",
    default: "unset: GitHub connects with a token only",
    meaning:
      "The GitHub App this install registered by hand, so a GitHub connection can use **Install the GitHub App** instead of a pasted token. Easier: leave these unset and press **Create GitHub App** in **Settings, GitHub App**, which saves the app in `LOCKSMITH_GITHUB_APP_FILE`. To register it by hand, register it on github.com with **Request user authorization (OAuth) during installation** on, the callback URL `<LOCKSMITH_GATEWAY_PUBLIC_URL>/oauth/callback`, and the permissions Secrets and Environments (repository, read and write) and Secrets and Members (organization, read and write; Members read only, to check the installer is an owner). Set all five `LOCKSMITH_GITHUB_APP_*` settings or none; needs `LOCKSMITH_GATEWAY_PUBLIC_URL` and `LOCKSMITH_GATEWAY_CONSOLE_URL`.",
  },
  {
    name: "LOCKSMITH_GITHUB_APP_SLUG",
    group: "gateway",
    default: "unset",
    meaning: "The app's name in its URL: `locksmith-acme` for `https://github.com/apps/locksmith-acme`.",
  },
  {
    name: "LOCKSMITH_GITHUB_APP_CLIENT_ID",
    group: "gateway",
    default: "unset",
    meaning:
      "The app's client ID, used once per install to check that the person who installed it can reach that installation.",
  },
  {
    name: "LOCKSMITH_GITHUB_APP_CLIENT_SECRET",
    group: "gateway",
    secret: true,
    default: "unset",
    meaning: "The app's client secret. Only the gateway holds it.",
  },
  {
    name: "LOCKSMITH_GITHUB_APP_PRIVATE_KEY",
    group: "gateway",
    secret: true,
    default: "unset",
    meaning:
      "The app's private key (PEM; `\\n` written out is read as a line break). Only the gateway holds it: it mints a short-lived token for the connection's installation on each run.",
  },
  {
    name: "LOCKSMITH_GITHUB_APP_FILE",
    group: "gateway",
    default: "`$LOCKSMITH_DATA_DIR/github-app.json` with a data volume; otherwise unset",
    meaning:
      "Where the gateway keeps the GitHub App an owner or admin made with **Create GitHub App** (Settings, GitHub App), readable by the gateway only (`0600`). Read at every start; an unreadable file stops the start. To make the app again, delete it on GitHub, move this file away and restart. Self-hosted installs only (`LOCKSMITH_INSTALL=single`); the `LOCKSMITH_GITHUB_APP_*` settings win when set.",
  },
  {
    name: "LOCKSMITH_GATEWAY_MCP_STATE_KEY",
    group: "gateway",
    secret: true,
    default: "derived from the gateway's key or its service token",
    meaning:
      "At least 32 random bytes, base64. Seals the state of a question a server asks through Smith MCP, so any gateway instance can take the answer.",
  },
];
