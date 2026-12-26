// Gateway bindings (GW-1): which secret the gateway may send to which upstream, and how. The cloud gateway reads
// them from the control plane within 10 seconds of a change. Pure helpers, so the shapes are tested without a page.
import { CATALOG } from "@locksmith/service-catalog";
import { createStore, secrets } from "../kit";

export type BindingKind = "http" | "git" | "aws" | "gcp" | "ssh" | "pg" | "mcp";

export interface Binding {
  id: string;
  kind: BindingKind;
  name: string;
  /** The kind's fields as the API stores them: secret id, upstream, header name and template, never a value. */
  spec: Record<string, unknown>;
  /** Who set it (GW-2): a person, the known-services catalog, or an agent's first relay. */
  source?: BindingSource;
}

export type BindingSource = "manual" | "catalog" | "first_use";

/** How a binding came to be, in a word or two. */
export const sourceLabel = (s: BindingSource | undefined) =>
  s === "catalog" ? "Known service" : s === "first_use" ? "First use" : "Manual";

const KINDS: [kind: BindingKind, label: string, about: string][] = [
  ["http", "HTTP API", "Calls to one https origin get the secret in a header."],
  ["git", "Git", "Clone, fetch or push to repositories on one host."],
  ["aws", "AWS role", "Short-lived AWS credentials from assuming one role."],
  ["gcp", "Google Cloud", "Google Cloud calls Locksmith signs in, with no stored key."],
  ["ssh", "SSH server", "Logins to one server as one user, signed by Locksmith."],
  ["pg", "PostgreSQL", "Queries on one database as one user, signed in by Locksmith."],
  ["mcp", "MCP server", "An upstream MCP server agents reach through Locksmith."],
];
export const kindLabel = (k: BindingKind) => KINDS.find(([x]) => x === k)?.[1] ?? k;

/**
 * Sign-in method. `bearer`, `header` and `custom` fill in one header from a template (spec `header` and
 * `template`); `basic`, `query` and `oauth` are the SB-1/SB-5 auth types (spec `auth`), which combine the key with a
 * username or client id kept as a typed value or as another secret, exactly as people saved them. MCP upstreams take
 * the header types only.
 */
export type AuthType = "bearer" | "header" | "custom" | "basic" | "query" | "oauth";

export const AUTH: { id: AuthType; label: string; about: string; ready: boolean }[] = [
  { id: "bearer", label: "Bearer token", about: "Authorization: Bearer <key>.", ready: true },
  { id: "header", label: "API key header", about: "The key on its own in a header you name.", ready: true },
  { id: "custom", label: "Custom header", about: "Any header and value, like Token <key>.", ready: true },
  { id: "basic", label: "Basic auth", about: "A username with a password or token.", ready: true },
  { id: "query", label: "Key in the URL", about: "A query parameter on every call.", ready: true },
  { id: "oauth", label: "OAuth client", about: "A client id and secret get a token.", ready: true },
];

/** Auth types that put the key in one header: the only ones an MCP upstream takes. */
export const HEADER_AUTH: readonly AuthType[] = ["bearer", "header", "custom"];

/** Where a username or client id comes from: typed in, another secret, or (username) the key's own `user:` part. */
type PartFrom = "value" | "secret" | "split";

/** Which auth type a header and template describe. */
export function authOf(header: string, template: string): AuthType {
  if (header.trim().toLowerCase() === "authorization" && template === "Bearer {secret}") return "bearer";
  if (template === "{secret}" && header.trim().toLowerCase() !== "authorization") return "header";
  return "custom";
}

/** The header and template for an auth type, keeping what was typed where it still fits. */
export function withAuth(f: Fields, auth: AuthType): Fields {
  if (auth === "bearer") return { ...f, auth, header: "Authorization", template: "Bearer {secret}" };
  if (auth === "header")
    return {
      ...f,
      auth,
      header: f.header.trim().toLowerCase() === "authorization" || !f.header.trim() ? "X-API-Key" : f.header,
      template: "{secret}",
    };
  return { ...f, auth };
}

/** What the form edits: every kind's fields as text, so switching kind keeps what was typed. */
export interface Fields {
  kind: BindingKind;
  name: string;
  auth: AuthType;
  secretId: string;
  origin: string;
  url: string;
  header: string;
  template: string;
  host: string;
  repoPrefix: string;
  push: boolean;
  /** The secret is a cloud role: the gateway signs in with its own identity, not with a key. */
  cloudRole: boolean;
  roleArn: string;
  region: string;
  vend: boolean;
  /** Google Cloud: the workload identity provider that trusts the gateway, and the service account agents act as. */
  provider: string;
  account: string;
  /** SSH: beside `host`, the port, who agents log in as, the server's own key and the public half of the login key. */
  port: string;
  login: string;
  hostKey: string;
  publicKey: string;
  /** PostgreSQL: beside `host`, `port` and `login`, the database, how the server is checked, and whether agents only read. */
  database: string;
  tls: "verify-full" | "require";
  readOnly: boolean;
  decision: "allow" | "hide" | "deny" | "hold";
  /** Basic auth: the username. */
  userFrom: PartFrom;
  username: string;
  userSecretId: string;
  /** Key in the URL: the parameter. */
  param: string;
  /** OAuth client credentials. The key is the client secret. */
  clientFrom: Exclude<PartFrom, "split">;
  clientId: string;
  clientSecretId: string;
  tokenUrl: string;
  scope: string;
}

export const blankFields = (secretId = ""): Fields => ({
  kind: "http",
  name: "",
  auth: "bearer",
  secretId,
  origin: "https://",
  url: "https://",
  header: "Authorization",
  template: "Bearer {secret}",
  host: "github.com",
  repoPrefix: "",
  push: false,
  cloudRole: false,
  roleArn: "",
  region: "us-east-1",
  vend: false,
  provider: "",
  account: "",
  port: "22",
  login: "",
  hostKey: "",
  publicKey: "",
  database: "",
  tls: "verify-full",
  readOnly: true,
  decision: "hide",
  userFrom: "value",
  username: "",
  userSecretId: "",
  param: "api_key",
  clientFrom: "value",
  clientId: "",
  clientSecretId: "",
  tokenUrl: "https://",
  scope: "",
});

type SlotSpec = { value?: string; secret_id?: string; field?: string };
const slotOf = (v: unknown): SlotSpec => (v && typeof v === "object" ? (v as SlotSpec) : {});

const str = (v: unknown) => (typeof v === "string" ? v : "");

/** A binding's fields for its edit form. Fields the form does not show (MCP tool rules, versions) are kept apart. */
export function fieldsOf(b: Binding): Fields {
  const s = b.spec;
  const f = { ...blankFields(str(s["secret_id"])), kind: b.kind, name: b.name };
  if (b.kind === "http") {
    const base = { ...f, origin: str(s["origin"]) };
    const auth = str(s["auth"]);
    if (auth === "basic") {
      const u = slotOf(s["username"]);
      const split = u.secret_id === f.secretId && u.field === "user" && str(s["field"]) === "pass";
      return {
        ...base,
        auth: "basic",
        userFrom: split ? "split" : u.secret_id ? "secret" : "value",
        username: str(u.value),
        userSecretId: split ? "" : str(u.secret_id),
      };
    }
    if (auth === "query") return { ...base, auth: "query", param: str(s["param"]) };
    if (auth === "oauth_client") {
      const c = slotOf(s["client_id"]);
      return {
        ...base,
        auth: "oauth",
        clientFrom: c.secret_id ? "secret" : "value",
        clientId: str(c.value),
        clientSecretId: str(c.secret_id),
        tokenUrl: str(s["token_url"]),
        scope: str(s["scope"]),
      };
    }
    return {
      ...base,
      header: str(s["header"]),
      template: str(s["template"]),
      auth: authOf(str(s["header"]), str(s["template"])),
    };
  }
  if (b.kind === "mcp") {
    const d = str(s["default"]);
    return {
      ...f,
      auth: authOf(str(s["header"]), str(s["template"])),
      url: str(s["url"]),
      header: str(s["header"]),
      template: str(s["template"]),
      decision: d === "allow" || d === "deny" || d === "hold" ? d : "hide",
    };
  }
  if (b.kind === "git") {
    const services = Array.isArray(s["services"]) ? s["services"] : [];
    return { ...f, host: str(s["host"]), repoPrefix: str(s["repo_prefix"]), push: services.includes("push") };
  }
  if (b.kind === "gcp")
    return {
      ...f,
      cloudRole: true,
      provider: str(s["provider"]),
      account: str(s["service_account"]),
      vend: s["vend"] === true,
    };
  if (b.kind === "ssh")
    return {
      ...f,
      host: str(s["host"]),
      port: String(s["port"] ?? 22),
      login: str(s["user"]),
      hostKey: str(s["host_key"]),
      publicKey: str(s["public_key"]),
    };
  if (b.kind === "pg")
    return {
      ...f,
      host: str(s["host"]),
      port: String(s["port"] ?? 5432),
      login: str(s["user"]),
      database: str(s["database"]),
      tls: s["tls"] === "require" ? "require" : "verify-full",
      readOnly: s["read_only"] === true,
    };
  const cloudRole = s["sign_in"] === "role";
  return { ...f, cloudRole, roleArn: str(s["role_arn"]), region: str(s["region"]), vend: s["vend"] === true };
}

/** The provider as the API takes it: Google's pages also show it as an audience, with its host in front. */
export const providerName = (f: Pick<Fields, "provider">) =>
  f.provider.trim().replace(/^(https:)?\/\/iam\.googleapis\.com\//, "");

/** The spec the API takes for these fields. `keep` carries the fields the form does not edit from the old spec. */
export function specOf(f: Fields, keep: Record<string, unknown> = {}): Record<string, unknown> {
  const secret_id = f.secretId;
  const carry = (...k: string[]) => Object.fromEntries(k.filter((x) => x in keep).map((x) => [x, keep[x]]));
  const t = (v: string) => v.trim();
  switch (f.kind) {
    case "http": {
      const origin = t(f.origin).replace(/\/$/, "");
      if (f.auth === "basic")
        return f.userFrom === "split"
          ? { secret_id, origin, auth: "basic", field: "pass", username: { secret_id, field: "user" } }
          : {
              secret_id,
              origin,
              auth: "basic",
              username: f.userFrom === "secret" ? { secret_id: f.userSecretId } : { value: t(f.username) },
            };
      if (f.auth === "query") return { secret_id, origin, auth: "query", param: t(f.param) };
      if (f.auth === "oauth")
        return {
          secret_id,
          origin,
          auth: "oauth_client",
          client_id: f.clientFrom === "secret" ? { secret_id: f.clientSecretId } : { value: t(f.clientId) },
          token_url: t(f.tokenUrl),
          ...(t(f.scope) ? { scope: t(f.scope) } : {}),
        };
      return { secret_id, origin, header: t(f.header), template: f.template };
    }
    case "mcp":
      return {
        ...carry("version", "tools"),
        url: t(f.url),
        secret_id,
        header: t(f.header),
        template: f.template,
        default: f.decision,
      };
    case "git":
      return {
        ...carry("port", "version"),
        secret_id,
        host: t(f.host).toLowerCase(),
        repo_prefix: t(f.repoPrefix).replace(/^\/+|\/+$/g, ""),
        services: f.push ? ["fetch", "push"] : ["fetch"],
      };
    case "aws":
      return {
        ...carry("unrestricted", "max_duration_secs"),
        // A cloud role has no version, and its external id is its own: Locksmith fills it in.
        ...(f.cloudRole ? { sign_in: "role" } : carry("external_id", "version")),
        secret_id,
        role_arn: t(f.roleArn),
        region: t(f.region),
        vend: f.vend,
      };
    case "gcp":
      return {
        secret_id,
        provider: providerName(f),
        ...(t(f.account) ? { service_account: t(f.account) } : {}),
        ...(f.vend ? { vend: true } : {}),
      };
    case "ssh":
      return {
        secret_id,
        host: t(f.host).toLowerCase(),
        port: Number(t(f.port)),
        user: t(f.login),
        host_key: publicKeyIn(f.hostKey) ?? "",
        public_key: publicKeyIn(f.publicKey) ?? "",
      };
    case "pg":
      return {
        secret_id,
        host: t(f.host).toLowerCase(),
        port: Number(t(f.port)),
        user: t(f.login),
        database: t(f.database),
        tls: f.tls,
        read_only: f.readOnly,
      };
  }
}

/**
 * The public key in what was pasted: a `.pub` file, a `known_hosts` line, or what `ssh-keyscan` prints, which lists a
 * server's keys of every kind. The strongest one, without the host or the comment beside it.
 */
export function publicKeyIn(text: string): string | null {
  for (const kind of ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"]) {
    const found = new RegExp(`(?:^|\\s)${kind}\\s+(AAAA[A-Za-z0-9+/]+={0,2})(?=\\s|$)`).exec(text);
    if (found) return `${kind} ${found[1]}`;
  }
  return null;
}

const NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;

export type FieldName =
  | "name"
  | "secret"
  | "origin"
  | "header"
  | "template"
  | "host"
  | "repos"
  | "role"
  | "region"
  | "provider"
  | "account"
  | "port"
  | "login"
  | "hostKey"
  | "publicKey"
  | "database"
  | "username"
  | "param"
  | "client"
  | "tokenUrl"
  | "scope";

/** Every problem a person can fix before saving, by field. The API checks everything again. */
export function problems(f: Fields): Partial<Record<FieldName, string>> {
  const p: Partial<Record<FieldName, string>> = {};
  if (!f.secretId) p.secret = "Pick the secret Locksmith uses.";
  if (f.kind === "http" || f.kind === "mcp") {
    const u = f.kind === "http" ? f.origin : f.url;
    let url: URL | null = null;
    try {
      url = new URL(u.trim());
    } catch {
      p.origin = f.kind === "http" ? "A full https address, like https://api.example.com." : "A full https address.";
    }
    if (url && url.protocol !== "https:") p.origin = "Locksmith only sends a secret over https.";
    else if (url && f.kind === "http" && url.pathname !== "/")
      p.origin = "Just the host, with no path: https://host or https://host:port.";
    if (f.kind === "mcp" && !HEADER_AUTH.includes(f.auth))
      p.header = "An MCP server takes the key in a header: pick Bearer, API key header or Custom header.";
    else if (HEADER_AUTH.includes(f.auth)) {
      if (!/^[A-Za-z0-9-]+$/.test(f.header.trim())) p.header = "Letters, digits and hyphens only.";
      if (f.template.split("{secret}").length !== 2) p.template = "Write {secret} exactly once where the key goes.";
    } else if (f.auth === "basic") {
      if (f.userFrom === "value" && !f.username.trim())
        p.username = "Type the username, or pick the secret that holds it.";
      if (f.userFrom === "secret" && !f.userSecretId) p.username = "Pick the secret that holds the username.";
      if (f.userFrom === "secret" && f.userSecretId === f.secretId)
        p.username = "Pick another secret, or choose that the key holds user:password.";
    } else if (f.auth === "query") {
      if (!/^[A-Za-z0-9_.-]{1,64}$/.test(f.param.trim())) p.param = "Letters, digits, _, - and . only, like api_key.";
    } else if (f.auth === "oauth") {
      if (f.clientFrom === "value" && !f.clientId.trim())
        p.client = "Type the client id, or pick the secret that holds it.";
      if (f.clientFrom === "secret" && !f.clientSecretId) p.client = "Pick the secret that holds the client id.";
      let token: URL | null = null;
      try {
        token = new URL(f.tokenUrl.trim());
      } catch {
        p.tokenUrl = "The token endpoint, like https://auth.example.com/oauth/token.";
      }
      if (token && (token.protocol !== "https:" || token.search || token.hash))
        p.tokenUrl = "An https address with no query, like https://auth.example.com/oauth/token.";
    }
  }
  if (f.kind === "git") {
    if (!/^[a-z0-9.-]+$/i.test(f.host.trim())) p.host = "A host name only, like github.com.";
    if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)?$/.test(f.repoPrefix.trim().replace(/^\/+|\/+$/g, "")))
      p.repos = "An owner (all of its repositories) or owner/repo.";
  }
  if (f.cloudRole && f.kind !== "aws" && f.kind !== "gcp")
    p.secret = "A cloud role has no value to send, so it only signs in to AWS or Google Cloud.";
  if (f.kind === "gcp") {
    if (!f.cloudRole) p.secret = "Google Cloud needs a cloud role, not a secret with a value.";
    if (
      !/^projects\/\d+\/locations\/global\/workloadIdentityPools\/[a-z0-9-]+\/providers\/[a-z0-9-]+$/.test(
        providerName(f),
      )
    )
      p.provider = "The provider's full name, with the project's number: projects/123/locations/global/…";
    if (f.account.trim() && !/^[a-z0-9.-]+@[a-z0-9.-]+\.gserviceaccount\.com$/.test(f.account.trim()))
      p.account = "A service account's email address.";
    else if (f.vend && !f.account.trim()) p.account = "Agents are only given a token of a service account: name one.";
  }
  if (f.kind === "ssh") Object.assign(p, sshProblems(f));
  if (f.kind === "pg") Object.assign(p, databaseProblems(f));
  if (f.kind === "aws") {
    if (!/^arn:aws[a-z-]*:iam::\d{12}:role\/.+$/.test(f.roleArn.trim()))
      p.role = "An IAM role ARN, like arn:aws:iam::123456789012:role/deploy.";
    if (!/^[a-z0-9]+(-[a-z0-9]+)+$/.test(f.region.trim())) p.region = "An AWS region code, like us-east-1.";
  }
  if (!NAME.test(f.name)) p.name = "Lowercase letters, digits and hyphens, up to 32, starting with a letter or digit.";
  return p;
}

/** What is wrong with a host name and a port. */
function addressProblems(f: Pick<Fields, "host" | "port">, like: string): Partial<Record<FieldName, string>> {
  const p: Partial<Record<FieldName, string>> = {};
  const host = f.host.trim();
  if (host.length > 253 || !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(host))
    p.host = `A host name or IPv4 address only, like ${like}.`;
  const port = Number(f.port.trim());
  if (!/^\d+$/.test(f.port.trim()) || port < 1 || port > 65535) p.port = "A number from 1 to 65535.";
  return p;
}

/** What is wrong with a database's address and user. */
export function databaseProblems(
  f: Pick<Fields, "host" | "port" | "login" | "database">,
): Partial<Record<FieldName, string>> {
  const p = addressProblems(f, "db.example.com");
  // oxlint-disable-next-line no-control-regex -- the API refuses them too
  const named = (v: string) => /^[^\u0000-\u001f\u007f]{1,128}$/.test(v.trim());
  if (!named(f.login)) p.login = "The database user, like agent_read.";
  if (!named(f.database)) p.database = "The database's name on the server, like shop.";
  return p;
}

/** The fields and the password in a `postgresql://` URL, or null when it is none. */
export function fromDatabaseUrl(text: string): { fields: Partial<Fields>; password: string } | null {
  const rest = /^postgres(?:ql)?:\/\/(.+)$/i.exec(text.trim())?.[1];
  if (!rest) return null;
  try {
    // Browsers read the parts of an address they know, and `postgresql:` is none.
    const url = new URL(`https://${rest}`);
    const part = (v: string) => decodeURIComponent(v);
    // The browser drops 443, the usual port of the scheme it was given.
    const port = url.port || (/:443(?=[/?#]|$)/.test(rest) ? "443" : "5432");
    return {
      fields: {
        host: url.hostname,
        port,
        login: part(url.username),
        database: part(url.pathname.slice(1)) || part(url.username),
      },
      password: part(url.password),
    };
  } catch {
    return null;
  }
}

/** What is wrong with a server's address, user and keys. */
export function sshProblems(
  f: Pick<Fields, "host" | "port" | "login" | "hostKey" | "publicKey">,
): Partial<Record<FieldName, string>> {
  const p = addressProblems(f, "web-1.example.com");
  if (!/^[a-z0-9_.@][a-z0-9_.@-]{0,63}$/i.test(f.login.trim())) p.login = "A user name on the server, like deploy.";
  if (/PRIVATE KEY/.test(f.hostKey)) p.hostKey = "That is a private key. Paste the server's public key.";
  else if (!publicKeyIn(f.hostKey)) p.hostKey = "The server's public key, starting with ssh-ed25519.";
  if (!publicKeyIn(f.publicKey)?.startsWith("ssh-ed25519")) p.publicKey = "An Ed25519 public key.";
  return p;
}

const LABEL: Record<FieldName, string> = {
  name: "Name",
  secret: "Secret",
  origin: "Address",
  header: "Header",
  template: "Value",
  host: "Host",
  repos: "Repositories",
  role: "Role",
  region: "Region",
  provider: "Provider",
  account: "Service account",
  port: "Port",
  login: "User",
  hostKey: "Server key",
  publicKey: "Login key",
  database: "Database",
  username: "Username",
  param: "Parameter",
  client: "Client id",
  tokenUrl: "Token URL",
  scope: "Scope",
};

/** The first problem a person can fix before saving, or null. */
export function problem(f: Fields): string | null {
  const [k, v] = Object.entries(problems(f))[0] ?? [];
  return k && v ? (k === "secret" ? v : `${LABEL[k as FieldName]}: ${v}`) : null;
}

/** A binding name from a host: `api.mapbox.com` gives `mapbox`. */
export function nameFromHost(host: string): string {
  const parts = host.toLowerCase().split(".").filter(Boolean);
  return slug((parts.length >= 2 ? parts[parts.length - 2] : parts[0]) ?? "");
}

export const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);

/** `name`, or `name-2`, `name-3`... so it is unique among `taken`. */
export function uniqueName(name: string, taken: string[]): string {
  if (!name || !taken.includes(name)) return name;
  for (let i = 2; ; i++) {
    const n = `${name.slice(0, 29)}-${i}`;
    if (!taken.includes(n)) return n;
  }
}

/** What the console could tell about a secret from its name and where agents already used it. Never its value. */
export interface Guess {
  /** "Stripe", or the host an agent used it with. */
  from: string;
  kind: BindingKind;
  name: string;
  patch: Partial<Fields>;
}

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

/**
 * Fills in a new binding from a secret's name: a known service by the name's first word (`STRIPE_SECRET_KEY` is
 * Stripe), else the host agents already called with it. Null when nothing is known; the person fills it in.
 */
export function guessFor(secretName: string, hosts: { host: string; names: string[] }[]): Guess | null {
  const first = norm(secretName.split(/[_\-.]/)[0] ?? "");
  const whole = norm(secretName);
  const svc = CATALOG.find((c) => first === norm(c.id) || first === norm(c.label) || whole.startsWith(norm(c.id)));
  if (svc) {
    return {
      from: svc.label,
      kind: "http",
      name: slug(svc.id),
      patch: {
        kind: "http",
        origin: svc.origin,
        header: svc.header,
        template: svc.template,
        auth: authOf(svc.header, svc.template),
      },
    };
  }
  const seen = hosts.find((h) => h.names.includes(secretName));
  if (seen)
    return {
      from: seen.host,
      kind: "http",
      name: nameFromHost(seen.host),
      patch: { kind: "http", origin: `https://${seen.host}` },
    };
  if (/^AWS_/i.test(secretName)) return { from: "AWS", kind: "aws", name: "aws", patch: { kind: "aws" } };
  return null;
}

/** Every secret a binding names: the key first, then a username or client id kept as a secret (SB-2). */
export function secretsOf(b: Pick<Binding, "spec">): string[] {
  const ids = [str(b.spec["secret_id"])];
  for (const k of ["username", "client_id"]) {
    const id = str(slotOf(b.spec[k]).secret_id);
    if (id && !ids.includes(id)) ids.push(id);
  }
  return ids.filter(Boolean);
}

const USER_WORDS = ["USER", "USERNAME", "EMAIL", "LOGIN"];
const KEY_WORDS = ["PASSWORD", "PASS", "TOKEN", "API_TOKEN", "API_KEY", "KEY", "SECRET"];

/**
 * The sibling secret that completes `name`, by name only, in the same project and environment: `JIRA_TOKEN` finds
 * `JIRA_USER` (or _USERNAME, _EMAIL, _LOGIN); `<P>_CLIENT_SECRET` finds `<P>_CLIENT_ID`. Null when there is none.
 */
export function pairFor<T extends { id: string; name: string; project: string; env: string }>(
  key: T,
  all: readonly T[],
): { kind: "basic" | "oauth"; other: T } | null {
  const near = all.filter((s) => s.id !== key.id && s.project === key.project && s.env === key.env);
  const up = key.name.toUpperCase();
  const client = up.match(/^(.*)_CLIENT_SECRET$/);
  if (client) {
    const other = near.find((s) => s.name.toUpperCase() === `${client[1]}_CLIENT_ID`);
    return other ? { kind: "oauth", other } : null;
  }
  // `JIRA_API_TOKEN` tries the prefixes JIRA_API and JIRA.
  for (const word of KEY_WORDS.filter((w) => up.endsWith(`_${w}`))) {
    const prefix = up.slice(0, -(word.length + 1));
    const other = near.find((s) => USER_WORDS.some((u) => s.name.toUpperCase() === `${prefix}_${u}`));
    if (other) return { kind: "basic", other };
  }
  return null;
}

/** Where a binding lets the secret go, in a few words. */
export function targetOf(b: Binding): string {
  const s = b.spec;
  if (b.kind === "http") return str(s["origin"]);
  if (b.kind === "mcp") return str(s["url"]);
  if (b.kind === "git") return `${str(s["host"])}/${str(s["repo_prefix"])}`;
  if (b.kind === "ssh") return `${str(s["user"])}@${str(s["host"])}:${s["port"] ?? 22}`;
  if (b.kind === "pg") return `${str(s["user"])}@${str(s["host"])}:${s["port"] ?? 5432}/${str(s["database"])}`;
  return str(s[b.kind === "gcp" ? "provider" : "role_arn"]);
}

/** The host a binding sends its secret to: the origin's for `http`, the URL's for `mcp`, the host for `git`, `ssh` and `pg`. A cloud has none. */
export function hostOf(b: Pick<Binding, "kind" | "spec">): string | null {
  const s = b.spec;
  if (b.kind === "git" || b.kind === "ssh" || b.kind === "pg") return str(s["host"]).toLowerCase() || null;
  if (b.kind !== "http" && b.kind !== "mcp") return null;
  try {
    return new URL(str(s[b.kind === "http" ? "origin" : "url"])).hostname || null;
  } catch {
    return null;
  }
}

/** A gateway request as the request log has it (see ./gateway-live). */
type Call = { host: string; name: string; at: number; result: "Allowed" | "Blocked" };

/** How a binding uses the secret, in a few words. */
export function usageOf(b: Binding): string {
  const s = b.spec;
  if (b.kind === "http" && str(s["auth"]) === "basic") return "Basic auth";
  if (b.kind === "http" && str(s["auth"]) === "query") return `?${str(s["param"])}= in the URL`;
  if (b.kind === "http" && str(s["auth"]) === "oauth_client") return "OAuth client, Bearer token";
  if (b.kind === "http" || b.kind === "mcp") return `${str(s["header"])}: ${str(s["template"])}`;
  if (b.kind === "git") {
    const services = Array.isArray(s["services"]) ? s["services"] : [];
    return services.includes("push") ? "Clone, fetch and push" : "Clone and fetch";
  }
  if (b.kind === "pg")
    return `${str(s["database"])} as ${str(s["user"])}, ${s["read_only"] === true ? "read only" : "read and write"}`;
  if (b.kind === "ssh") return `Logs in as ${str(s["user"])}, port ${s["port"] ?? 22}`;
  if (b.kind === "gcp")
    return `${str(s["service_account"]) || "The cloud role itself"}, ${s["vend"] === true ? "tokens handed to the agent" : "calls signed in by Locksmith"}`;
  return `${str(s["region"])}${s["vend"] === true ? ", credentials handed to the agent" : ", calls signed by Locksmith"}`;
}

/**
 * A domain on the Bindings page: one host (or one AWS account) and every binding that sends a secret there. The API
 * keeps one binding per secret, because the gateway finds a binding by the secret an agent names; the page groups them
 * so a host with several secrets (a username and a token, a key per environment) is one row.
 */
export interface Domain {
  /** `api.stripe.com`, or `aws:<account>` for AWS roles. */
  key: string;
  /** The host as shown, or `AWS account <id>`. */
  label: string;
  /** The kinds of binding on it, in the page's order. */
  kinds: BindingKind[];
  /** By name. */
  bindings: Binding[];
}

const KIND_ORDER: BindingKind[] = ["http", "mcp", "git", "ssh", "pg", "aws", "gcp"];

/** The domain a binding belongs to: its host, or the account of an AWS role. */
export function domainOf(b: Pick<Binding, "kind" | "spec">): { key: string; label: string } {
  const host = hostOf(b);
  if (host) return { key: host, label: host };
  if (b.kind === "aws") {
    const account = str(b.spec["role_arn"]).split(":")[4] ?? "";
    return account ? { key: `aws:${account}`, label: `AWS account ${account}` } : { key: "aws:", label: "AWS" };
  }
  if (b.kind === "gcp") {
    const project = str(b.spec["provider"]).split("/")[1] ?? "";
    return { key: `gcp:${project}`, label: `Google Cloud project ${project}`.trim() };
  }
  const target = targetOf(b as Binding) || "No address";
  return { key: `?:${target}`, label: target };
}

/**
 * Whether a binding's host is on a private network as its name or address shows: localhost, a private or link-local
 * address, a one-label name, or a name under a suffix kept for private networks. The gateway reaches such a host only
 * when the install lists it in LOCKSMITH_INTERNAL_HOSTS.
 */
export function isInternalHost(host: string): boolean {
  const h = host
    .toLowerCase()
    .replace(/:\d+$/, "")
    .replace(/^\[|\]$/g, "");
  if (!h) return false;
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 10 ||
      a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  if (h.includes(":")) return h === "::1" || /^f[cd]/.test(h) || h.startsWith("fe80");
  if (!h.includes(".")) return true;
  return /\.(internal|local|lan|corp|home\.arpa|intranet|private)$/.test(h);
}

/** The services whose mark the console carries, by the registrable part of their hosts. */
const MARKS: Record<string, string> = {
  "1password.com": "1password",
  "atlassian.com": "atlassian",
  "atlassian.net": "atlassian",
  "bitbucket.org": "bitbucket",
  "buildkite.com": "buildkite",
  "circleci.com": "circleci",
  "databricks.com": "databricks",
  "digitalocean.com": "digitalocean-app-platform",
  "figma.com": "figma",
  "fly.io": "fly-io",
  "github.com": "github",
  "gitlab.com": "gitlab",
  "huggingface.co": "huggingface",
  "koyeb.com": "koyeb",
  "linear.app": "linear",
  "neon.tech": "neon",
  "netlify.com": "netlify",
  "notion.com": "notion",
  "posthog.com": "posthog",
  "railway.app": "railway",
  "railway.com": "railway",
  "render.com": "render",
  "snowflakecomputing.com": "snowflake",
  "stripe.com": "stripe",
  "supabase.co": "supabase",
  "supabase.com": "supabase",
  "vercel.com": "vercel",
};
const siteHost = (d: Pick<Domain, "key">) => d.key.replace(/^\*\./, "").replace(/:\d+$/, "");

/** The mark of the service a domain belongs to (`api.stripe.com` is Stripe), if the console carries it. */
export function domainMark(d: Pick<Domain, "key" | "label">): string | undefined {
  if (d.key !== d.label) return undefined;
  const site = siteHost(d).toLowerCase().split(".").slice(-2).join(".");
  return Object.hasOwn(MARKS, site) ? MARKS[site] : undefined;
}

/**
 * The domain's icon from Google's favicon service, only when the install turned that on: it tells Google which hosts
 * the workspace uses. A private name, an IP address, an AWS account and a binding with no host are never sent.
 */
export function faviconUrl(d: Pick<Domain, "key" | "label">, enabled: boolean): string | null {
  const host = siteHost(d);
  if (!enabled || d.key !== d.label || !/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(host) || isInternalHost(host))
    return null;
  return `https://www.google.com/s2/favicons?domain=${encodeURIComponent(host)}&sz=32`;
}

/** Where a domain's bindings came from, as the page labels them. */
export const domainSources = (d: Pick<Domain, "bindings">) => [
  ...new Set(d.bindings.map((b) => sourceLabel(b.source ?? "manual"))),
];

/** Whether a domain matches the Bindings page's search (its host or a secret's name) and its Type and Source picks. */
export function domainMatches(
  d: Domain,
  q: string,
  picks: Record<string, readonly string[] | undefined>,
  secretName: (id: string) => string,
): boolean {
  const pick = (k: string, vs: string[]) => !picks[k]?.length || vs.some((v) => picks[k]!.includes(v));
  if (!pick("type", d.kinds.map(kindLabel)) || !pick("source", domainSources(d))) return false;
  const hay = [d.label, ...d.bindings.flatMap(secretsOf).map(secretName)].join(" ").toLowerCase();
  return hay.includes(q.trim().toLowerCase());
}

/** Bindings grouped by domain, domains by label. */
export function domainsOf(list: readonly Binding[]): Domain[] {
  const by = new Map<string, Domain>();
  for (const b of list) {
    const { key, label } = domainOf(b);
    const d = by.get(key) ?? { key, label, kinds: [], bindings: [] };
    if (!d.kinds.includes(b.kind)) d.kinds.push(b.kind);
    d.bindings.push(b);
    by.set(key, d);
  }
  return [...by.values()]
    .map((d) => ({
      ...d,
      kinds: KIND_ORDER.filter((k) => d.kinds.includes(k)),
      bindings: [...d.bindings].sort((a, b) => a.name.localeCompare(b.name)),
    }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/** The form fields that put a new binding on this domain: the kind and address of its first binding. */
export function domainFields(d: Domain): Partial<Fields> {
  const first = d.bindings[0];
  if (!first) return {};
  const f = fieldsOf(first);
  const at: Partial<Fields> = { kind: f.kind };
  if (f.kind === "http") at.origin = f.origin;
  if (f.kind === "mcp") at.url = f.url;
  if (f.kind === "git" || f.kind === "ssh") at.host = f.host;
  if (f.kind === "pg") Object.assign(at, { host: f.host, port: f.port, database: f.database, tls: f.tls });
  if (f.kind === "aws") at.roleArn = f.roleArn;
  if (f.kind === "gcp") Object.assign(at, { provider: f.provider, account: f.account });
  return at;
}

/** How a binding signs in, in a word or two: the auth type for http and MCP, what it allows for Git and AWS. */
export function signInOf(b: Binding): string {
  if (b.kind !== "http" && b.kind !== "mcp") return usageOf(b);
  const auth = str(b.spec["auth"]);
  const id: AuthType =
    auth === "basic"
      ? "basic"
      : auth === "query"
        ? "query"
        : auth === "oauth_client"
          ? "oauth"
          : authOf(str(b.spec["header"]), str(b.spec["template"]));
  return AUTH.find((a) => a.id === id)?.label ?? id;
}

/**
 * A domain's use from the request log: allowed calls to its host with any of its secrets (by bare name, as the log has
 * them). Each call counts once, however many bindings name that secret. `null` for a domain with no host (AWS).
 */
export function domainUsage(
  d: Pick<Domain, "key" | "bindings">,
  nameOf: (secretId: string) => string,
  reqs: readonly (Call & { agent?: string })[],
  now: number,
): { last: number | null; week: number; agents: string[] } | null {
  const first = d.bindings[0];
  const host = first ? hostOf(first) : null;
  if (!host) return null;
  const names = new Set(d.bindings.flatMap((b) => secretsOf(b).map(nameOf)).filter(Boolean));
  const sent = reqs.filter((r) => r.result === "Allowed" && r.host === host && names.has(r.name));
  const week = sent.filter((r) => r.at > now - 7 * 86400);
  return {
    last: sent.reduce<number | null>((m, r) => (m === null || r.at > m ? r.at : m), null),
    week: week.length,
    agents: [...new Set(week.map((r) => r.agent).filter((a): a is string => !!a))].sort(),
  };
}

const sampleId = (name: string) => secrets.find((x) => x.name === name)?.id ?? "";

/** Sample bindings for the console without a control plane: two hosts with several secrets each. */
const sampleIdIn = (project: string, env: string, name: string) =>
  secrets.find((x) => x.project === project && x.env === env && x.name === name)?.id ?? "";
const stripe = (id: string, name: string, project: string, env: string): Binding => ({
  id,
  kind: "http",
  name,
  source: "catalog",
  spec: {
    secret_id: sampleIdIn(project, env, "STRIPE_SECRET_KEY"),
    origin: "https://api.stripe.com",
    header: "Authorization",
    template: "Bearer {secret}",
  },
});

export const useBindings = createStore<Binding[]>([
  stripe("b1", "stripe", "acme-api", "production"),
  stripe("b3", "stripe-staging", "acme-api", "staging"),
  stripe("b4", "stripe-billing", "billing", "production"),
  {
    id: "b5",
    kind: "http",
    name: "openai",
    source: "catalog",
    spec: {
      secret_id: sampleIdIn("acme-api", "production", "OPENAI_API_KEY"),
      origin: "https://api.openai.com",
      header: "Authorization",
      template: "Bearer {secret}",
    },
  },
  {
    id: "b6",
    kind: "http",
    name: "jira",
    source: "manual",
    spec: {
      secret_id: sampleId("JIRA_API_TOKEN"),
      origin: "https://acme.atlassian.net",
      auth: "basic",
      username: { secret_id: sampleId("JIRA_USER") },
    },
  },
  {
    id: "b7",
    kind: "http",
    name: "posthog",
    source: "first_use",
    spec: {
      secret_id: sampleId("POSTHOG_API_KEY"),
      origin: "https://us.i.posthog.com",
      header: "Authorization",
      template: "Bearer {secret}",
    },
  },
  {
    id: "b2",
    kind: "git",
    name: "github-acme",
    source: "manual",
    spec: {
      secret_id: sampleId("GITHUB_DEPLOY_TOKEN"),
      host: "github.com",
      repo_prefix: "acme",
      services: ["fetch", "push"],
    },
  },
]);
