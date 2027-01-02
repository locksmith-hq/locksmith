// The form that adds or changes a server.
import type {
  McpCatalogEntry,
  McpDefaultAccess,
  McpGrantMax,
  McpProbe,
  McpRegistryServer,
  McpServer,
  McpServerPatch,
  NewMcpServer,
} from "@locksmith/control-plane-client";
import { SUGGESTED_DEFAULTS, sameDefaults } from "./rules";

/** A slug for a server's address on the gateway (`/mcp/upstream/<slug>`): lower case, digits and dashes, 32 at most. */
export function slugify(name: string, taken: readonly string[] = []): string {
  const base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 28)
      .replace(/-+$/, "") || "server";
  if (!taken.includes(base)) return base;
  for (let i = 2; ; i++) if (!taken.includes(`${base}-${i}`)) return `${base}-${i}`;
}
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** A custom server's address: https, with no credentials, query or fragment. */
function urlProblem(url: string): string | undefined {
  let u: URL;
  try {
    u = new URL(url.trim());
  } catch {
    return "Enter the server's full address, starting with https://.";
  }
  if (u.protocol !== "https:") return "The address must start with https://.";
  if (u.username || u.password) return "Leave the sign-in out of the address. Pick a secret below instead.";
  if (u.search || u.hash) return "Leave out the part after ? or #.";
  return undefined;
}

/** A header template must hold `{secret}` exactly once. */
function templateProblem(template: string): string | undefined {
  const n = template.split("{secret}").length - 1;
  if (n === 0) return "Put {secret} where the key goes.";
  if (n > 1) return "Use {secret} only once.";
  return undefined;
}

/** The connect form, as typed. */
export interface ServerForm {
  catalogKey: string | null;
  displayName: string;
  slug: string;
  url: string;
  auth: McpServer["auth"];
  /** The finished OAuth sign-in to save the server with; "" while there is none, or the saved one stays. */
  flowId: string;
  /** The address the OAuth sign-in is for: signing in at one address says nothing about another. */
  signedInUrl: string;
  secretId: string;
  secretVersion: number | null;
  header: string;
  template: string;
  grantMax: McpGrantMax;
  /** What agents get on a tool no exception covers. */
  defaults: McpDefaultAccess;
  /** A custom server's uploaded logo, as a data URL. A catalog server's logo comes with the console. */
  icon: string | null;
  /** The server may ask the agent's user to fill in a form. */
  forms: boolean;
  /** The server may send the agent's user to a page on one of `linkHosts`. */
  links: boolean;
  /** `example.com` or `*.example.com`, one per line or comma-separated. */
  linkHosts: string;
  /** Serve skills whose files have no digests to check. */
  dynamicSkills: boolean;
}

export type SignInChoice = McpServer["auth"];

/**
 * The ways to sign in to a catalog server, the one to start with first: each user's own account where the server has
 * OAuth. One that takes a key registers no client by itself, so OAuth comes last there: it needs a client ID.
 */
export function signInChoices(
  e: Pick<McpCatalogEntry, "auth" | "oauth" | "oauth_only" | "credential_optional">,
): SignInChoice[] {
  if (e.oauth_only) return ["oauth"];
  if (e.auth === "none") return ["none"];
  const own: SignInChoice[] = ["secret_header", ...(e.credential_optional ? (["none"] as const) : [])];
  return e.oauth ? ["oauth", ...own] : [...own, "oauth"];
}

export const formFromCatalog = (e: McpCatalogEntry | null, taken: readonly string[] = []): ServerForm => ({
  catalogKey: e?.catalog_key ?? null,
  displayName: e?.display_name ?? "",
  slug: e ? slugify(e.catalog_key, taken) : "",
  url: e?.url ?? "",
  auth: e ? signInChoices(e)[0]! : "oauth",
  flowId: "",
  signedInUrl: "",
  secretId: "",
  secretVersion: null,
  header: e?.header ?? "Authorization",
  template: e?.template ?? "Bearer {secret}",
  grantMax: "read",
  defaults: SUGGESTED_DEFAULTS,
  icon: null,
  forms: true,
  links: false,
  linkHosts: "",
  dynamicSkills: false,
});

/** The form for a server from the MCP Registry: a custom server with its address, header and logo filled in. */
export const formFromRegistry = (e: McpRegistryServer, taken: readonly string[] = []): ServerForm => ({
  ...formFromCatalog(null, taken),
  displayName: e.title,
  slug: slugify(e.title, taken),
  url: e.url,
  auth: e.header ? "secret_header" : "oauth",
  header: e.header ?? "Authorization",
  template: !e.header || e.header.toLowerCase() === "authorization" ? "Bearer {secret}" : "{secret}",
  icon: e.icon,
});

/** The form for an address the gateway tried: a custom server with what the try and the MCP Registry found. */
export const formFromProbe = (p: McpProbe, taken: readonly string[] = []): ServerForm => {
  const base = p.registry ? formFromRegistry(p.registry, taken) : formFromCatalog(null, taken);
  return {
    ...base,
    displayName: p.display_name,
    slug: taken.includes(p.slug) ? slugify(p.display_name, taken) : p.slug,
    url: p.url,
    auth: p.sign_in === "none" ? "none" : p.sign_in === "oauth" ? "oauth" : "secret_header",
  };
};

export const formFromServer = (s: McpServer): ServerForm => ({
  catalogKey: s.catalog_key,
  displayName: s.display_name,
  slug: s.slug,
  url: s.url,
  auth: s.auth,
  flowId: "",
  signedInUrl: s.auth === "oauth" ? s.url : "",
  secretId: s.secret_id ?? "",
  secretVersion: s.secret_version,
  header: s.header ?? "Authorization",
  template: s.template ?? "Bearer {secret}",
  grantMax: s.project_grant_max,
  defaults: s.default_access,
  icon: s.icon,
  forms: s.user_input.forms,
  links: s.user_input.links,
  linkHosts: s.user_input.link_domains.join("\n"),
  dynamicSkills: s.user_input.dynamic_skills,
});

/** The form's address has a finished OAuth sign-in. */
export const signedIn = (f: ServerForm) => f.signedInUrl !== "" && f.signedInUrl === f.url.trim();

export type FormField = "displayName" | "slug" | "url" | "signIn" | "secret" | "header" | "template" | "linkHosts";

/** The hosts as typed: trimmed, lower-cased, without blanks or repeats, in order. */
const hostsOf = (text: string): string[] => [
  ...new Set(
    text
      .split(/[\s,]+/)
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
  ),
];

const HOST_LABEL = /^(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** `example.com` or `*.example.com`, as the API takes it. */
const validLinkHost = (h: string) => {
  const host = h.startsWith("*.") ? h.slice(2) : h;
  return host.length <= 253 && host.includes(".") && host.split(".").every((l) => HOST_LABEL.test(l));
};

/** What is wrong with the form, by field. A catalog server's address and slug come from the catalog. */
export function formProblems(f: ServerForm, editing = false): Partial<Record<FormField, string>> {
  const out: Partial<Record<FormField, string>> = {};
  if (!f.displayName.trim()) out.displayName = "Give it a name.";
  if (!editing && !SLUG_RE.test(f.slug))
    out.slug = "Lower-case letters, digits and dashes, up to 32, starting with a letter or digit.";
  if (!f.catalogKey) {
    const p = urlProblem(f.url);
    if (p) out.url = p;
  }
  if (f.auth === "oauth" && !signedIn(f)) out.signIn = "Sign in first.";
  if (f.auth === "secret_header") {
    if (!f.secretId) out.secret = "Pick the secret to sign in with.";
    if (!f.header.trim()) out.header = "Name the header.";
    const t = templateProblem(f.template);
    if (t) out.template = t;
  }
  const hosts = hostsOf(f.linkHosts);
  const bad = hosts.find((h) => !validLinkHost(h));
  if (bad) out.linkHosts = `${bad} is not a host name like example.com or *.example.com.`;
  else if (hosts.length > 50) out.linkHosts = "At most 50 hosts.";
  else if (f.links && hosts.length === 0) out.linkHosts = "Name the hosts links may open.";
  return out;
}

const credentialOf = (f: ServerForm): NewMcpServer["credential"] =>
  f.auth === "none"
    ? { auth: "none" }
    : f.auth === "oauth"
      ? { auth: "oauth", flow_id: f.flowId }
      : {
          auth: "secret_header",
          secret_id: f.secretId,
          ...(f.secretVersion ? { secret_version: f.secretVersion } : {}),
          header: f.header.trim(),
          template: f.template,
        };

/** The create body. A catalog server sends its key and no URL. */
export const newServerBody = (f: ServerForm): NewMcpServer => ({
  slug: f.slug,
  display_name: f.displayName.trim(),
  ...(f.catalogKey ? { catalog_key: f.catalogKey } : { url: f.url.trim(), ...(f.icon ? { icon: f.icon } : {}) }),
  credential: credentialOf(f),
  project_grant_max: f.grantMax,
  default_access: f.defaults,
});

/** Only what changed. The credential goes whole, or not at all. */
export function serverPatch(old: McpServer, f: ServerForm): McpServerPatch {
  const p: McpServerPatch = {};
  if (f.displayName.trim() !== old.display_name) p.display_name = f.displayName.trim();
  if (!old.catalog_key && f.url.trim() !== old.url) p.url = f.url.trim();
  if (f.grantMax !== old.project_grant_max) p.project_grant_max = f.grantMax;
  if (!sameDefaults(f.defaults, old.default_access)) p.default_access = f.defaults;
  const was = formFromServer(old);
  const credChanged =
    f.auth !== old.auth ||
    (f.auth === "oauth" && f.flowId !== "") ||
    (f.auth === "secret_header" &&
      (f.secretId !== was.secretId ||
        f.secretVersion !== was.secretVersion ||
        f.header.trim() !== was.header ||
        f.template !== was.template));
  if (credChanged) p.credential = credentialOf(f);
  const hosts = hostsOf(f.linkHosts);
  const was_ = old.user_input;
  if (
    f.forms !== was_.forms ||
    f.links !== was_.links ||
    f.dynamicSkills !== was_.dynamic_skills ||
    hosts.length !== was_.link_domains.length ||
    hosts.some((h) => !was_.link_domains.includes(h))
  )
    p.user_input = { forms: f.forms, links: f.links, link_domains: hosts, dynamic_skills: f.dynamicSkills };
  return p;
}
