import { z } from "zod";

/**
 * Gateway bindings as org data (change g1-multi-tenant-gateway, owner decision GW-1): which secret may go to which
 * upstream, and how the shared gateway injects it. The rules mirror the gateway's own checks
 * (`services/gateway/src/config.rs`, `git.rs`, `aws_policy.rs`) and are stricter where the shared gateway is: no
 * plain `http`, no private hosts, no fields the gateway does not know. The gateway validates the whole document
 * again, so a row that slipped past these rules would make the org's agents get `503`, never reach an upstream.
 *
 * Never a secret value: a template holds the `{secret}` placeholder, not the secret.
 */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const secretId = z
  .string()
  .regex(UUID)
  .transform((s) => s.toLowerCase());
/** The gateway's `valid_header_name`: ASCII letters, digits and hyphens. */
const header = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9-]+$/);
/** Exactly one `{secret}` and no control character. */
const template = z
  .string()
  .min(1)
  .max(512)
  .refine((t) => t.split("{secret}").length === 2, "must hold {secret} exactly once")
  // eslint-disable-next-line no-control-regex
  .refine((t) => !/[\u0000-\u001f\u007f-\u009f]/.test(t), "must not hold a control character");
const version = z.number().int().min(1).max(4_294_967_295);

/** A public `https` URL with a host and no credentials, query or fragment. */
function httpsUrl(s: string): URL | null {
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || !url.hostname || url.username || url.password || url.search || url.hash) return null;
  return url;
}

/** `https://host[:port]`: no path, no wildcard. */
const origin = z
  .string()
  .max(512)
  .refine((s) => {
    const url = httpsUrl(s);
    return url !== null && url.pathname === "/" && !s.includes("*");
  }, "must be an https origin with no path");

/** Relay (`binding` in the gateway's document). */
export const HttpSpec = z.strictObject({ secret_id: secretId, origin, header, template });

const segment = /^[A-Za-z0-9._-]+$/;
const repoPrefix = z
  .string()
  .max(201)
  .refine((s) => {
    const parts = s.split("/");
    return parts.length <= 2 && parts.every((p) => segment.test(p) && p !== "." && p !== "..");
  }, "must be owner or owner/repo");

/** Git over `/git/...` (`git_binding`). `plain_http` and private hosts are not offered. */
export const GitSpec = z.strictObject({
  secret_id: secretId,
  host: z
    .string()
    .min(1)
    .max(253)
    .regex(/^[a-z0-9.-]+$/),
  repo_prefix: repoPrefix,
  services: z
    .array(z.enum(["fetch", "push"]))
    .min(1)
    .refine((s) => new Set(s).size === s.length, "must not repeat a service"),
  port: z.number().int().min(1).max(65_535).optional(),
  version: version.optional(),
});

/** AWS credential vending (`aws_binding`). */
export const AwsSpec = z.strictObject({
  secret_id: secretId,
  role_arn: z
    .string()
    .max(600)
    .regex(/^arn:aws[a-z-]*:iam::\d{12}:role\/[A-Za-z0-9+=,.@_/-]{1,512}$/),
  region: z
    .string()
    .max(32)
    .regex(/^[a-z0-9]+(?:-[a-z0-9]+)+$/),
  external_id: z
    .string()
    .min(2)
    .max(1224)
    // eslint-disable-next-line no-control-regex
    .refine((t) => !/[\u0000-\u001f\u007f-\u009f]/.test(t), "must not hold a control character")
    .optional(),
  vend: z.boolean().optional(),
  unrestricted: z.boolean().optional(),
  max_duration_secs: z.number().int().min(900).max(3600).optional(),
  version: version.optional(),
});

const decision = z.enum(["allow", "hide", "deny", "hold"]);
const toolName = /^[A-Za-z0-9_.-]{1,128}$/;

/** An upstream MCP server at `/mcp/upstream/{name}` (`mcp_upstream`); its name is the binding's name. */
export const McpSpec = z.strictObject({
  url: z
    .string()
    .max(2048)
    .refine((s) => httpsUrl(s) !== null, "must be an https URL with no credentials, query or fragment"),
  secret_id: secretId,
  header,
  template,
  default: decision.optional(),
  version: version.optional(),
  tools: z
    .record(z.string(), decision)
    .refine((t) => Object.keys(t).every((k) => toolName.test(k)), "tool names must match [A-Za-z0-9_.-]{1,128}")
    .refine((t) => Object.keys(t).length <= 500, "at most 500 tool rules")
    .optional(),
});

const BINDING_KINDS = ["http", "git", "aws", "mcp"] as const;
export type BindingKind = (typeof BINDING_KINDS)[number];

const SPECS = { http: HttpSpec, git: GitSpec, aws: AwsSpec, mcp: McpSpec } as const;

/** Unique in the org; for `mcp` it is also the upstream's path segment. */
const name = z.string().regex(/^[a-z0-9][a-z0-9-]{0,31}$/);

export const NewGatewayBinding = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("http"), name, spec: HttpSpec }),
  z.strictObject({ kind: z.literal("git"), name, spec: GitSpec }),
  z.strictObject({ kind: z.literal("aws"), name, spec: AwsSpec }),
  z.strictObject({ kind: z.literal("mcp"), name, spec: McpSpec }),
]);
export type NewGatewayBinding = z.infer<typeof NewGatewayBinding>;

/** A replacement: the kind is fixed when the binding is made. */
export const GatewayBindingUpdate = z.strictObject({ name, spec: z.record(z.string(), z.unknown()) });

/** Parse `spec` as `kind`'s spec. */
export function parseSpec(kind: BindingKind, spec: unknown): Record<string, unknown> {
  return SPECS[kind].parse(spec) as Record<string, unknown>;
}

export const GatewayBinding = z.object({
  id: z.string(),
  kind: z.enum(BINDING_KINDS),
  name: z.string(),
  spec: z.record(z.string(), z.unknown()),
  created_at: z.string(),
  updated_at: z.string(),
});
export type GatewayBinding = z.infer<typeof GatewayBinding>;

export const GatewayBindingList = z.object({ items: z.array(GatewayBinding) });
export const GatewayBindingParams = z.object({ binding_id: z.string() });

/** What `GET /internal/v1/gateway/org-bindings` serves: the gateway's bindings document, as JSON. */
export const OrgBindingsDocument = z.object({
  org_id: z.string(),
  binding: z.array(z.record(z.string(), z.unknown())),
  git_binding: z.array(z.record(z.string(), z.unknown())),
  aws_binding: z.array(z.record(z.string(), z.unknown())),
  mcp_upstream: z.array(z.record(z.string(), z.unknown())),
});
export type OrgBindingsDocument = z.infer<typeof OrgBindingsDocument>;
