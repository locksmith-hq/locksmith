import { z } from "zod";

export interface Agent {
  id: string;
  name: string;
  description: string;
  created_at: string;
  updated_at: string;
}

export interface GrantScope {
  actions: string[];
  resources: string[];
  max_duration_secs?: number;
}

export interface AgentGrant {
  id: string;
  agent_id: string;
  secret_id: string;
  secret_name: string;
  mode: "relay" | "delegate";
  scope: GrantScope | null;
  expires_at: string | null;
  created_at: string;
}

/** Rust `NewAgent` (`deny_unknown_fields`). */
export const NewAgent = z.strictObject({ name: z.string(), description: z.string().optional() });

/**
 * Rust `GrantScope` (`deny_unknown_fields`, every field defaulted); `max_duration_secs` is a `u32`. Defaults and
 * range checks are transforms and refines, so the generated request schema holds no `default`, `pattern` or
 * bound that the frozen contract lacks (like Rust's `format: uuid`, which the comparison drops).
 */
const Scope = z.strictObject({
  actions: z
    .array(z.string())
    .optional()
    .transform((v) => v ?? []),
  resources: z
    .array(z.string())
    .optional()
    .transform((v) => v ?? []),
  max_duration_secs: z
    .number()
    .int()
    .min(0)
    .refine((v) => v <= 4_294_967_295)
    .nullish(),
});

const UUID = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i;

/** Rust `NewAgentGrant`. */
export const NewAgentGrant = z.strictObject({
  secret_id: z
    .string()
    .refine((v) => UUID.test(v))
    .transform((v) => v.toLowerCase()),
  mode: z
    .enum(["relay", "delegate"])
    .optional()
    .transform((v) => v ?? "relay"),
  scope: Scope.nullish(),
  expires_at: z
    .string()
    .refine((v) => z.iso.datetime({ offset: true }).safeParse(v).success)
    .nullish(),
});
export type NewAgentGrant = z.infer<typeof NewAgentGrant>;

/** Response schemas, for the OpenAPI registry (Rust `Agent`, `AgentEnrollment`, `AgentGrant`, `AgentToken`). */
export const AgentSchema = z.object({
  id: z.string(),
  name: z.string(),
  description: z.string(),
  created_at: z.string(),
  updated_at: z.string(),
});
export const AgentEnrollmentSchema = z.object({
  agent: AgentSchema,
  enrollment_secret: z.string().meta({ readOnly: true }),
});
const GrantScopeSchema = z.object({
  actions: z.array(z.string()).optional(),
  resources: z.array(z.string()).optional(),
  max_duration_secs: z.number().int().min(0).nullable().optional(),
});
export const AgentGrantSchema = z.object({
  id: z.string(),
  agent_id: z.string(),
  secret_id: z.string(),
  secret_name: z.string(),
  mode: z.enum(["relay", "delegate"]),
  scope: GrantScopeSchema.nullable().optional(),
  expires_at: z.string().nullable().optional(),
  created_at: z.string(),
});
export const AgentParams = z.object({ agent_id: z.string() });
export const AgentGrantParams = z.object({ agent_id: z.string(), grant_id: z.string() });

/** Rust `AgentTokenRequest` (`deny_unknown_fields`). */
export const AgentTokenRequest = z.strictObject({ enrollment_secret: z.string().meta({ writeOnly: true }) });
export const AgentTokenSchema = z.object({
  access_token: z.string().meta({ readOnly: true }),
  token_type: z.string(),
  expires_in: z.number().int().min(0),
  expires_at: z.string(),
});
