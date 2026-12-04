import type { CorsOptions } from "@nestjs/common/interfaces/external/cors-options.interface.js";
import { z } from "zod";

const origins = (raw: string | undefined) =>
  (raw ?? "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
/** `scheme://host[:port]` with an http(s) scheme and nothing after the authority. */
const isOrigin = (o: string) => /^https?:\/\/[^/?#*@\s]+$/.test(o) && URL.canParse(o);

/**
 * CORS for the web console's origins (`LOCKSMITH_WEB_ORIGINS`, comma-separated; the Rust control plane reads the
 * same variable). Unset: no CORS header at all. No credentials mode: the API reads no cookie.
 */
export function corsFor(raw: string | undefined): CorsOptions | undefined {
  const list = origins(raw);
  if (!list.length) return undefined;
  return {
    origin: list,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["content-type", "authorization", "x-locksmith-dev-org", "x-locksmith-org"],
  };
}

// No defaults for secrets: a missing DATABASE_URL fails startup.
const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),
    DATABASE_URL: z.string().min(1),
    // Internal Rust core (audit, tokens, DEKs). The token is a secret: no default, never logged.
    LOCKSMITH_CORE_URL: z.url(),
    LOCKSMITH_CORE_SERVICE_TOKEN: z.string().min(1),
    // Gateway service token for /internal/v1 (Rust `LOCKSMITH_GATEWAY_SERVICE_TOKEN`): unset means every internal call is refused.
    LOCKSMITH_GATEWAY_SERVICE_TOKEN: z
      .string()
      .refine(
        (v) => v === "" || (v.trim() === v && Buffer.byteLength(v) >= 32),
        "at least 32 bytes, no surrounding whitespace",
      )
      .optional(),
    JOBS_DATABASE_URL: z.string().min(1).optional(),
    // Dev header auth (Rust `LOCKSMITH_DEV_AUTH`): "1" on, unset, "" or "0" off, anything else invalid.
    LOCKSMITH_DEV_AUTH: z.enum(["", "0", "1"]).optional(),
    LOCKSMITH_ALLOW_DEV_AUTH: z.enum(["", "0", "1"]).optional(),
    // Email (N1). SMTP when SMTP_HOST, SMTP_PORT and SMTP_FROM are set (Mailpit locally, any relay self-hosted);
    // else the SQS queue a mailer function reads (Locksmith Cloud: Resend); else no email channel. The SMTP
    // password is a secret: no default, never logged.
    SMTP_HOST: z.string().min(1).optional(),
    SMTP_PORT: z.coerce.number().int().min(1).max(65535).optional(),
    SMTP_FROM: z.string().min(3).optional(),
    SMTP_SECURE: z.enum(["", "0", "1"]).optional(),
    SMTP_USER: z.string().optional(),
    SMTP_PASSWORD: z.string().optional(),
    LOCKSMITH_MAIL_QUEUE_URL: z.url().optional(),
    AWS_REGION: z.string().optional(),
    // Where the console is, for the "Open in Locksmith" link in emails (no link when unset) and the agent sign-in
    // for MCP clients (issuer <console>/v1/oauth; off when unset).
    LOCKSMITH_CONSOLE_URL: z.url().optional(),
    // The agent sign-in's issuer when MCP clients reach it through another front door (the gateway's /v1/oauth).
    LOCKSMITH_OAUTH_ISSUER: z.url().optional(),
    // Exact origins only: a path, a wildcard or another scheme fails startup instead of widening the rule.
    LOCKSMITH_WEB_ORIGINS: z
      .string()
      .refine((v) => origins(v).every(isOrigin), "comma-separated origins (scheme://host[:port]), no path or wildcard")
      .optional(),
  })
  .refine((e) => !(e.LOCKSMITH_DEV_AUTH === "1" && e.NODE_ENV === "production" && e.LOCKSMITH_ALLOW_DEV_AUTH !== "1"), {
    path: ["LOCKSMITH_DEV_AUTH"],
    message: "dev auth is refused in production unless LOCKSMITH_ALLOW_DEV_AUTH=1 is also set",
  });

export type Env = z.infer<typeof envSchema>;

export function validateEnv(raw: Record<string, unknown>): Env {
  const parsed = envSchema.safeParse(raw);
  if (!parsed.success) {
    // Report names and reasons only, never values.
    const issues = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
    throw new Error(`invalid environment: ${issues.join("; ")}`);
  }
  return parsed.data;
}
