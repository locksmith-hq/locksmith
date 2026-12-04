import { z } from "zod";

// Documentation shapes of the agent sign-in routes (change c1-connect-agent), for openapi.nest.json.

export const OAuthMetadata = z.object({
  issuer: z.string(),
  authorization_endpoint: z.string(),
  token_endpoint: z.string(),
  registration_endpoint: z.string(),
  jwks_uri: z.string(),
  response_types_supported: z.array(z.string()),
  grant_types_supported: z.array(z.string()),
  code_challenge_methods_supported: z.array(z.string()),
  token_endpoint_auth_methods_supported: z.array(z.string()),
});

export const ClientRegistration = z.object({
  redirect_uris: z.array(z.string()),
  client_name: z.string().optional(),
  token_endpoint_auth_method: z.literal("none").optional(),
});

export const RegisteredClient = z.object({
  client_id: z.string(),
  client_id_issued_at: z.number().int(),
  client_name: z.string(),
  redirect_uris: z.array(z.string()),
  grant_types: z.array(z.string()),
  response_types: z.array(z.string()),
  token_endpoint_auth_method: z.literal("none"),
});

export const AuthorizeRequest = z.object({
  client_id: z.string(),
  redirect_uri: z.string(),
  code_challenge: z.string(),
  code_challenge_method: z.literal("S256").optional(),
  state: z.string().optional(),
  secret_ids: z.array(z.string()).optional(),
});

export const AuthorizeResult = z.object({
  redirect_to: z.string(),
  agent: z.object({ id: z.string(), name: z.string() }),
  granted: z.number().int(),
});

export const TokenRequest = z.object({
  grant_type: z.enum(["authorization_code", "refresh_token"]),
  code: z.string().optional(),
  code_verifier: z.string().optional(),
  redirect_uri: z.string().optional(),
  client_id: z.string().optional(),
  refresh_token: z.string().optional(),
});

export const TokenResult = z.object({
  access_token: z.string(),
  token_type: z.literal("Bearer"),
  expires_in: z.number().int(),
  refresh_token: z.string(),
});

export const Jwks = z.object({ keys: z.array(z.record(z.string(), z.unknown())) });
