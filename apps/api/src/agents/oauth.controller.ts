import { Body, Controller, Get, HttpCode, Inject, Post, Res, UseGuards } from "@nestjs/common";
import type { CoreClient } from "@locksmith/core-client";
import type { Response } from "express";
import { z } from "zod";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { CORE_CLIENT } from "../core/core.tokens.js";
import { ProblemException } from "../platform/problem.js";
import { RegistrationError, register } from "./oauth-clients.js";
import { OAuthError, OAuthService } from "./oauth.service.js";

/**
 * The agent sign-in for MCP clients (change c1-connect-agent): an OAuth 2.1 authorization server whose access
 * token is the gateway's agent token, so any MCP client signs its agent in to the gateway's `/mcp` with no setup.
 *
 * - Issuer `<console>/v1/oauth` (`LOCKSMITH_CONSOLE_URL`; unset: the routes answer 404). Its metadata is served
 *   at every place an MCP client looks (RFC 8414 path insertion, OpenID Connect discovery inserted and appended).
 * - The authorization endpoint is the console's Connect page (`<console>/connect`): the person signs in, sees the
 *   client and approves; the page calls `POST /v1/oauth/authorize` as the person and follows its redirect.
 * - Registration (RFC 7591) is open and stores nothing: see `oauth-clients.ts`.
 * - Tokens: authorization code with PKCE S256, and refresh. Public clients only.
 */
function consoleUrl(): string | null {
  const raw = process.env["LOCKSMITH_CONSOLE_URL"];
  if (!raw) return null;
  return raw.replace(/\/+$/, "");
}

/**
 * The issuer: `<console>/v1/oauth`, or `LOCKSMITH_OAUTH_ISSUER` when MCP clients reach these routes through another
 * front door (Locksmith Cloud: the gateway, `<gateway>/v1/oauth`, because the API itself is not public there).
 */
export function issuer(): string | null {
  const c = consoleUrl();
  if (!c) return null;
  const own = process.env["LOCKSMITH_OAUTH_ISSUER"]?.trim().replace(/\/+$/, "");
  return own || `${c}/v1/oauth`;
}

function metadata() {
  const c = consoleUrl();
  const iss = issuer();
  if (!c || !iss) throw new ProblemException("not-found");
  return {
    issuer: iss,
    authorization_endpoint: `${c}/connect`,
    token_endpoint: `${iss}/token`,
    registration_endpoint: `${iss}/register`,
    jwks_uri: `${iss}/jwks.json`,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    authorization_response_iss_parameter_supported: true,
    // OpenID Connect discovery fields, for clients that read that document: no ID token is ever issued.
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["EdDSA"],
    scopes_supported: ["agent"],
  };
}

const NoStore = (res: Response) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The Connect page's approval, as the signed-in person. */
const Authorize = z.strictObject({
  client_id: z.string().max(4096),
  redirect_uri: z.string().max(2048),
  code_challenge: z.string().max(128),
  code_challenge_method: z.string().max(16).default("S256"),
  state: z.string().max(1024).optional(),
  secret_ids: z.array(z.string().regex(UUID)).max(200).optional(),
});

@Controller()
export class OAuthMetadataController {
  @Get([
    "v1/oauth/.well-known/oauth-authorization-server",
    "v1/oauth/.well-known/openid-configuration",
    ".well-known/oauth-authorization-server/v1/oauth",
    ".well-known/openid-configuration/v1/oauth",
  ])
  meta(@Res({ passthrough: true }) res: Response) {
    res.setHeader("Cache-Control", "public, max-age=300");
    return metadata();
  }
}

@Controller("v1/oauth")
export class OAuthController {
  constructor(
    @Inject(OAuthService) private readonly svc: OAuthService,
    @Inject(CORE_CLIENT) private readonly core: CoreClient,
  ) {}

  /** RFC 7591 dynamic registration. Open: a client id describes the client and grants nothing. */
  @Post("register")
  @HttpCode(201)
  reg(@Body() body: unknown, @Res() res: Response) {
    if (!issuer()) throw new ProblemException("not-found");
    NoStore(res);
    try {
      const { clientId, client } = register(body);
      res.status(201).json({
        client_id: clientId,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_name: client.name,
        redirect_uris: client.redirectUris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      });
    } catch (e) {
      if (!(e instanceof RegistrationError)) throw e;
      res.status(400).json({ error: e.code, error_description: e.description });
    }
  }

  /** The Connect page's Allow: makes the client's agent, grants it secrets and returns where to send the person. */
  @Post("authorize")
  @HttpCode(200)
  @UseGuards(OrgBindingGuard)
  async authorize(@Body() body: unknown, @Res({ passthrough: true }) res: Response) {
    const iss = issuer();
    if (!iss) throw new ProblemException("not-found");
    const a = Authorize.parse(body);
    NoStore(res);
    return this.svc.approve({
      clientId: a.client_id,
      redirectUri: a.redirect_uri,
      codeChallenge: a.code_challenge,
      codeChallengeMethod: a.code_challenge_method,
      state: a.state,
      secretIds: a.secret_ids,
      issuer: iss,
    });
  }

  /** RFC 6749 token endpoint (form or JSON body). Errors are OAuth error objects, never request data. */
  @Post("token")
  async token(@Body() body: unknown, @Res() res: Response) {
    NoStore(res);
    if (!issuer()) throw new ProblemException("not-found");
    const b = (typeof body === "object" && body !== null ? body : {}) as Record<string, unknown>;
    try {
      const grant = b["grant_type"];
      const out =
        grant === "authorization_code"
          ? await this.svc.exchange({
              code: b["code"],
              verifier: b["code_verifier"],
              redirectUri: b["redirect_uri"],
              clientId: b["client_id"],
            })
          : grant === "refresh_token"
            ? await this.svc.refresh(b["refresh_token"])
            : (() => {
                throw new OAuthError("unsupported_grant_type", "use authorization_code or refresh_token");
              })();
      res.status(200).json(out);
    } catch (e) {
      if (!(e instanceof OAuthError)) throw e;
      res.status(e.status).json({ error: e.code, error_description: e.description });
    }
  }

  /** The agent-token keys under the issuer, as the metadata's `jwks_uri` names them. */
  @Get("jwks.json")
  async jwks(@Res({ passthrough: true }) res: Response) {
    let keys: unknown[];
    try {
      keys = (await this.core.getAgentTokenJwks()).keys;
    } catch (e) {
      if ((e as { status?: number }).status !== 503) throw new ProblemException("unavailable");
      keys = [];
    }
    res.setHeader("Cache-Control", "public, max-age=60");
    return { keys };
  }
}
