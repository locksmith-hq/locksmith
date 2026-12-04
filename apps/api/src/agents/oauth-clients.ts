import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * OAuth 2.1 clients of the agent sign-in (change c1-connect-agent): any MCP client (Claude Code, the Claude app,
 * Cursor...) registers itself (RFC 7591) and signs its agent in through the console, with no setup by anyone.
 *
 * A client is public (no secret) and is not stored: its id carries its name and redirect URIs, so a client id is
 * only a self-description. That is safe because anyone may register any public client anyway; what protects the
 * person is the console's Allow page (it names the client and where it sends the person back) and PKCE.
 */

const CLIENT_PREFIX = "lsc_";
const CODE_PREFIX = "lsac_";
const MAX_URIS = 8;
const MAX_URI = 512;
const MAX_NAME = 64;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface OAuthClient {
  name: string;
  redirectUris: string[];
}

/** Why a registration was refused (RFC 7591 section 3.2.2 codes). */
export class RegistrationError extends Error {
  constructor(
    readonly code: "invalid_redirect_uri" | "invalid_client_metadata",
    readonly description: string,
  ) {
    super(description);
  }
}

/** A redirect URI a public client may use: https anywhere, or http on a loopback host (RFC 8252 section 7.3). */
export function validRedirectUri(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length > MAX_URI || !URL.canParse(raw)) return false;
  const u = new URL(raw);
  if (u.hash || u.username || u.password) return false;
  if (u.protocol === "https:") return true;
  return u.protocol === "http:" && LOOPBACK.has(u.hostname);
}

/** A printable client name; a missing one is "MCP client". */
export function clientName(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "") return "MCP client";
  if (typeof raw !== "string") throw new RegistrationError("invalid_client_metadata", "client_name must be a string");
  // Printable characters only, collapsed spaces: the name is shown on the Allow page and names the agent.
  const name = raw
    .replace(/[\p{C}]/gu, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_NAME);
  return name || "MCP client";
}

/** RFC 7591 registration: validates the metadata and makes the client id. */
export function register(body: unknown): { clientId: string; client: OAuthClient } {
  const b = (typeof body === "object" && body !== null ? body : {}) as Record<string, unknown>;
  const uris = b["redirect_uris"];
  if (!Array.isArray(uris) || uris.length === 0 || uris.length > MAX_URIS)
    throw new RegistrationError("invalid_redirect_uri", `redirect_uris must list 1 to ${MAX_URIS} URIs`);
  if (!uris.every(validRedirectUri))
    throw new RegistrationError("invalid_redirect_uri", "each redirect URI must be https, or http on a loopback host");
  const auth = b["token_endpoint_auth_method"];
  if (auth !== undefined && auth !== "none")
    throw new RegistrationError("invalid_client_metadata", "only public clients (token_endpoint_auth_method none)");
  const client = { name: clientName(b["client_name"]), redirectUris: [...new Set(uris as string[])] };
  return { clientId: encodeClient(client), client };
}

export function encodeClient(c: OAuthClient): string {
  return CLIENT_PREFIX + Buffer.from(JSON.stringify({ n: c.name, r: c.redirectUris })).toString("base64url");
}

/** The client a client id describes, or null when it is not one this server made. */
export function decodeClient(clientId: unknown): OAuthClient | null {
  if (typeof clientId !== "string" || !clientId.startsWith(CLIENT_PREFIX) || clientId.length > 4096) return null;
  try {
    const v = JSON.parse(Buffer.from(clientId.slice(CLIENT_PREFIX.length), "base64url").toString("utf8")) as {
      n?: unknown;
      r?: unknown;
    };
    if (typeof v.n !== "string" || !Array.isArray(v.r) || v.r.length === 0 || v.r.length > MAX_URIS) return null;
    if (!v.r.every(validRedirectUri)) return null;
    return { name: clientName(v.n), redirectUris: v.r as string[] };
  } catch {
    return null;
  }
}

/**
 * Whether `uri` is one of the client's redirect URIs: exact, except that a loopback URI may use any port
 * (RFC 8252 section 7.3: native apps listen on an ephemeral port).
 */
export function redirectAllowed(client: OAuthClient, uri: unknown): uri is string {
  if (!validRedirectUri(uri)) return false;
  const u = new URL(uri);
  return client.redirectUris.some((r) => {
    if (r === uri) return true;
    const reg = new URL(r);
    if (!(LOOPBACK.has(reg.hostname) && LOOPBACK.has(u.hostname))) return false;
    return (
      reg.protocol === u.protocol &&
      reg.hostname === u.hostname &&
      reg.pathname === u.pathname &&
      reg.search === u.search
    );
  });
}

/** A new authorization code: `lsac_` + base64url(org id (16 bytes) || random (32 bytes)). */
export function newCode(orgId: string): { code: string; hash: string } {
  const org = Buffer.from(orgId.replace(/-/g, ""), "hex");
  const code = CODE_PREFIX + Buffer.concat([org, randomBytes(32)]).toString("base64url");
  return { code, hash: sha256Hex(code) };
}

/** The org a code was made in (routing only: not secret), or null when the code is malformed. */
export function codeOrg(code: unknown): string | null {
  if (typeof code !== "string" || !code.startsWith(CODE_PREFIX) || code.length > 128) return null;
  const body = code.slice(CODE_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) return null;
  const raw = Buffer.from(body, "base64url");
  if (raw.length !== 48) return null;
  const h = raw.subarray(0, 16).toString("hex");
  const id = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  return UUID.test(id) ? id : null;
}

export function sha256Hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

/** An S256 code challenge: base64url of a SHA-256, 43 characters. */
export const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

/** RFC 7636 S256: the verifier is 43 to 128 unreserved characters and hashes to the challenge. */
export function pkceMatches(verifier: unknown, challenge: string): boolean {
  if (typeof verifier !== "string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  const got = Buffer.from(createHash("sha256").update(verifier).digest("base64url"));
  const want = Buffer.from(challenge);
  return got.length === want.length && timingSafeEqual(got, want);
}
