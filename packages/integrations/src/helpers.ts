// Small helpers the catalog entries share.
import { AGENT_ID_ENV, AGENT_SECRET_ENV, lit } from "./render";
import type { HttpServer, Server } from "./types";

/** The server when clients sign in the way `auth` says, else null. */
const signedInBy =
  <A extends HttpServer["auth"]>(auth: A) =>
  (s: Server): Extract<HttpServer, { auth: A }> | null =>
    s.transport === "http" && s.auth === auth ? (s as Extract<HttpServer, { auth: A }>) : null;

/** The server when it signs in through the browser, else null. */
export const oauth = signedInBy("oauth");

/** The server when code signs in to it as an agent of its own, else null. */
export const agent = signedInBy("agent");

/** The common `{ command, args }` or `{ url, headers }` entry most clients use; `urlKey` names the url field. */
export function entry(s: Server, urlKey: string, header: (env: string) => string): Record<string, unknown> {
  if (s.transport === "stdio") return { command: s.command, args: s.args };
  return s.auth === "token"
    ? { [urlKey]: s.url, headers: { Authorization: `Bearer ${header(s.tokenEnv)}` } }
    : { [urlKey]: s.url };
}

/** A shell argument in single quotes. */
export const sh = (v: string): string => (/^[\w@%+=:,./-]+$/.test(v) ? v : `'${v.replace(/'/g, `'\\''`)}'`);

type AgentServer = Extract<HttpServer, { auth: "agent" }>;

/** Python's `sign_in` with version 2 of the official MCP library. */
export const pythonSignIn = (t: AgentServer): string => `sign_in = ClientCredentialsAuth(
    ${lit(t.url)},
    issuer=${lit(t.issuer)},
    client_id=os.environ["${AGENT_ID_ENV}"],
    client_secret=os.environ["${AGENT_SECRET_ENV}"],
    scopes=["agent"],
)`;

/** Python's `sign_in` with version 1 of the official MCP library, for a framework that has not moved to version 2. */
export const pythonSignInV1 = (t: AgentServer): string => `class InMemory:
    """Keeps the 15-minute token while the program runs."""

    tokens = client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, client):
        self.client = client


sign_in = ClientCredentialsOAuthProvider(
    server_url=${lit(t.url)},
    issuer=${lit(t.issuer)},
    client_id=os.environ["${AGENT_ID_ENV}"],
    client_secret=os.environ["${AGENT_SECRET_ENV}"],
    storage=InMemory(),
)`;
