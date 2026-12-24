// Small helpers the catalog entries share.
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
