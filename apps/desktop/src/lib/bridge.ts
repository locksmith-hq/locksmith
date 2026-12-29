// The only module that talks to the Rust side. No token and no secret value ever comes through it.
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { createLocksmith } from "@locksmith/sdk";

/** The user's sign-in as the window knows it. */
export interface Session {
  signed_in: boolean;
  /** The Locksmith server signed in to. */
  server: string | null;
  /** The workspace shown (its public id); null until one is chosen. */
  workspace: string | null;
}

/** What a command answers when it fails (`src-tauri/src/error.rs`). `message` is for the user. */
export interface CommandError {
  kind: "bad_request" | "denied" | "signed_out" | "unavailable";
  message: string;
}

/** The text to show for anything a command or a request threw. */
export const messageOf = (e: unknown): string =>
  e && typeof e === "object" && "message" in e && typeof e.message === "string"
    ? e.message
    : "Something went wrong. Try again.";

// The dev server in a plain browser only. `vite build` drops each branch behind `import.meta.env.DEV`, so the sample data
// is not in the shipped app.
const inBrowser = () => !("__TAURI_INTERNALS__" in window);

/** Calls a command. A part's command is `plugin:<part>|<command>`. */
export const call = <T>(command: string, args?: Record<string, unknown>): Promise<T> =>
  import.meta.env.DEV && inBrowser()
    ? import("./sample").then((m) => m.call<T>(command, args))
    : invoke<T>(command, args);

/** Hears an event from Rust until the returned function is called. */
export function on<T>(event: string, fn: (payload: T) => void): () => void {
  if (import.meta.env.DEV && inBrowser()) return () => {};
  const stop = listen<T>(event, (e) => fn(e.payload));
  return () => void stop.then((f) => f());
}

let whose = "";
let memory = new Map<string, unknown>();
/**
 * What pages remember between two visits, so that they show at once. Another user or workspace starts with nothing. An
 * answer that takes a while goes in the map that was there when it was asked for, never in another user's.
 */
export const remembered = () => memory;
export function forget() {
  memory = new Map();
}
function of(s: Session): Session {
  const now = JSON.stringify([s.signed_in, s.server, s.workspace]);
  if (now !== whose) forget();
  whose = now;
  return s;
}

export const session = () => call<Session>("session").then(of);
/** The server the company set for this computer, if it did. Signing in always goes there. */
export const managedServer = () => call<string | null>("plugin:settings|managed_server");
/** The way to sign in the user chose; none leaves it to the sign-in page. `sso` holds the user's work email. */
export type Way = "github" | "google" | "email" | { sso: string };
export const signIn = (server: string, way?: Way) => call<Session>("sign_in", { server, way: way ?? null }).then(of);
/** Stops a sign-in that waits for the browser: its `signIn` fails. */
export const cancelSignIn = () => call<void>("cancel_sign_in");
export const signOut = () => call<Session>("sign_out").then(of);
export const chooseWorkspace = (id: string) => call<Session>("choose_workspace", { id }).then(of);

const ORIGIN = "http://api.invalid";

/**
 * Why the server lets this sign-in no further: it wants a two-factor code first, or the workspace does not accept how
 * the user signed in or the network they are on.
 */
export type Gate = { why: "code" } | { why: "method" | "network"; message: string };

const GATES: Record<string, Gate["why"]> = {
  "urn:locksmith:problem:second-step-required": "code",
  "urn:locksmith:problem:sign-in-method-not-allowed": "method",
  "urn:locksmith:problem:network-not-allowed": "network",
};
const listeners = new Set<(gate: Gate) => void>();

/** Hears of a gate until the returned function is called. */
export function onGate(fn: (gate: Gate) => void): () => void {
  listeners.add(fn);
  return () => void listeners.delete(fn);
}

function gateOf(body: string): Gate | undefined {
  try {
    const p = JSON.parse(body) as { type?: string; detail?: string; title?: string };
    const why = GATES[p.type ?? ""];
    return why && { why, message: p.detail ?? p.title ?? "" };
  } catch {
    return undefined;
  }
}

/**
 * The Locksmith API, typed. Rust sends each request with the user's sign-in and workspace, and refuses what the
 * window may not ask for (`src-tauri/src/api.rs`).
 */
export const api = createLocksmith({
  baseUrl: ORIGIN,
  token: () => undefined,
  fetch: async (input) => {
    const r = input as Request; // openapi-fetch always passes a Request
    const body = (await r.text()) || null;
    const a = await call<{ status: number; body: string }>("api", {
      method: r.method,
      path: r.url.slice(ORIGIN.length),
      body,
    });
    const gate = a.status === 403 && gateOf(a.body);
    if (gate) listeners.forEach((fn) => fn(gate));
    return new Response(a.body || null, { status: a.status, headers: { "content-type": "application/json" } });
  },
});
