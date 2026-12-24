// The console's correlation id and where trace headers may go. `ls.session_id` is a random UUID per browser tab (kept
// in sessionStorage, never derived from a cookie or token) that the console sends in W3C `baggage` to its own API only,
// so the backend can put it on the request span and logs next to the user and org ids (design: "End-to-end tracing").

/** The baggage key the backend reads. */
export const SESSION_BAGGAGE_KEY = "ls.session_id";
const STORAGE_KEY = "ls.session_id";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A random UUID (v4). `crypto.randomUUID` exists only on https and localhost, and the console must open to say so. */
export function randomId(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

/**
 * This tab's session id: the one sessionStorage holds, or a new random UUID stored there. A browser that refuses
 * sessionStorage (private mode in some, a sandboxed frame) still gets one id for this page load.
 */
export function sessionId(
  storage: Pick<Storage, "getItem" | "setItem"> | undefined = globalThis.sessionStorage,
  random: () => string = randomId,
): string {
  try {
    const kept = storage?.getItem(STORAGE_KEY);
    if (kept && UUID.test(kept)) return kept;
  } catch {
    // Storage refused: fall through to a fresh id.
  }
  const id = random();
  try {
    storage?.setItem(STORAGE_KEY, id);
  } catch {
    // Not kept: the id lives as long as this page.
  }
  return id;
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Where trace headers and the session id may go, as Sentry's `tracePropagationTargets`: the console's own API and
 * nothing else. Same-origin calls are matched on their path (`/v1/...`, which `vite` and the image proxy to the API);
 * an API on another origin (`VITE_API_URL=https://api.example`) is matched on its whole origin and base path. Patterns
 * are anchored, so a third-party URL that merely contains our address never matches.
 */
export function apiTargets(apiBase: string | undefined, apiPrefix = "/v1/"): RegExp[] {
  const targets = [new RegExp(`^${escapeRegExp(apiPrefix)}`)];
  const base = (apiBase ?? "").replace(/\/+$/, "");
  if (/^https?:\/\//i.test(base)) {
    const u = new URL(base);
    const path = u.pathname.replace(/\/+$/, "");
    targets.push(new RegExp(`^${escapeRegExp(u.origin + path)}(?:/|$)`, "i"));
  }
  return targets;
}

/**
 * True when `url` matches `targets` the way Sentry matches them: the absolute URL against every pattern, and for a
 * same-origin request its path too. So the session id goes exactly where Sentry's trace headers go.
 */
export function matchesTargets(
  url: string,
  targets: RegExp[],
  here: string = globalThis.location?.href ?? "",
): boolean {
  let resolved: URL;
  try {
    resolved = here ? new URL(url, here) : new URL(url);
  } catch {
    return false;
  }
  const sameOrigin = here !== "" && resolved.origin === new URL(here).origin;
  return targets.some((t) => t.test(resolved.href) || (sameOrigin && t.test(resolved.pathname)));
}

/** `baggage` with `ls.session_id` added, keeping every other member (Sentry's `sentry-*` ones included). */
export function withSessionMember(baggage: string | null, id: string): string {
  const members = (baggage ?? "")
    .split(",")
    .map((m) => m.trim())
    .filter((m) => m && !m.startsWith(`${SESSION_BAGGAGE_KEY}=`));
  return [...members, `${SESSION_BAGGAGE_KEY}=${id}`].join(",");
}

/**
 * Wraps `inner` so every request to `targets` carries `baggage: ls.session_id=<id>`. Other requests (the sign-in
 * provider, a third party) go through untouched, so the id never leaves our origins.
 */
export function sessionBaggageFetch(inner: typeof fetch, targets: RegExp[], id: string): typeof fetch {
  return (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (!matchesTargets(url, targets)) return inner(input, init);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set("baggage", withSessionMember(headers.get("baggage"), id));
    return inner(input, { ...init, headers });
  };
}
