// One connection to the API.
import type { DiagnosticLogFilter } from "./types";
import { LocksmithError, createLocksmith, paginate, unwrap } from "@locksmith/sdk";
import { ApiError } from "./error";

/** The diagnostics filters as query values: lists joined with commas, empty ones left out. */
export function diagnosticQuery(filter: DiagnosticLogFilter): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(filter))
    if (Array.isArray(v) ? v.length : v) out[k] = Array.isArray(v) ? v.join(",") : String(v);
  return out;
}

/**
 * Requests in flight at once, over every client on the page. The cloud API runs on Lambda, where each open request
 * takes one of the account's few runs; opening the console asks for more than that together.
 */
const MAX_IN_FLIGHT = 6;
/** Waits before asking again when the platform had no free run, in milliseconds. */
const BUSY_WAITS = [250, 500, 1000, 2000];

let inFlight = 0;
const queue: (() => void)[] = [];

/** Runs `fn` once one of the `MAX_IN_FLIGHT` slots is free, first come, first served. */
async function withSlot<T>(fn: () => Promise<T>): Promise<T> {
  // A finished request hands its slot to the next in the queue, so `inFlight` does not change then.
  if (inFlight >= MAX_IN_FLIGHT) await new Promise<void>((free) => queue.push(free));
  else inFlight++;
  try {
    return await fn();
  } finally {
    const next = queue.shift();
    if (next) next();
    else inFlight--;
  }
}

/**
 * True for a 429 from the platform in front of the API: the API never saw the request, so sending it again is safe
 * for any method. The API's own refusals are problem documents, and those stand.
 */
const refusedBeforeApi = (res: Response) =>
  res.status === 429 && !res.headers.get("content-type")?.startsWith("application/problem+json");

/** `send`, in a slot, and again after a short wait (with jitter) while the platform has no free run. */
const sendWhenFree = (send: () => Promise<Response>) =>
  withSlot(async () => {
    let res = await send();
    for (const wait of BUSY_WAITS) {
      if (!refusedBeforeApi(res)) break;
      await new Promise((r) => setTimeout(r, wait * (0.5 + Math.random() / 2)));
      res = await send();
    }
    return res;
  });

/** How a client signed in by the console's session cookie behaves (see `createClient`). */
export interface CookieSession {
  /** Called when the API answers 401: the session ended. */
  onUnauthorized?: () => void;
}

/** One connection to the API: its token, its workspace, and how an answer or a refusal is read. */
export function connect(orgId: string, baseUrl = "", getToken?: () => string | undefined, cookie?: CookieSession) {
  // openapi-fetch builds a Request, which needs an absolute URL: use a placeholder origin for a
  // relative base and strip it again, so the app still fetches `/v1/...` on its own origin.
  const origin = "http://relative.invalid";
  const c = createLocksmith({
    baseUrl: baseUrl || origin,
    token: () => getToken?.(),
    // Read the global at call time; never cache a response in the browser.
    fetch: async (input) => {
      const r = input as Request; // openapi-fetch always passes a Request
      const body = (await r.text()) || undefined;
      const res = await sendWhenFree(() =>
        globalThis.fetch(baseUrl ? r.url : r.url.slice(origin.length), {
          method: r.method,
          headers: Object.fromEntries(r.headers),
          body,
          signal: r.signal,
          cache: "no-store",
        }),
      );
      if (cookie && res.status === 401) cookie.onUnauthorized?.();
      return res;
    },
  });
  c.use({
    onRequest({ request }) {
      // With a token the control plane knows the person; `orgId` then names which of their
      // organizations to act in (it checks the membership), and none means the one they last opened.
      if (!cookie && !getToken?.()) request.headers.set("x-locksmith-dev-org", orgId);
      else if (orgId) request.headers.set("x-locksmith-org", orgId);
      return request;
    },
  });

  // Convert the SDK's error into the ApiError the apps already handle.
  async function run<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
    const r = await p;
    if (r.response.ok && r.response.status === 204) return undefined as T;
    try {
      return unwrap(r);
    } catch (e) {
      if (e instanceof LocksmithError) throw new ApiError(e.status, e.message, e.problem.type, e.problem);
      throw e;
    }
  }

  async function all<T>(page: (cursor: string | null) => Promise<{ items: T[]; next?: string | null }>): Promise<T[]> {
    const out: T[] = [];
    for await (const p of paginate(page)) out.push(...p.items);
    return out;
  }

  const q = (cursor: string | null) => (cursor ? { cursor } : {});
  // The path org of a rename or delete must be the org the request is bound to.
  const inOrg = (org_id: string) => ({ "x-locksmith-org": org_id });
  return { c, run, all, q, inOrg, orgId, baseUrl, getToken, cookie };
}

export type Http = ReturnType<typeof connect>;
