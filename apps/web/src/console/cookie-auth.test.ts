import { beforeEach, expect, test, vi } from "vitest";
import {
  createAuth,
  createCookieAuth,
  csrfFetch,
  hasCookieSession,
  NOT_STARTED,
  SIGN_OUT_UNFINISHED,
  WAKE_WAIT_MS,
} from "./auth";

const ISS = "http://localhost:8180/realms/locksmith";
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

let nav: string[];
let calls: { url: string; method: string; headers: Headers }[];
let me: () => Response;
let signIn: () => Response;
let logout: () => Response;

const fetchMock = async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = String(input);
  const method = init?.method ?? "GET";
  calls.push({ url, method, headers: new Headers(init?.headers) });
  if (url === "/v1/me") return me();
  if (url === "/v1/auth/sign-in") return signIn();
  if (url === "/v1/auth/logout") return logout();
  if (url.startsWith("/v1/")) return new Response(null, { status: 204 });
  return json({}, 404);
};

const mk = (over: Partial<Parameters<typeof createCookieAuth>[0]> = {}) =>
  createCookieAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    navigate: (u) => nav.push(u),
    fetch: fetchMock as typeof fetch,
    ...over,
  });
const posted = (path: string) => calls.filter((c) => c.url === path && c.method === "POST");

beforeEach(() => {
  nav = [];
  calls = [];
  me = () => json({ email: "ada@example.com", display_name: "Ada" });
  signIn = () => new Response(null, { status: 204 });
  logout = () => new Response(null, { status: 204 });
  sessionStorage.clear();
  localStorage.clear();
  window.history.replaceState(null, "", "/");
});

test("a reload with a live session stays signed in: no trip to the issuer and no second sign-in record", async () => {
  // A token-era resume marker must not send the reload to the issuer either.
  localStorage.setItem("locksmith.console.resume", "google");
  const a = mk();
  await a.start();
  expect(a.getState()).toEqual({
    status: "signed-in",
    user: { accessToken: "", email: "ada@example.com", name: "Ada" },
  });
  expect(nav).toEqual([]);
  expect(posted("/v1/auth/sign-in")).toHaveLength(0);
  expect(a.token()).toBeUndefined();
  expect(localStorage.getItem("locksmith.console.resume")).toBeNull();
});

test("no session: the sign-in page, with no notice", async () => {
  me = () => json({}, 401);
  const a = mk();
  await a.start();
  expect(a.getState()).toEqual({ status: "signed-out", notice: undefined });
  expect(nav).toEqual([]);
});

test("signing in goes to the API's login with the return path and hints, then records one sign-in", async () => {
  window.history.replaceState(null, "", "/secrets?env=prod#/x");
  await mk().signIn("google", "ada@example.com");
  const to = new URL(nav[0]!, "http://localhost:3000");
  expect(to.pathname).toBe("/v1/auth/login");
  expect(Object.fromEntries(to.searchParams)).toEqual({
    return_to: "/secrets?env=prod#/x",
    kc_idp_hint: "google",
    login_hint: "ada@example.com",
    ls_theme: "system",
  });
  // Back from the issuer (the API's callback sent the browser here): the sign-in is recorded once.
  const a = mk();
  await a.start();
  expect(a.getState().status).toBe("signed-in");
  expect(posted("/v1/auth/sign-in")).toHaveLength(1);
  expect(posted("/v1/auth/sign-in")[0]!.headers.get("x-locksmith-csrf")).toBe("1");
  // The next reload records nothing.
  await mk().start();
  expect(posted("/v1/auth/sign-in")).toHaveLength(1);
});

test("Cognito: identity_provider, no theme, and no sign-up (its /signup page is not behind the API's login)", async () => {
  const a = mk({ hostedDomain: "https://auth.example.com" });
  expect(a.signUp).toBeUndefined();
  expect(a.providers).toEqual(["google", "email"]);
  await a.signIn("google");
  const q = new URL(nav[0]!, "http://x").searchParams;
  expect(q.get("identity_provider")).toBe("Google");
  expect(q.has("ls_theme")).toBe(false);
  expect(q.has("resource")).toBe(false);
});

test("an iPad, which presents itself as a Mac, says it is a tablet; a real Mac says nothing", async () => {
  vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");
  const touch = (points: number) =>
    Object.defineProperty(navigator, "maxTouchPoints", { value: points, configurable: true });
  try {
    for (const [points, device] of [
      [5, "tablet"],
      [0, null],
    ] as const) {
      touch(points);
      await mk().signIn("email");
      expect(new URL(nav.at(-1)!, "http://localhost").searchParams.get("device")).toBe(device);
    }
  } finally {
    vi.restoreAllMocks();
    Reflect.deleteProperty(navigator, "maxTouchPoints");
  }
});

test("Keycloak sign-up asks the issuer for its registration page", async () => {
  await mk().signUp!("new@example.com");
  const q = new URL(nav[0]!, "http://x").searchParams;
  expect(q.get("prompt")).toBe("create");
  expect(q.get("login_hint")).toBe("new@example.com");
});

test("a refused sign-in ends the new session and says why", async () => {
  await mk().signIn("email");
  signIn = () => json({ type: "urn:locksmith:problem:not-invited", detail: "Ask for an invite." }, 403);
  const a = mk();
  await a.start();
  expect(a.getState()).toEqual({ status: "signed-out", notice: "Ask for an invite." });
  expect(posted("/v1/auth/logout")).toHaveLength(1);
});

test("back from a failed sign-in (the callback sent the browser to /): says so", async () => {
  await mk().signIn("email");
  me = () => json({}, 401);
  const a = mk();
  await a.start();
  expect(a.getState()).toEqual({ status: "signed-out", notice: "Sign-in failed. Try again." });
});

test("an admission link records its sign-in itself, after using the link", async () => {
  window.history.replaceState(null, "", "/#/invite/abc123");
  await mk().signIn("email");
  await mk().start();
  expect(posted("/v1/auth/sign-in")).toHaveLength(0);
});

test("a waking database is waited for, then the start page says so", async () => {
  me = () => new Response(null, { status: 503 });
  let t = 0;
  const a = mk({ now: () => t, sleep: async (ms) => void (t += ms) });
  await a.start();
  expect(t).toBeGreaterThanOrEqual(WAKE_WAIT_MS);
  expect(a.getState()).toEqual({ status: "signed-out", notice: NOT_STARTED });
});

test("signing out ends the API session, then the issuer's", async () => {
  const a = mk();
  await a.start();
  const seen: string[] = [];
  a.subscribe((n) => seen.push(n.status));
  await a.signOut();
  expect(seen).toEqual(["loading"]); // the sign-in page waits for the issuer to send the browser back
  expect(posted("/v1/auth/sign-out")).toHaveLength(1);
  expect(posted("/v1/auth/logout")).toHaveLength(1);
  expect(nav).toEqual([
    `${ISS}/protocol/openid-connect/logout?client_id=locksmith-web&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2F`,
  ]);
  calls = [];
  nav = [];
  const c = mk({ hostedDomain: "https://auth.example.com" });
  await c.signOut();
  expect(nav).toEqual([
    "https://auth.example.com/logout?client_id=locksmith-web&logout_uri=http%3A%2F%2Flocalhost%3A3000%2F",
  ]);
});

test("a 401 later sends a signed-in person back to the sign-in page", async () => {
  const a = mk();
  await a.start();
  const seen = vi.fn();
  a.subscribe(seen);
  a.ended!();
  expect(seen).toHaveBeenCalledWith({ status: "signed-out", notice: "Your session expired. Sign in again." });
});

test("the CSRF header goes on this origin's /v1 changes only", async () => {
  const inner = vi.fn(async (_i: RequestInfo | URL, _init?: RequestInit) => new Response(null, { status: 204 }));
  const f = csrfFetch(inner as typeof fetch, "/v1", "http://localhost:3000");
  const sent = (n: number) => new Headers(inner.mock.calls[n]![1]?.headers).get("x-locksmith-csrf");
  await f("/v1/secrets", { method: "POST", headers: { "content-type": "application/json" } });
  await f("/v1/secrets");
  await f("http://localhost:8180/realms/x/token", { method: "POST" });
  await f("/assets/x.js", { method: "POST" });
  await f(new Request("http://localhost:3000/v1/x", { method: "DELETE" }));
  expect([sent(0), sent(1), sent(2), sent(3), sent(4)]).toEqual(["1", null, null, null, "1"]);
  expect(new Headers(inner.mock.calls[0]![1]?.headers).get("content-type")).toBe("application/json");
});

test("a sign-in the API's callback refused says why, and the reason leaves the address bar", async () => {
  for (const [reason, says] of [
    ["not-invited", /invited users only/],
    ["email-unverified", /Verify your email address/],
    ["failed", /Sign-in failed/],
    ["anything-else", /Sign-in failed/],
  ] as const) {
    window.history.replaceState(null, "", `/?sign_in=${reason}&keep=1#/home`);
    const a = mk();
    await a.start();
    const st = a.getState();
    expect(st.status).toBe("signed-out");
    expect(st.status === "signed-out" && st.notice).toMatch(says);
    expect(window.location.search + window.location.hash).toBe("?keep=1#/home");
  }
  expect(calls.filter((c) => c.url === "/v1/me")).toHaveLength(0);
});

test("back from a test of a connection: how it went, and nobody is asked who they are", async () => {
  for (const [came, worked] of [
    ["tested", true],
    ["test-failed", false],
  ] as const) {
    window.history.replaceState(null, "", `/?sign_in=${came}`);
    const a = mk();
    await a.start();
    expect(a.getState()).toEqual({ status: "tested", worked });
    expect(window.location.search).toBe("");
  }
  expect(calls).toHaveLength(0);
});

test("back to a setup or invite link before the install admits the person: signed in, so the link can let them in", async () => {
  window.history.replaceState(null, "", "/#/setup/tok-1");
  me = () => json({ type: "urn:locksmith:problem:not-invited", detail: "Ask for an invite." }, 403);
  const a = mk();
  await a.start();
  expect(a.getState().status).toBe("signed-in");
  expect(posted("/v1/auth/logout")).toHaveLength(0);
  // Anywhere else, the same refusal ends the session and says why.
  window.history.replaceState(null, "", "/");
  const b = mk();
  await b.start();
  expect(b.getState()).toEqual({ status: "signed-out", notice: "Ask for an invite." });
  expect(posted("/v1/auth/logout")).toHaveLength(1);
});

test("a session the API could not end is not handed to the issuer's logout", async () => {
  logout = () => new Response(null, { status: 503 });
  const a = mk({ sleep: async () => undefined });
  await a.start();
  await a.signOut();
  expect(posted("/v1/auth/logout")).toHaveLength(3);
  expect(nav).toEqual([]);
  expect(a.getState()).toEqual({ status: "signed-out", notice: SIGN_OUT_UNFINISHED });
  // A 401: the session had already ended, so on to the issuer.
  logout = () => json({}, 401);
  await mk().signOut();
  expect(nav).toHaveLength(1);
});

test("an API that never answers a sign-out does not hold the user on the loader", async () => {
  // Every wait ends at once here; the API itself never answers.
  vi.spyOn(AbortSignal, "timeout").mockImplementation(() => AbortSignal.abort());
  try {
    const silent = (url: RequestInfo | URL, init?: RequestInit) =>
      init?.signal
        ? Promise.reject(init.signal.reason)
        : String(url) === "/v1/me"
          ? fetchMock(url, init)
          : new Promise<Response>(() => {});
    const a = mk({ fetch: silent as typeof fetch, sleep: async () => undefined });
    await a.start();
    await a.signOut();
    expect(a.getState()).toEqual({ status: "signed-out", notice: SIGN_OUT_UNFINISHED });
    expect(nav).toEqual([]);
  } finally {
    vi.restoreAllMocks();
  }
});

test("the console knows whether the API keeps its session", () => {
  mk();
  expect(hasCookieSession()).toBe(true);
  createAuth({ issuer: ISS, clientId: "locksmith-web", redirectUri: "http://localhost:3000/" });
  expect(hasCookieSession()).toBe(false);
});

test("an emailed link goes straight to the issuer with the address filled in, once", async () => {
  me = () => json({}, 401);
  window.history.replaceState(null, "", "/?start=google&email=sam%40example.com");
  await mk({ hostedDomain: "https://auth.example.com" }).start();
  const q = new URL(nav[0]!, "http://x").searchParams;
  expect(q.get("identity_provider")).toBe("Google");
  expect(q.get("login_hint")).toBe("sam@example.com");
  expect(q.get("return_to")).toBe("/");
  expect(window.location.search).toBe("");
  // Back without a session: the sign-in page says so, and does not go round again.
  window.history.replaceState(null, "", "/?start=google");
  const a = mk();
  await a.start();
  expect(nav).toHaveLength(1);
  expect(a.getState()).toMatchObject({ status: "signed-out" });
});

test("an emailed link names no way to sign in, or an unknown one", async () => {
  me = () => json({}, 401);
  window.history.replaceState(null, "", "/?start=login&email=sam%40example.com&env=dev");
  await mk().start();
  const q = new URL(nav[0]!, "http://x").searchParams;
  expect(q.has("kc_idp_hint")).toBe(false);
  expect(q.get("return_to")).toBe("/?env=dev");
  sessionStorage.clear();
  window.history.replaceState(null, "", "/?start=elsewhere");
  await mk().start();
  expect(nav).toHaveLength(1);
});

test("an emailed link keeps someone who is signed in where they are", async () => {
  window.history.replaceState(null, "", "/?start=google&email=sam%40example.com");
  const a = mk();
  await a.start();
  expect(nav).toEqual([]);
  expect(a.getState().status).toBe("signed-in");
  expect(window.location.search).toBe("");
});

test("a suspended account is told so, at sign-in and in a session it still has", async () => {
  window.history.replaceState(null, "", "/?sign_in=suspended");
  const back = mk();
  await back.start();
  expect(back.getState()).toMatchObject({ status: "signed-out", notice: expect.stringMatching(/suspended/) });
  me = () => json({ type: "urn:locksmith:problem:account-suspended", detail: "This account is suspended." }, 403);
  const open = mk();
  await open.start();
  expect(open.getState()).toEqual({ status: "signed-out", notice: "This account is suspended." });
  expect(posted("/v1/auth/logout")).toHaveLength(1);
});
