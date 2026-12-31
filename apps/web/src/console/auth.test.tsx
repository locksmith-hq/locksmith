import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { refusedSignInPage, SignIn } from "./SignIn";
import { createAuth, NOT_STARTED, safeReturnTo, WAKE_WAIT_MS, type AuthService } from "./auth";

const ISS = "http://localhost:8180/realms/locksmith";
const b64 = (o: unknown) => btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const jwt = (claims: object) => `${b64({ alg: "none" })}.${b64(claims)}.sig`;
const TOKEN = "ACCESSTOKEN-SENTINEL";
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

let nav: string[];
let fetchMock: ReturnType<typeof vi.fn>;
let signInStatus: number;
let signInBody: unknown;
/** The ID token's `auth_time` (seconds), or undefined to leave it out. */
let authTime: number | undefined;

const mk = () =>
  createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    navigate: (u) => nav.push(u),
  });

beforeEach(() => {
  nav = [];
  signInStatus = 204;
  signInBody = undefined;
  authTime = undefined;
  sessionStorage.clear();
  localStorage.clear();
  window.history.replaceState(null, "", "/");
  fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    if (url === `${ISS}/protocol/openid-connect/token`) {
      const now = Math.floor(Date.now() / 1000);
      return json({
        access_token: TOKEN,
        token_type: "Bearer",
        expires_in: 300,
        scope: "openid email profile",
        id_token: jwt({
          iss: ISS,
          aud: "locksmith-web",
          sub: "u1",
          exp: now + 300,
          iat: now,
          email: "ada@example.com",
          ...(authTime === undefined ? {} : { auth_time: authTime }),
        }),
      });
    }
    if (url === "/v1/auth/sign-in" && init?.method === "POST")
      return signInBody ? json(signInBody, signInStatus) : new Response(null, { status: signInStatus });
    if (url === "/v1/auth/sign-out" && init?.method === "POST") return new Response(null, { status: 204 });
    if (url.startsWith("/v1/")) return json({ items: [] });
    return json({}, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

/** Starts a sign-in, then simulates the issuer redirecting back with a code. */
async function roundTrip(auth: AuthService, provider: "github" | "google" | "email", from = "/") {
  window.history.replaceState(null, "", from);
  await auth.signIn(provider);
  const url = new URL(nav.at(-1)!);
  window.history.replaceState(null, "", `/?code=abc&state=${url.searchParams.get("state")}`);
  return url;
}

test("sign-in builds a PKCE S256 authorize URL and routes GitHub and Google by kc_idp_hint", async () => {
  const gh = await roundTrip(mk(), "github");
  expect(gh.origin + gh.pathname).toBe(`${ISS}/protocol/openid-connect/auth`);
  expect(gh.searchParams.get("response_type")).toBe("code");
  expect(gh.searchParams.get("client_id")).toBe("locksmith-web");
  expect(gh.searchParams.get("code_challenge_method")).toBe("S256");
  expect(gh.searchParams.get("code_challenge")).toBeTruthy();
  expect(gh.searchParams.get("kc_idp_hint")).toBe("github");
  expect((await roundTrip(mk(), "google")).searchParams.get("kc_idp_hint")).toBe("google");
  expect((await roundTrip(mk(), "email")).searchParams.has("kc_idp_hint")).toBe(false);
});

test("callback signs in, keeps tokens out of storage and logs, and returns to the requested path", async () => {
  const log = vi.spyOn(console, "log");
  const info = vi.spyOn(console, "info");
  const warn = vi.spyOn(console, "warn");
  const auth = mk();
  await roundTrip(auth, "github", "/audit?x=1");
  await auth.start();
  expect(auth.getState().status).toBe("signed-in");
  expect(auth.token()).toBe(TOKEN);
  expect(window.location.pathname + window.location.search).toBe("/audit?x=1");
  const signIn = fetchMock.mock.calls.find((c) => c[0] === "/v1/auth/sign-in")!;
  expect(signIn[1].headers.authorization).toBe(`Bearer ${TOKEN}`);
  const stored = JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]);
  expect(stored).not.toContain(TOKEN);
  expect(stored).not.toContain("id_token");
  expect(JSON.stringify([log.mock.calls, info.mock.calls, warn.mock.calls])).not.toContain(TOKEN);
});

test("a rejected sign-in call leaves the user signed out", async () => {
  signInStatus = 403;
  const auth = mk();
  await roundTrip(auth, "email");
  await auth.start();
  expect(auth.getState()).toEqual({ status: "signed-out", notice: "Verify your email address, then sign in again." });
  expect(auth.token()).toBeUndefined();
});

/** A sign-in whose waits move a fake clock instead of the real one. */
function waking(answers: (Response | Error)[]) {
  let clock = 0;
  const waits: number[] = [];
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    if (url === "/v1/auth/sign-in" && init?.method === "POST") {
      const a = (answers.length > 1 ? answers.shift() : answers[0])!;
      if (a instanceof Error) throw a;
      return a.clone();
    }
    const now = Math.floor(Date.now() / 1000);
    return json({
      access_token: TOKEN,
      token_type: "Bearer",
      expires_in: 300,
      id_token: jwt({ iss: ISS, aud: "locksmith-web", sub: "u1", exp: now + 300, iat: now }),
    });
  });
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    navigate: (u) => nav.push(u),
    now: () => clock,
    sleep: async (ms) => {
      waits.push(ms);
      clock += ms;
    },
  });
  return { auth, waits, elapsed: () => clock };
}

test("a sign-in waits while the API's database wakes, then signs in", async () => {
  const starting = new Response(null, { status: 503 });
  const { auth, elapsed } = waking([starting, starting, starting, new Response(null, { status: 204 })]);
  await roundTrip(auth, "email");
  await auth.start();
  expect(auth.getState().status).toBe("signed-in");
  expect(signIns()).toBe(4);
  expect(elapsed()).toBeLessThan(WAKE_WAIT_MS);
});

test("a sign-in keeps waiting at least a minute before it says Locksmith did not start", async () => {
  const { auth, elapsed, waits } = waking([new Response(null, { status: 503 })]);
  await roundTrip(auth, "email");
  await auth.start();
  expect(auth.getState()).toEqual({ status: "signed-out", notice: NOT_STARTED });
  expect(auth.token()).toBeUndefined();
  expect(elapsed()).toBeGreaterThanOrEqual(60_000);
  expect(elapsed()).toBeGreaterThanOrEqual(WAKE_WAIT_MS);
  expect(Math.max(...waits)).toBeLessThanOrEqual(5000);
});

test("an answer that may have recorded the sign-in already is not asked again", async () => {
  // A 502 or 504 from the CDN, or a 500, may come after the API wrote auth.sign_in: a second try would record it twice.
  for (const status of [500, 502, 504]) {
    fetchMock.mockClear();
    const { auth } = waking([new Response(null, { status })]);
    await roundTrip(auth, "email");
    await auth.start();
    expect(auth.getState()).toEqual({ status: "signed-out", notice: "Sign-in was rejected. Try again." });
    expect(signIns()).toBe(1);
  }
});

test("a dropped connection is not asked again", async () => {
  const { auth } = waking([new TypeError("network")]);
  await roundTrip(auth, "email");
  await auth.start();
  expect(auth.getState()).toEqual({ status: "signed-out", notice: "Sign-in failed. Try again." });
  expect(signIns()).toBe(1);
});

test("an invite-only install's refusal shows its own words", async () => {
  const detail =
    "This Locksmith lets in invited users only. If you were invited, open the invite link you were sent; otherwise ask an admin to invite your email address.";
  signInStatus = 403;
  signInBody = { type: "urn:locksmith:problem:not-invited", detail };
  const auth = mk();
  await roundTrip(auth, "email");
  await auth.start();
  expect(auth.getState()).toEqual({ status: "signed-out", notice: detail });
});

test("back from a setup or invite link, the sign-in is left for the console to record after the link", async () => {
  signInStatus = 403; // an invite-only install refuses the new user until the link is used
  for (const link of ["/#/setup/tok_1", "/#/invite/tok_2"]) {
    const auth = mk();
    await roundTrip(auth, "email", link);
    await auth.start();
    expect(auth.getState().status).toBe("signed-in");
    expect(window.location.pathname + window.location.hash).toBe(link);
  }
  expect(signIns()).toBe(0);
});

test("a failed token exchange shows a notice and cleans the URL", async () => {
  const auth = mk();
  await roundTrip(auth, "github");
  fetchMock.mockImplementationOnce(async () => json({ error: "invalid_grant" }, 400));
  await auth.start();
  expect(auth.getState()).toMatchObject({ status: "signed-out", notice: "Sign-in failed. Try again." });
  expect(window.location.search).toBe("");
});

test("start without a callback is signed out", async () => {
  const auth = mk();
  await auth.start();
  expect(auth.getState()).toEqual({ status: "signed-out" });
});

test("a reload goes back through the provider last used, keeps the page, and stores no token", async () => {
  const auth = mk();
  await roundTrip(auth, "google");
  await auth.start();
  expect(auth.getState().status).toBe("signed-in");
  expect(JSON.stringify(Object.entries(localStorage))).not.toContain(TOKEN);

  // The reload: a fresh page with no token in memory goes straight to the issuer, not the sign-in page.
  window.history.replaceState(null, "", "/#/secrets/shop");
  nav = [];
  const again = mk();
  await again.start();
  expect(again.getState().status).toBe("loading");
  const url = new URL(nav.at(-1)!);
  expect(url.searchParams.get("kc_idp_hint")).toBe("google");

  // The issuer comes back with a code: signed in again, on the same page.
  window.history.replaceState(null, "", `/?code=abc&state=${url.searchParams.get("state")}`);
  await again.start();
  expect(again.getState().status).toBe("signed-in");
  expect(window.location.hash).toBe("#/secrets/shop");
});

const signIns = () => fetchMock.mock.calls.filter((c) => c[0] === "/v1/auth/sign-in").length;

/** Signs in, then reloads: the issuer answers the reload with `auth_time` set to `at` (seconds). */
async function reloadWithAuthTime(at: (now: number) => number | undefined) {
  const auth = mk();
  await roundTrip(auth, "google");
  await auth.start();
  expect(signIns()).toBe(1);
  nav = [];
  window.history.replaceState(null, "", "/");
  const again = mk();
  await again.start();
  const url = new URL(nav.at(-1)!);
  authTime = at(Math.floor(Date.now() / 1000));
  window.history.replaceState(null, "", `/?code=abc&state=${url.searchParams.get("state")}`);
  await again.start();
  expect(again.getState().status).toBe("signed-in");
}

test("a reload that reuses the issuer's session records no second sign-in", async () => {
  await reloadWithAuthTime((now) => now - 3600); // the person signed in an hour ago
  expect(signIns()).toBe(1);
});

test("a reload where the person signs in again at the issuer records the sign-in", async () => {
  await reloadWithAuthTime((now) => now);
  expect(signIns()).toBe(2);
});

test("a reload without auth_time records the sign-in, as before", async () => {
  await reloadWithAuthTime(() => undefined);
  expect(signIns()).toBe(2);
});

test("an explicit sign-in is recorded even when the issuer's session is old", async () => {
  authTime = Math.floor(Date.now() / 1000) - 3600;
  const auth = mk();
  await roundTrip(auth, "github");
  await auth.start();
  expect(signIns()).toBe(1);
});

test("a reload that does not come back signed in shows the sign-in page instead of looping", async () => {
  const auth = mk();
  await roundTrip(auth, "github");
  await auth.start();
  nav = [];
  window.history.replaceState(null, "", "/");
  await mk().start(); // off to the issuer
  expect(nav).toHaveLength(1);
  const back = mk(); // the person came back without a code (closed the issuer's page, pressed Back)
  await back.start();
  expect(back.getState()).toEqual({ status: "signed-out" });
  expect(nav).toHaveLength(1);
});

test("after sign-out a reload shows the sign-in page", async () => {
  const auth = mk();
  await roundTrip(auth, "github");
  await auth.start();
  await auth.signOut();
  nav = [];
  window.history.replaceState(null, "", "/");
  const again = mk();
  await again.start();
  expect(again.getState()).toEqual({ status: "signed-out" });
  expect(nav).toHaveLength(0);
});

test("return-to only accepts same-origin paths", () => {
  expect(safeReturnTo("/audit?a=1#h")).toBe("/audit?a=1#h");
  for (const bad of ["https://evil.test/", "//evil.test", "/\\evil.test", "javascript:alert(1)", "", undefined, 5]) {
    expect(safeReturnTo(bad)).toBe("/");
  }
});

test("sign-out records the marker, clears the token and goes to the issuer logout", async () => {
  const auth = mk();
  await roundTrip(auth, "github");
  await auth.start();
  const seen: string[] = [];
  auth.subscribe((n) => seen.push(n.status));
  await auth.signOut();
  expect(auth.token()).toBeUndefined();
  // No sign-in page while the browser is on its way to the issuer: a click there would cancel the sign-out.
  expect(seen).toEqual(["loading"]);
  const out = fetchMock.mock.calls.find((c) => c[0] === "/v1/auth/sign-out")!;
  expect(out[1].headers.authorization).toBe(`Bearer ${TOKEN}`);
  const url = new URL(nav.at(-1)!);
  expect(url.pathname).toBe("/realms/locksmith/protocol/openid-connect/logout");
  expect(url.searchParams.get("id_token_hint")).toBeTruthy();
});

test("sign-out that cannot reach the issuer still ends on the sign-in page, without the token", async () => {
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    navigate: (u) => {
      if (u.includes("/logout")) throw new Error("blocked");
      nav.push(u);
    },
  });
  await roundTrip(auth, "github");
  await auth.start();
  await auth.signOut();
  expect(auth.token()).toBeUndefined();
  expect(auth.getState()).toEqual({ status: "signed-out" });
});

test("a token that expires while signing out does not bring up the sign-in page", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  try {
    const auth = mk();
    await roundTrip(auth, "github");
    await auth.start();
    const answer = fetchMock.getMockImplementation() as typeof fetch;
    let marked = () => {};
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/token")) return json({ error: "invalid_grant" }, 400);
      if (url === "/v1/auth/sign-out") await new Promise<void>((done) => (marked = done));
      return answer(url, init);
    });
    const seen: string[] = [];
    auth.subscribe((n) => seen.push(n.status));
    const out = auth.signOut();
    await vi.advanceTimersByTimeAsync(310_000); // five minutes, and the library looks every five seconds
    marked();
    await out;
    expect(seen).toEqual(["loading"]);
    expect(nav.at(-1)).toContain("/logout");
  } finally {
    vi.useRealTimers();
  }
});

test("an expired access token is not sent", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    const auth = mk();
    await roundTrip(auth, "github");
    await auth.start();
    expect(auth.token()).toBe(TOKEN);
    vi.setSystemTime(Date.now() + 400_000);
    expect(auth.token()).toBeUndefined();
  } finally {
    vi.useRealTimers();
  }
});

test("Cognito mode uses the hosted-UI endpoints, identity_provider and the logout params", async () => {
  const HOST = "https://locksmith-dev.auth.us-east-1.amazoncognito.com";
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    hostedDomain: HOST,
    navigate: (u) => nav.push(u),
  });
  const url = await roundTrip(auth, "google");
  expect(url.origin + url.pathname).toBe(`${HOST}/oauth2/authorize`);
  expect(url.searchParams.get("identity_provider")).toBe("Google");
  expect(url.searchParams.has("kc_idp_hint")).toBe(false);
  fetchMock.mockImplementation(async (u: string, _init?: RequestInit) =>
    u === `${HOST}/oauth2/token`
      ? json({
          access_token: TOKEN,
          token_type: "Bearer",
          expires_in: 300,
          scope: "openid email profile",
          id_token: jwt({
            iss: ISS,
            aud: "locksmith-web",
            sub: "u1",
            exp: Math.floor(Date.now() / 1000) + 300,
            iat: Math.floor(Date.now() / 1000),
            email: "ada@example.com",
          }),
        })
      : u === "/v1/auth/sign-in" || u === "/v1/auth/sign-out"
        ? new Response(null, { status: 204 })
        : json({}, 404),
  );
  await auth.start();
  await auth.signOut();
  const out = new URL(nav.at(-1)!);
  expect(out.origin + out.pathname).toBe(`${HOST}/logout`);
  expect(out.searchParams.get("client_id")).toBe("locksmith-web");
  expect(out.searchParams.get("logout_uri")).toBe("http://localhost:3000/");
});

test("the sign-in page offers GitHub, Google and email, and starts the one chosen", async () => {
  const auth = mk();
  render(<SignIn auth={auth} notice="Your session expired. Sign in again." />);
  expect(screen.getByRole("alert")).toHaveTextContent("Your session expired");
  expect(screen.getByText("Continue with GitHub")).toBeInTheDocument();
  expect(screen.getByText("Continue with email")).toBeInTheDocument();
  fireEvent.click(screen.getByText("Continue with Google"));
  await vi.waitFor(() => expect(nav).toHaveLength(1));
  expect(new URL(nav[0]!).searchParams.get("kc_idp_hint")).toBe("google");
});

test("email is a small choice under the big buttons, and a big one where it is the only provider", async () => {
  const names = () =>
    within(screen.getByRole("region", { name: "Sign in" }))
      .getAllByRole("button")
      .map((b) => b.textContent);
  const { unmount } = render(<SignIn auth={withSso(null)} />);
  expect(names()).toEqual(["Continue with GitHub", "Continue with Google", "Continue with SSO", "Continue with email"]);
  expect(screen.getByRole("button", { name: "Continue with email" })).toHaveAttribute("data-variant", "link");
  fireEvent.click(screen.getByRole("button", { name: "Continue with email" }));
  await vi.waitFor(() => expect(nav).toHaveLength(1));
  expect(new URL(nav[0]!).searchParams.has("kc_idp_hint")).toBe(false);
  unmount();
  render(<SignIn auth={{ ...withSso(null), providers: ["email"] }} />);
  expect(names()).toEqual(["Continue with email", "Continue with SSO"]);
  expect(screen.getByRole("button", { name: "Continue with email" })).toHaveAttribute("data-variant", "default");
});

test("the sign-in page's Create an account opens the issuer's sign-up page", async () => {
  render(<SignIn auth={mk()} />);
  fireEvent.click(screen.getByRole("button", { name: "Create an account" }));
  await vi.waitFor(() => expect(nav).toHaveLength(1));
  const url = new URL(nav[0]!);
  expect(url.origin + url.pathname).toBe(`${ISS}/protocol/openid-connect/auth`);
  expect(url.searchParams.get("prompt")).toBe("create");
  expect(url.searchParams.get("code_challenge_method")).toBe("S256");
});

test("a Cognito deployment with sign-up open sends Create an account to /signup with PKCE", async () => {
  const HOST = "https://locksmith-dev.auth.us-east-1.amazoncognito.com";
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    hostedDomain: HOST,
    signUp: true,
    navigate: (u) => nav.push(u),
  });
  render(<SignIn auth={auth} />);
  fireEvent.click(screen.getByRole("button", { name: "Create an account" }));
  await vi.waitFor(() => expect(nav).toHaveLength(1));
  const url = new URL(nav[0]!);
  expect(url.origin + url.pathname).toBe(`${HOST}/signup`);
  expect(url.searchParams.get("client_id")).toBe("locksmith-web");
  expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  expect(url.searchParams.get("prompt")).toBeNull();
});

test("a resource indicator goes on Cognito sign-in and sign-up, so the access token gets an aud", async () => {
  const HOST = "https://locksmith-dev.auth.us-east-1.amazoncognito.com";
  const RESOURCE = "https://d111.cloudfront.net/v1";
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    hostedDomain: HOST,
    signUp: true,
    resource: RESOURCE,
    navigate: (u) => nav.push(u),
  });
  await auth.signIn("google");
  await auth.signUp!();
  expect(nav).toHaveLength(2);
  for (const u of nav) {
    const url = new URL(u);
    expect(url.searchParams.get("resource")).toBe(RESOURCE);
    expect(url.searchParams.get("ls_theme")).toBeNull();
  }
  expect(new URL(nav[0]!).searchParams.get("identity_provider")).toBe("Google");
});

test("the appearance chosen on the sign-in page goes to Keycloak as ls_theme", async () => {
  localStorage.setItem("locksmith-appearance", "light");
  try {
    expect((await roundTrip(mk(), "email")).searchParams.get("ls_theme")).toBe("light");
  } finally {
    localStorage.removeItem("locksmith-appearance");
  }
  expect((await roundTrip(mk(), "email")).searchParams.get("ls_theme")).toBe("system");
});

test("an invite link survives sign-up: after the callback the invite path is back", async () => {
  window.history.replaceState(null, "", "/#/invite/tok123");
  const auth = mk();
  await auth.signUp!();
  const url = new URL(nav.at(-1)!);
  window.history.replaceState(null, "", `/?code=abc&state=${url.searchParams.get("state")}`);
  await auth.start();
  expect(auth.getState().status).toBe("signed-in");
  expect(window.location.hash).toBe("#/invite/tok123");
});

test("the sign-in page of a Cognito deployment offers Google and email only", () => {
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    hostedDomain: "https://x.auth.us-east-1.amazoncognito.com",
    navigate: (u) => nav.push(u),
  });
  render(<SignIn auth={auth} />);
  expect(screen.getByText("Continue with Google")).toBeInTheDocument();
  expect(screen.getByText("Continue with email")).toBeInTheDocument();
  expect(screen.queryByText("Continue with GitHub")).toBeNull();
  // The Cognito pool is invite-only: no sign-up link.
  expect(screen.queryByRole("button", { name: "Create an account" })).toBeNull();
  expect(screen.getByText("Access is invite-only.")).toBeInTheDocument();
});

test("a Cognito deployment that adds its GitHub bridge offers GitHub and sends it through identity_provider", async () => {
  const HOST = "https://x.auth.us-east-1.amazoncognito.com";
  const auth = createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    hostedDomain: HOST,
    providers: ["github", "google", "email"],
    navigate: (u) => nav.push(u),
  });
  expect(auth.providers).toEqual(["github", "google", "email"]);
  const url = await roundTrip(auth, "github");
  expect(url.origin + url.pathname).toBe(`${HOST}/oauth2/authorize`);
  expect(url.searchParams.get("identity_provider")).toBe("GitHub");
});

test("a self-hosted install's sign-in page is invite-only, but its links still lead with Create an account", () => {
  vi.stubEnv("VITE_SINGLE_WORKSPACE", "1");
  try {
    const { unmount } = render(<SignIn auth={mk()} />);
    expect(screen.queryByRole("button", { name: "Create an account" })).toBeNull();
    expect(screen.queryByText(/New to Locksmith/)).toBeNull();
    expect(screen.getByText("Access is invite-only.")).toBeInTheDocument();
    unmount();
    for (const hash of ["#/invite/abc-123", "#/setup/abc_123"]) {
      window.history.replaceState(null, "", `/${hash}`);
      const page = render(<SignIn auth={mk()} />);
      expect(screen.getAllByRole("button")[0]).toHaveTextContent("Create an account");
      page.unmount();
    }
  } finally {
    window.history.replaceState(null, "", "/");
    vi.unstubAllEnvs();
  }
});

test("an invite's address goes to the issuer as login_hint, on sign-in and sign-up", async () => {
  window.history.replaceState(null, "", "/#/invite/abc-123");
  render(<SignIn auth={mk()} invite={{ email: "bob@acme.test" }} />);
  expect(screen.getByText("bob@acme.test")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Create an account" }));
  // Each click hashes its PKCE verifier first, so two at once may arrive in either order.
  await vi.waitFor(() => expect(nav).toHaveLength(1));
  fireEvent.click(screen.getByRole("button", { name: "Continue with email" }));
  await vi.waitFor(() => expect(nav).toHaveLength(2));
  const [up, inn] = nav.map((u) => new URL(u));
  expect(up!.searchParams.get("prompt")).toBe("create");
  for (const url of [up!, inn!]) expect(url.searchParams.get("login_hint")).toBe("bob@acme.test");
  window.history.replaceState(null, "", "/");
  nav.length = 0;
  await mk().signIn("email");
  expect(new URL(nav[0]!).searchParams.has("login_hint")).toBe(false);
});

test("the invite page names the workspace and the role when the API tells them", () => {
  window.history.replaceState(null, "", "/#/invite/abc-123");
  render(<SignIn auth={mk()} invite={{ email: "bob@acme.test", workspace: "Acme vault", role: "admin" }} />);
  expect(screen.getByRole("heading", { name: "Join Acme vault" })).toBeInTheDocument();
  expect(screen.getByText(/You were invited as an admin, with/)).toBeInTheDocument();
  window.history.replaceState(null, "", "/");
});

const withSso = (connection: string | null) => {
  fetchMock.mockImplementation(async (url: string) =>
    url === "/v1/sso/discover" ? json({ connection }) : json({}, 404),
  );
  return createAuth({
    issuer: ISS,
    clientId: "locksmith-web",
    redirectUri: "http://localhost:3000/",
    navigate: (u) => nav.push(u),
    singleSignOn: true,
  });
};

test("the open build offers no single sign-on", () => {
  render(<SignIn auth={mk()} />);
  expect(screen.queryByRole("button", { name: "Continue with SSO" })).toBeNull();
});

test("single sign-on asks for a work email and goes to the issuer through the company's connection", async () => {
  render(<SignIn auth={withSso("ws-org_abc-1")} />);
  fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
  fireEvent.change(screen.getByLabelText("Organization email"), { target: { value: "dana@acme.test" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  await vi.waitFor(() => expect(nav).toHaveLength(1));
  const url = new URL(nav[0]!);
  expect(url.searchParams.get("kc_idp_hint")).toBe("ws-org_abc-1");
  expect(url.searchParams.get("login_hint")).toBe("dana@acme.test");
  const [, init] = fetchMock.mock.calls.find(([u]) => u === "/v1/sso/discover")!;
  expect(JSON.parse((init as RequestInit).body as string)).toEqual({ email: "dana@acme.test" });
});

test("single sign-on for an address no connection serves says so and stays on the page", async () => {
  render(<SignIn auth={withSso(null)} />);
  fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
  fireEvent.change(screen.getByLabelText("Organization email"), { target: { value: "dana@elsewhere.test" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByText(/Single sign-on isn't set up for this address/)).toBeInTheDocument();
  expect(nav).toHaveLength(0);
  fireEvent.click(screen.getByRole("button", { name: "Other ways to sign in" }));
  expect(screen.getByRole("button", { name: "Continue with email" })).toBeInTheDocument();
});

test("a reload after single sign-on goes back through the issuer's session, with no provider hint", async () => {
  localStorage.setItem("locksmith.console.resume", "sso");
  await mk().start();
  expect(nav).toHaveLength(1);
  const url = new URL(nav[0]!);
  expect(url.searchParams.has("kc_idp_hint")).toBe(false);
});

test("single sign-on says when Locksmith can't be reached, rather than that it isn't set up", async () => {
  const auth = withSso(null);
  fetchMock.mockImplementation(async () => json({}, 503));
  render(<SignIn auth={auth} />);
  fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
  fireEvent.change(screen.getByLabelText("Organization email"), { target: { value: "dana@acme.test" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByText("Locksmith couldn't be reached. Try again.")).toBeInTheDocument();
  expect(nav).toHaveLength(0);
});

test("a workspace that refuses the sign-in's method shows how to sign in, with Sign out", () => {
  const refused = Object.assign(
    new Error("This workspace requires single sign-on. Sign out, then sign in with your company account."),
    { problem: { type: "urn:locksmith:problem:sign-in-method-not-allowed" } },
  );
  const signOut = vi.fn();
  render(refusedSignInPage(refused, signOut)!);
  expect(screen.getByText("Sign in another way")).toBeInTheDocument();
  expect(screen.getByText(/requires single sign-on/)).toBeInTheDocument();
  expect(screen.queryByText("The console could not open")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(signOut).toHaveBeenCalledOnce();
  expect(refusedSignInPage(new Error("boom"), signOut)).toBeUndefined();
});

test("a workspace closed to this network says so, with Try again and the way to each other workspace", () => {
  const refused = Object.assign(new Error("Your address, 203.0.113.9, is not one of them."), {
    problem: { type: "urn:locksmith:problem:network-not-allowed" },
  });
  const [signOut, other, again] = [vi.fn(), vi.fn(), vi.fn()];
  const third = vi.fn();
  const others = [
    { id: "org_b", name: "Beta", open: other },
    { id: "org_c", name: "Gamma", open: third },
  ];
  render(refusedSignInPage(refused, signOut, others, again)!);
  expect(screen.getByRole("heading", { name: "Not available from this network" })).toBeInTheDocument();
  expect(screen.getByText(/203\.0\.113\.9/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Try again" }));
  // Each by name: the next one may be closed to this network too.
  fireEvent.click(screen.getByRole("button", { name: "Open Beta" }));
  fireEvent.click(screen.getByRole("button", { name: "Open Gamma" }));
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  for (const f of [again, other, third, signOut]) expect(f).toHaveBeenCalledOnce();
});

test("an emailed link goes to the issuer with the address filled in, and leaves no address behind", async () => {
  window.history.replaceState(null, "", "/?start=google&email=sam%40example.com&env=dev");
  await mk().start();
  const google = new URL(nav[0]!).searchParams;
  expect(google.get("kc_idp_hint")).toBe("google");
  expect(google.get("login_hint")).toBe("sam@example.com");
  expect(window.location.search).toBe("?env=dev");
  window.history.replaceState(null, "", "/?start=login&email=sam%40example.com");
  await mk().start();
  const any = new URL(nav[1]!).searchParams;
  expect(any.has("kc_idp_hint")).toBe(false);
  expect(any.get("login_hint")).toBe("sam@example.com");
});
