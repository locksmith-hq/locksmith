// OIDC sign-in for the web console: authorization code + PKCE (design decision 4), via
// oidc-client-ts. Tokens live in memory only (decision 5): the user store is an
// InMemoryWebStorage, so a reload signs the user in again through the issuer's own session: `start()` sends a
// returning person straight back to the issuer, which answers without asking while its session lasts.
// Only the transient PKCE state (state id, code verifier, return-to) survives the redirect, in
// sessionStorage, and the name of the provider last used, in localStorage (`RESUME_KEY`); neither holds a token.
// Nothing here logs a token.
import {
  InMemoryWebStorage,
  UserManager,
  WebStorageStateStore,
  type CreateSigninRequestArgs,
  type CreateSignoutRequestArgs,
  type IWindow,
  type User,
} from "oidc-client-ts";
import { APPEARANCE_STORAGE_KEY } from "@locksmith-hq/ui/appearance";

/** Hands the request URL to `navigate` instead of oidc-client-ts's own redirect, so tests can observe it. */
class Manager extends UserManager {
  constructor(
    settings: ConstructorParameters<typeof UserManager>[0],
    private go: (url: string) => void,
  ) {
    super(settings);
  }
  private win = (): IWindow => ({
    navigate: async (p) => {
      this.go(p.url);
      return { url: p.url };
    },
    close() {},
  });
  redirectToSignin(args: Omit<CreateSigninRequestArgs, "request_type">, to = (url: string) => url) {
    const win = this.win();
    return this._signinStart(
      { request_type: "si:r", ...args },
      { ...win, navigate: (p) => win.navigate({ ...p, url: to(p.url) }) },
    );
  }
  redirectToSignout(args: CreateSignoutRequestArgs) {
    return this._signoutStart({ request_type: "so:r", ...args }, this.win());
  }
}

export type Provider = "github" | "google" | "email";
type AuthState =
  | { status: "loading" }
  | { status: "signed-out"; notice?: string }
  /** Back from trying a single sign-on connection that is not in use yet: nobody signed in, whichever way it went. */
  | { status: "tested"; worked: boolean }
  | { status: "signed-in"; user: SignedInUser };
interface SignedInUser {
  accessToken: string;
  email?: string;
  name?: string;
  /** They deleted their account, and it is not erased yet: the API lets them undo that and nothing else. */
  leaving?: boolean;
}

export interface AuthService {
  /** Sign-in choices this deployment offers; all three when omitted. */
  providers?: Provider[];
  /** Handles a redirect callback if the URL carries one, then reports the state. */
  start(): Promise<void>;
  /** `loginHint` (OIDC `login_hint`) fills in the issuer's email field, such as an invite's address. */
  signIn(provider: Provider, loginHint?: string): Promise<void>;
  /**
   * Opens the issuer's sign-up page instead of its sign-in page (OIDC `prompt=create`). Absent when the issuer
   * has no self sign-up: the Cognito pool is invite-only (admin-created users).
   */
  signUp?: (loginHint?: string) => Promise<void>;
  /**
   * Single sign-on by work email: asks the API which company connection serves the address (`POST /v1/sso/discover`)
   * and goes to the issuer through it. Resolves `false` when no connection serves the address (nothing happens then);
   * rejects when the API could not answer.
   * Absent when this build has no single sign-on.
   */
  singleSignOn?: (email: string) => Promise<boolean>;
  signOut(): Promise<void>;
  /** Current access token, or undefined when signed out or expired. Always undefined with a session cookie. */
  token(): string | undefined;
  /** Signed in by the API's session cookie (`createCookieAuth`): requests carry no token. */
  cookie?: boolean;
  /** The API answered 401: the session cookie ended. Back to the sign-in page. */
  ended?: () => void;
  getState(): AuthState;
  subscribe(fn: (s: AuthState) => void): () => void;
}

interface AuthConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
  /** Cognito hosted-UI origin. Set, the Cognito endpoint layout is used instead of Keycloak's. */
  hostedDomain?: string;
  /**
   * Whether the issuer lets people create their own account. Defaults to yes for Keycloak and no for Cognito,
   * whose pool stays invite-only until a deployment opens sign-up (`VITE_OIDC_SIGNUP=1`).
   */
  signUp?: boolean;
  /**
   * RFC 8707 resource indicator sent on every authorize request. Cognito access tokens carry no `aud` unless one
   * is requested this way, and then `aud` is this URL; the API checks it as its audience.
   */
  resource?: string;
  apiBase?: string;
  /**
   * The ways to sign in this issuer has, from `github`, `google` and `email` (a self-hosted install's bundled sign-in
   * has only email). Unset: every way the issuer kind has by default (`offered`).
   */
  providers?: Provider[];
  /** The build has single sign-on (a paid build: its API answers `POST /v1/sso/discover`). */
  singleSignOn?: boolean;
  /** Page navigation; injectable for tests. */
  navigate?: (url: string) => void;
  /** The API's fetch; injectable for tests. */
  fetch?: typeof fetch;
  /** Waits between tries and reads the clock; injectable for tests. */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

/** The providers named in a comma-separated setting, in its order; undefined when it names none. */
export function parseProviders(raw: string | undefined): Provider[] | undefined {
  const named = (raw ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter((p): p is Provider => (PROVIDERS as readonly string[]).includes(p));
  return named.length ? named : undefined;
}

/** Same-origin path only: anything else (absolute URL, `//host`, `/\host`) falls back to `/`. */
export function safeReturnTo(v: unknown): string {
  return typeof v === "string" && /^\/(?![/\\])/.test(v) && !/[\r\n]/.test(v) ? v : "/";
}

/** A setup link (#/setup/<token>) or invite link (#/invite/<token>): using it is what admits a new user. */
const isAdmissionLink = (returnTo: string) => /#\/(setup|invite)\/[\w-]+$/.test(returnTo);

const NOT_INVITED = "urn:locksmith:problem:not-invited";
const SUSPENDED = "urn:locksmith:problem:account-suspended";

/**
 * How long recording a sign-in keeps trying while the API's database is starting. An on-demand database (Aurora that
 * pauses when idle) takes about 15 to 30 s to resume, and until then the API answers 503 (it could not reach the
 * database). At least a minute, so a slow wake still signs the person in.
 */
export const WAKE_WAIT_MS = 90_000;
/** What the sign-in page says when the API did not start in time. */
export const NOT_STARTED = "Locksmith is taking longer than usual to start. Sign in again in a minute.";

/** Refused because the user deleted their account: they are let in as far as the page that undoes it. */
async function isLeaving(r: Response): Promise<boolean> {
  if (r.status !== 403) return false;
  const p = (await r
    .clone()
    .json()
    .catch(() => null)) as { type?: string } | null;
  return p?.type === "urn:locksmith:problem:account-deletion-pending";
}

/** What the sign-in page says when the API refuses a sign-in. */
async function rejectedNotice(r: Response): Promise<string> {
  if (r.status !== 403) return "Sign-in was rejected. Try again.";
  try {
    const p = (await r.json()) as { type?: string; detail?: string };
    if ((p.type === NOT_INVITED || p.type === SUSPENDED) && p.detail) return p.detail;
  } catch {
    /* no problem body */
  }
  return "Verify your email address, then sign in again.";
}

let current: AuthService | undefined;
/** Ends the console's own session, for its Sign out buttons. On sample data there is none, and this does nothing. */
export const signOut = () => void current?.signOut();
/** Signed in by the API's session cookie. Only then does the API keep sessions, and so a list of the user's devices. */
export const hasCookieSession = () => current?.cookie === true;

/** How long Sign out waits for the API to record it before it goes on: the user sees only a loader until then. */
const SIGN_OUT_MARK_MS = 5000;
/** How long each try to end the API's session may take. */
const SIGN_OUT_TRY_MS = 10_000;

/** The provider of the last sign-in in this browser (no token): a reload goes back through it. */
const RESUME_KEY = "locksmith.console.resume";
/** Set while a reload's trip to the issuer is under way, so a failing issuer session cannot loop. Holds the time
 * the trip started (ms), so the callback can tell an issuer session reused from a real sign-in. */
const RESUMING_KEY = "locksmith.console.resuming";
/** Clock skew allowed between this browser and the issuer before a resume counts as a reused session. Generous on
 * purpose: a reload within this window of a real sign-in records one more sign-in, which beats missing one. */
const RESUME_SKEW_MS = 5 * 60 * 1000;
const PROVIDERS: readonly Provider[] = ["github", "google", "email"];
/** What a reload goes back through: a provider, or single sign-on, whose issuer session answers without a hint. */
type Resume = Provider | "sso";
const RESUMES: readonly Resume[] = [...PROVIDERS, "sso"];
const stored = (s: Storage, k: string): string | null => {
  try {
    return s.getItem(k);
  } catch {
    return null;
  }
};
const store = (s: Storage, k: string, v: string | null) => {
  try {
    if (v === null) s.removeItem(k);
    else s.setItem(k, v);
  } catch {
    /* storage blocked: a reload shows the sign-in page, as before */
  }
};

/** `24 January 2027`, in the browser's language. */
export const longDay = (at: string) => new Date(at).toLocaleDateString(undefined, { dateStyle: "long" });

/** When the account this browser just deleted is erased, for the sign-in page it lands on. Storage may be blocked;
 * the email about the deletion says the same. */
const DELETED_KEY = "locksmith.console.account-deleted";
export const noteDeleted = (eraseAfter: string) => store(sessionStorage, DELETED_KEY, eraseAfter);
/** What the sign-in page says after the account was deleted here, once. */
export function takeDeletedNotice(): string | undefined {
  const at = stored(sessionStorage, DELETED_KEY);
  store(sessionStorage, DELETED_KEY, null);
  return at ? `Your account is deleted. To undo it, sign in before ${longDay(at)}.` : undefined;
}

const IDP_HINTS: Partial<Record<Provider, string>> = { github: "github", google: "google" };
const COGNITO_IDPS: Partial<Record<Provider, string>> = { github: "GitHub", google: "Google" };

/**
 * The ways to sign in the page offers: the configured ones, else all three on Keycloak and Google and email on
 * Cognito. Cognito brokers OIDC only, so its GitHub is a bridge a deployment adds to the pool as `GitHub` and then
 * names in the console's providers setting.
 */
const offered = (configured: Provider[] | undefined, cognito: boolean): Provider[] =>
  configured?.length ? PROVIDERS.filter((p) => configured.includes(p)) : cognito ? ["google", "email"] : [...PROVIDERS];

export function createAuth(cfg: AuthConfig): AuthService {
  const base = cfg.issuer.replace(/\/$/, "");
  const oidc = `${base}/protocol/openid-connect`;
  const host = cfg.hostedDomain?.replace(/\/$/, "");
  const navigate = cfg.navigate ?? ((u: string) => window.location.assign(u));
  const mgr = new Manager(
    {
      authority: base,
      client_id: cfg.clientId,
      redirect_uri: cfg.redirectUri,
      post_logout_redirect_uri: cfg.redirectUri,
      response_type: "code",
      scope: "openid email profile",
      // Static metadata: no discovery round trip. Keycloak path layout.
      metadata: host
        ? // Cognito: tokens are issued by `base` but served from the hosted-UI domain.
          {
            issuer: base,
            authorization_endpoint: `${host}/oauth2/authorize`,
            token_endpoint: `${host}/oauth2/token`,
            end_session_endpoint: `${host}/logout`,
            jwks_uri: `${base}/.well-known/jwks.json`,
          }
        : {
            issuer: base,
            authorization_endpoint: `${oidc}/auth`,
            token_endpoint: `${oidc}/token`,
            end_session_endpoint: `${oidc}/logout`,
            jwks_uri: `${oidc}/certs`,
          },
      userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
      stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
      automaticSilentRenew: true, // refresh-token renewal; no iframe
      loadUserInfo: false,
      // The library's default protocol-claim filter without `auth_time`, which a reload reads (see `start`).
      filterProtocolClaims: ["nbf", "jti", "nonce", "acr", "amr", "azp", "at_hash"],
    },
    navigate,
  );

  // The Locksmith Keycloak theme reads `ls_theme` from the first page's URL, so a light or dark choice made on the
  // console's sign-in page carries over to Keycloak's origin. Cognito gets nothing it doesn't know.
  // The resource indicator, when set, goes to either issuer.
  const look = (): Record<string, string> => ({
    ...(host ? {} : { ls_theme: localStorage.getItem(APPEARANCE_STORAGE_KEY) ?? "system" }),
    ...(cfg.resource ? { resource: cfg.resource } : {}),
  });
  const here = () => safeReturnTo(window.location.pathname + window.location.search + window.location.hash);
  let state: AuthState = { status: "loading" };
  let user: User | null = null;
  const subs = new Set<(s: AuthState) => void>();
  const set = (s: AuthState) => {
    state = s;
    subs.forEach((f) => f(s));
  };
  const forget = () => {
    store(localStorage, RESUME_KEY, null);
    store(sessionStorage, RESUMING_KEY, null);
  };
  let leaving = false; // signing out: a token that ends meanwhile must not bring up the sign-in page
  const expire = (notice: string) => {
    if (leaving) return;
    forget();
    user = null;
    void mgr.removeUser();
    set({ status: "signed-out", notice });
  };
  const adopt = (u: User, leaving = false) => {
    user = u;
    const { email, name } = u.profile;
    set({ status: "signed-in", user: { accessToken: u.access_token, email, name, ...(leaving ? { leaving } : {}) } });
  };

  mgr.events.addUserLoaded((u) => {
    if (user) adopt(u);
  }); // silent renewal replaced the tokens
  mgr.events.addAccessTokenExpired(() => expire("Your session expired. Sign in again."));
  mgr.events.addSilentRenewError(() => expire("Your session expired. Sign in again."));

  const call = cfg.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const sleep = cfg.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const now = cfg.now ?? (() => Date.now());
  const api = (path: string, token: string, signal?: AbortSignal) =>
    call(`${cfg.apiBase ?? ""}${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      cache: "no-store",
      signal,
    });

  /**
   * Records the sign-in (`POST /v1/auth/sign-in`), asking again while the API answers 503 for up to `WAKE_WAIT_MS`.
   * Undefined when it still answered 503 then. Only a 503 is asked again: it means the database was not reached, so
   * nothing was recorded. After a 502, a 504 or a dropped connection the API may have recorded the sign-in already,
   * and the audit ledger keeps every event, so those are not repeated.
   */
  const recordSignIn = async (token: string): Promise<Response | undefined> => {
    const until = now() + WAKE_WAIT_MS;
    for (let tries = 1; ; tries++) {
      const r = await api("/v1/auth/sign-in", token);
      if (r.status !== 503) return r;
      if (now() >= until) return undefined;
      await sleep(Math.min(1000 * tries, 5000));
    }
  };

  /** To the issuer, through `idp` when given (a company connection), else through the provider's own hint. */
  const go = async (provider: Resume, loginHint?: string, idp?: string) => {
    const hint = idp ?? (provider === "sso" ? undefined : host ? COGNITO_IDPS[provider] : IDP_HINTS[provider]);
    await mgr.redirectToSignin({
      state: { returnTo: here(), provider },
      extraQueryParams: {
        ...(hint ? { [host ? "identity_provider" : "kc_idp_hint"]: hint } : {}),
        ...look(),
        ...(loginHint ? { login_hint: loginHint } : {}),
      },
    });
  };

  const service: AuthService = {
    providers: offered(cfg.providers, !!host),
    async start() {
      const link = takeStartLink();
      const q = new URLSearchParams(window.location.search);
      if (!(q.has("code") || q.has("error")) || !q.has("state")) {
        // An emailed link. "email" sends no provider hint, so the issuer shows every way in with the address filled in.
        if (link) return go(link.provider ?? "email", link.email);
        // A reload or a new tab of someone who signed in here: back through the same provider, once.
        const last = stored(localStorage, RESUME_KEY) as Resume | null;
        if (last && RESUMES.includes(last) && !stored(sessionStorage, RESUMING_KEY)) {
          store(sessionStorage, RESUMING_KEY, String(Date.now()));
          await go(last);
          return;
        }
        store(sessionStorage, RESUMING_KEY, null);
        set({ status: "signed-out" });
        return;
      }
      try {
        const u = await mgr.signinCallback(window.location.href);
        const back = u?.state as { returnTo?: string; provider?: Resume } | undefined;
        const returnTo = safeReturnTo(back?.returnTo);
        window.history.replaceState(null, "", returnTo); // drop code and state from the URL
        if (!u) {
          forget();
          set({ status: "signed-out" });
          return;
        }
        user = u; // held in memory only; the UI stays signed out until the API accepts the sign-in
        // A reload or new tab comes back through the issuer's existing session. That is the same session, not a new
        // sign-in, so it is not recorded again: the issuer's `auth_time` says when the person last really signed in.
        // Only a resume can skip it, and a resume only follows a sign-in the API already accepted.
        const resumedAt = Number(stored(sessionStorage, RESUMING_KEY)) || 0;
        const authTime = (u.profile.auth_time ?? 0) * 1000;
        const reused = resumedAt > 0 && authTime > 0 && authTime < resumedAt - RESUME_SKEW_MS;
        // Records auth.sign_in and creates the user and their first workspace on first sign-in. Back from a setup or invite
        // link, the link is what lets a new user in (an invite-only install refuses them before it), so the console
        // records the sign-in after it has used the link.
        const skip = reused || isAdmissionLink(returnTo);
        const r = skip ? undefined : await recordSignIn(u.access_token);
        const leaving = r !== undefined && (await isLeaving(r));
        if (!skip && !leaving && (!r || !r.ok)) {
          forget();
          user = null;
          await mgr.removeUser();
          set({ status: "signed-out", notice: r ? await rejectedNotice(r) : NOT_STARTED });
          return;
        }
        store(sessionStorage, RESUMING_KEY, null);
        if (back?.provider && RESUMES.includes(back.provider)) store(localStorage, RESUME_KEY, back.provider);
        adopt(u, leaving);
      } catch {
        forget();
        user = null;
        window.history.replaceState(null, "", "/");
        set({ status: "signed-out", notice: "Sign-in failed. Try again." });
      }
    },
    signIn: (p, loginHint) => go(p, loginHint),
    singleSignOn: cfg.singleSignOn
      ? async (email: string) => {
          // A failed request rejects (the page says Locksmith could not be reached); only an answer of "no
          // connection" (or a malformed address, 400) resolves false.
          const r = await call(`${cfg.apiBase ?? ""}/v1/sso/discover`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ email }),
            cache: "no-store",
          });
          if (r.status === 400 || r.status === 422) return false;
          if (!r.ok) throw new Error(`single sign-on lookup failed (${r.status})`);
          const connection = ((await r.json()) as { connection?: unknown }).connection;
          if (typeof connection !== "string" || !connection) return false;
          await go("sso", email, connection);
          return true;
        }
      : undefined,
    // Keycloak opens registration on `prompt=create`; Cognito's managed login serves it at /signup, which takes
    // the same query as /oauth2/authorize. The return path is kept, so an invite link survives sign-up.
    signUp:
      (cfg.signUp ?? !host)
        ? async (loginHint?: string) => {
            await mgr.redirectToSignin(
              {
                state: { returnTo: here(), provider: "email" },
                extraQueryParams: { ...look(), ...(loginHint ? { login_hint: loginHint } : {}) },
                ...(host ? {} : { prompt: "create" }),
              },
              host ? (u) => u.replace(`${host}/oauth2/authorize`, `${host}/signup`) : undefined,
            );
          }
        : undefined,
    async signOut() {
      forget();
      const u = user;
      user = null;
      if (!u) return set({ status: "signed-out" });
      // The sign-in page waits until the issuer has ended its session and sends the browser back: a sign-in started
      // before that cancels the sign-out, and the issuer lets the same user straight back in.
      leaving = true;
      set({ status: "loading" });
      try {
        await api("/v1/auth/sign-out", u.access_token, AbortSignal.timeout(SIGN_OUT_MARK_MS));
      } catch {
        /* the audit marker is best effort */
      }
      try {
        await mgr.removeUser();
        // Cognito's /logout wants client_id and logout_uri instead of the OIDC post_logout params.
        await mgr.redirectToSignout({
          id_token_hint: u.id_token,
          extraQueryParams: host ? { client_id: cfg.clientId, logout_uri: cfg.redirectUri } : undefined,
        });
      } catch {
        leaving = false;
        set({ status: "signed-out" }); // no way to the issuer: this page has forgotten the tokens all the same
      }
    },
    token: () => (user && !user.expired ? user.access_token : undefined),
    getState: () => state,
    subscribe(fn) {
      subs.add(fn);
      return () => {
        subs.delete(fn);
      };
    },
  };
  current = service;
  return service;
}

/** The header the API requires, with the session cookie, on every request that changes something (CSRF). */
const CSRF_HEADER = "x-locksmith-csrf";

/**
 * Wraps `inner` so a request that changes something (not GET or HEAD) to `apiPrefix` on this origin carries
 * `X-Locksmith-CSRF: 1`, which the API requires alongside the session cookie. A cross-site form or script cannot
 * set it. Other origins (the issuer) are not touched.
 */
export function csrfFetch(inner: typeof fetch, apiPrefix: string, origin = location.origin): typeof fetch {
  return (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input), origin);
    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    if (url.origin !== origin || !url.pathname.startsWith(apiPrefix) || method === "GET" || method === "HEAD")
      return inner(input, init);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set(CSRF_HEADER, "1");
    return inner(input, { ...init, headers });
  };
}

/** What the sign-in page says for each reason the API's callback gives (`?sign_in=`). */
const REFUSALS: Record<string, string> = {
  "not-invited": "This Locksmith lets in invited users only. Ask an admin for an invite, then sign in again.",
  "email-unverified": "Verify your email address, then sign in again.",
  suspended: "This account is suspended. If you think this is a mistake, contact Locksmith support.",
  failed: "Sign-in failed. Try again.",
};

/** What an emailed "Log in" button asks for: to go straight to the issuer, with the address it was sent to filled in. */
interface StartLink {
  provider?: Provider;
  email?: string;
}

/**
 * Reads `?start=login&email=...` (or `start=google`, `github`, `email`: that way of signing in) and takes both off the
 * address, so a reload does not start again. Undefined on any other address.
 */
function takeStartLink(): StartLink | undefined {
  const q = new URLSearchParams(window.location.search);
  const start = q.get("start");
  const provider = PROVIDERS.find((p) => p === start);
  if (!provider && start !== "login") return undefined;
  const email = q.get("email") ?? undefined;
  q.delete("start");
  q.delete("email");
  const rest = q.toString();
  window.history.replaceState(null, "", `${window.location.pathname}${rest ? `?${rest}` : ""}${window.location.hash}`);
  return { provider, email };
}

/** What the sign-in page says when the API could not end the session. */
export const SIGN_OUT_UNFINISHED =
  "Locksmith could not end your session on this browser. Reload the page, then sign out again.";

/** Set just before the browser goes to `/v1/auth/login`, so the page it comes back to records one sign-in. */
const SIGNING_IN_KEY = "locksmith.console.signing-in";

type CookieAuthConfig = Pick<
  AuthConfig,
  "issuer" | "clientId" | "redirectUri" | "hostedDomain" | "signUp" | "apiBase" | "providers" | "singleSignOn"
> &
  Pick<AuthConfig, "navigate" | "fetch" | "sleep" | "now">;

/**
 * Sign-in through the API's session cookie (the API is the OIDC client and keeps the tokens; locksmith#1189). The
 * browser holds only an HttpOnly cookie, so a reload or a new tab is still signed in without a trip to the issuer,
 * and the second step (2FA) proven in this session stays proven. Needs the API on this origin.
 */
export function createCookieAuth(cfg: CookieAuthConfig): AuthService {
  const api = (cfg.apiBase ?? "").replace(/\/$/, "");
  const host = cfg.hostedDomain?.replace(/\/$/, "");
  const navigate = cfg.navigate ?? ((u: string) => window.location.assign(u));
  const call = cfg.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const sleep = cfg.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const now = cfg.now ?? (() => Date.now());
  const post = (path: string, signal?: AbortSignal) =>
    call(`${api}${path}`, { method: "POST", headers: { [CSRF_HEADER]: "1" }, cache: "no-store", signal });
  const here = () => safeReturnTo(window.location.pathname + window.location.search + window.location.hash);
  let state: AuthState = { status: "loading" };
  const subs = new Set<(s: AuthState) => void>();
  const set = (s: AuthState) => {
    state = s;
    subs.forEach((f) => f(s));
  };
  /** Answers 503 while the API's database starts: asked again for up to `WAKE_WAIT_MS`; undefined if it never woke. */
  const patiently = async (ask: () => Promise<Response>): Promise<Response | undefined> => {
    const until = now() + WAKE_WAIT_MS;
    for (let tries = 1; ; tries++) {
      const r = await ask();
      if (r.status !== 503) return r;
      if (now() >= until) return undefined;
      await sleep(Math.min(1000 * tries, 5000));
    }
  };

  /** To the issuer through the API, `hints` being the provider hint and the login hint. */
  const go = (hints: Record<string, string | undefined>) => {
    const q = new URLSearchParams({ return_to: here() });
    for (const [k, v] of Object.entries(hints)) if (v) q.set(k, v);
    // An iPad presents itself as a Mac, but no Mac has a touch screen: say so, for the user's list of devices.
    if (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1) q.set("device", "tablet");
    // The Locksmith Keycloak theme reads `ls_theme`; Cognito gets nothing it doesn't know.
    if (!host) q.set("ls_theme", localStorage.getItem(APPEARANCE_STORAGE_KEY) ?? "system");
    store(sessionStorage, SIGNING_IN_KEY, "1");
    navigate(`${api}/v1/auth/login?${q}`);
  };
  const via = (provider: Provider | "sso", idp?: string) => {
    const hint = idp ?? (provider === "sso" ? undefined : host ? COGNITO_IDPS[provider] : IDP_HINTS[provider]);
    return hint ? { [host ? "identity_provider" : "kc_idp_hint"]: hint } : {};
  };

  const service: AuthService = {
    cookie: true,
    providers: offered(cfg.providers, !!host),
    async start() {
      // A token-era resume would send a reload to the issuer: the cookie makes it pointless.
      store(localStorage, RESUME_KEY, null);
      store(sessionStorage, RESUMING_KEY, null);
      const fresh = stored(sessionStorage, SIGNING_IN_KEY) !== null;
      store(sessionStorage, SIGNING_IN_KEY, null);
      const link = takeStartLink();
      // The API's callback sends a sign-in it refused back here with its reason.
      const q = new URLSearchParams(window.location.search);
      const refused = q.get("sign_in");
      if (refused !== null) {
        q.delete("sign_in");
        const rest = q.toString();
        window.history.replaceState(
          null,
          "",
          `${window.location.pathname}${rest ? `?${rest}` : ""}${window.location.hash}`,
        );
        if (refused === "tested" || refused === "test-failed")
          return set({ status: "tested", worked: refused === "tested" });
        return set({ status: "signed-out", notice: REFUSALS[refused] ?? REFUSALS.failed });
      }
      try {
        const me = await patiently(() => call(`${api}/v1/me`, { cache: "no-store" }));
        if (!me) return set({ status: "signed-out", notice: NOT_STARTED });
        if (me.status === 401 && link && !fresh)
          return go({ ...(link.provider ? via(link.provider) : {}), login_hint: link.email });
        if (me.status === 401) return set({ status: "signed-out", notice: fresh ? REFUSALS.failed : undefined });
        if (await isLeaving(me)) return set({ status: "signed-in", user: { accessToken: "", leaving: true } });
        // Back to a setup or invite link the install does not admit this person without: the link lets them in.
        if (me.status === 403 && isAdmissionLink(here()))
          return set({ status: "signed-in", user: { accessToken: "" } });
        if (!me.ok) {
          await post("/v1/auth/logout").catch(() => undefined);
          return set({ status: "signed-out", notice: await rejectedNotice(me) });
        }
        const who = (await me.json()) as { email?: string; display_name?: string };
        // Back from the issuer (not a reload): record auth.sign_in, which also admits a first-time user. Back from a
        // setup or invite link, the console records it after using the link.
        if (fresh && !isAdmissionLink(here())) {
          const r = await patiently(() => post("/v1/auth/sign-in"));
          if (!r || !r.ok) {
            await post("/v1/auth/logout").catch(() => undefined);
            return set({ status: "signed-out", notice: r ? await rejectedNotice(r) : NOT_STARTED });
          }
        }
        set({ status: "signed-in", user: { accessToken: "", email: who.email, name: who.display_name } });
      } catch {
        set({ status: "signed-out", notice: fresh ? "Sign-in failed. Try again." : undefined });
      }
    },
    signIn: async (p, loginHint) => go({ ...via(p), login_hint: loginHint }),
    singleSignOn: cfg.singleSignOn
      ? async (email: string) => {
          const r = await call(`${api}/v1/sso/discover`, {
            method: "POST",
            headers: { "content-type": "application/json", [CSRF_HEADER]: "1" },
            body: JSON.stringify({ email }),
            cache: "no-store",
          });
          if (r.status === 400 || r.status === 422) return false;
          if (!r.ok) throw new Error(`single sign-on lookup failed (${r.status})`);
          const connection = ((await r.json()) as { connection?: unknown }).connection;
          if (typeof connection !== "string" || !connection) return false;
          go({ ...via("sso", connection), login_hint: email });
          return true;
        }
      : undefined,
    // Keycloak opens registration on `prompt=create`. Cognito serves it on its own /signup page, which the API's
    // login does not reach: no sign-up there (the Cognito pool is invite-only by default).
    signUp:
      !host && (cfg.signUp ?? true)
        ? async (loginHint?: string) => go({ prompt: "create", login_hint: loginHint })
        : undefined,
    async signOut() {
      set({ status: "loading" }); // no sign-in page until the issuer sends the browser back, as in createAuth
      try {
        await post("/v1/auth/sign-out", AbortSignal.timeout(SIGN_OUT_MARK_MS)); // the audit marker, best effort
      } catch {
        /* best effort */
      }
      // Ends the session and revokes its refresh token. Until that has happened, going to the issuer's logout would
      // bring the person back signed in, so a failure stops here and says so (a 401: the session had already ended).
      let ended = false;
      for (let tries = 1; tries <= 3 && !ended; tries++) {
        const r = await post("/v1/auth/logout", AbortSignal.timeout(SIGN_OUT_TRY_MS)).catch(() => undefined);
        ended = r !== undefined && (r.ok || r.status === 401);
        if (!ended && tries < 3) await sleep(500 * tries);
      }
      if (!ended) return set({ status: "signed-out", notice: SIGN_OUT_UNFINISHED });
      // End the issuer's own session too, or the next sign-in on this browser goes through without asking. Cognito's
      // /logout clears its domain's session for any client of the pool; it wants client_id and logout_uri.
      const back = encodeURIComponent(cfg.redirectUri);
      const client = encodeURIComponent(cfg.clientId);
      navigate(
        host
          ? `${host}/logout?client_id=${client}&logout_uri=${back}`
          : `${cfg.issuer.replace(/\/$/, "")}/protocol/openid-connect/logout?client_id=${client}&post_logout_redirect_uri=${back}`,
      );
    },
    ended: () => {
      if (state.status === "signed-in") set({ status: "signed-out", notice: "Your session expired. Sign in again." });
    },
    token: () => undefined,
    getState: () => state,
    subscribe(fn) {
      subs.add(fn);
      return () => {
        subs.delete(fn);
      };
    },
  };
  current = service;
  return service;
}
