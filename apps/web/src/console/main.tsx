// The Locksmith web console. This is the product's UI and where its work continues. Served by `vite` at /.
// With VITE_API_URL set it reads the control plane (./live.ts), as the person who signs in (./SignIn.tsx) at
// VITE_OIDC_ISSUER (client VITE_OIDC_CLIENT_ID), or, with no issuer, as the organization in VITE_DEV_ORG (dev auth only).
// Without VITE_API_URL it runs on the sample data in ./data.ts.
// VITE_API_URL=/ means this origin: `vite` proxies /v1 to the API (vite.config.ts).
// With VITE_SENTRY_DSN set at build time it reports errors, traces and error replays to Sentry
// (@locksmith/browser-telemetry); without it nothing loads or is sent.
import { StrictMode } from "react";
import type { ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { createClient } from "@locksmith/control-plane-client";
import {
  apiTargets,
  ErrorBoundary,
  reportError,
  sentryDsn,
  sessionBaggageFetch,
  sessionId,
  startTelemetry,
} from "@locksmith/browser-telemetry";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import "../app.css";
import "./kit-compat.css";
import "./console.css";
import { Loader } from "@locksmith-hq/ui/loader";
import { createAuth, createCookieAuth, csrfFetch, parseProviders, takeDeletedNotice } from "./auth";
import { previewInvite } from "./invite";
import { refusedSignIn, refusedSignInPage, SignIn } from "./SignIn";
import {
  type AccountDeletionView,
  chooseOrg,
  type DeletedWorkspace,
  linkedOrg,
  load,
  rememberOrg,
  openableOrgs,
} from "./live";
import { signedOriginFetch } from "./signed-origin";
import { TermsPage } from "./Terms";
import {
  codeApi,
  DELETION_PENDING,
  EmailCodePage,
  InviteConfirmPage,
  InviteRefusedPage,
  type OtherWorkspace,
  problemType,
  SECOND_STEP,
  stepUpApi,
} from "./EmailCode";
import { withFreshCode } from "./stepUp";
import { loadSettings, selfHosted, setting } from "./runtimeSettings";
import { selfHostedPermissions } from "./data";
import { localZone } from "./time";
import { CrashScreen } from "./CrashScreen";
import { InsecurePage } from "./InsecurePage";
import { paid } from "./paid";

const reactRoot = createRoot(document.getElementById("root")!);
/** Every screen renders inside the root error boundary: a render error shows a calm page, not a blank one. */
const root = {
  render: (node: ReactNode) => reactRoot.render(<ErrorBoundary fallback={<CrashScreen />}>{node}</ErrorBoundary>),
};
// A self-hosted build reads its settings from the server first (./runtimeSettings.ts); a cloud build has them built in.
let settingsFailed: unknown;
await loadSettings().catch((e: unknown) => (settingsFailed = e));
if (!settingsFailed && selfHosted()) selfHostedPermissions();
const url: string | undefined = setting("VITE_API_URL");
const org: string | undefined = import.meta.env.VITE_DEV_ORG;
const issuer: string | undefined = setting("VITE_OIDC_ISSUER");
const clientId: string | undefined = setting("VITE_OIDC_CLIENT_ID");
// "1" when the API sits behind CloudFront origin access control on this origin (the dev console on AWS).
if (import.meta.env.VITE_API_SIGNED_ORIGIN === "1")
  globalThis.fetch = signedOriginFetch(globalThis.fetch.bind(globalThis), "/v1");
// Every change to this origin's API says it comes from the console (X-Locksmith-CSRF), which the API requires with a
// session cookie. Outermost, so the signed-origin wrapper signs it too.
globalThis.fetch = csrfFetch(globalThis.fetch.bind(globalThis), "/v1");
// One id per tab ties together everything this person does; it goes in `baggage` to our own API only. Trace headers
// and the id go to this origin's /v1. An API on another origin gets them only in a Sentry build that also sets
// VITE_SENTRY_TRACE_API=1, once that API's CORS allows `traceparent`, `baggage` and `sentry-trace`: a header it does
// not allow fails the preflight, and with it every call.
const session = sessionId();
const traceCrossOrigin = Boolean(sentryDsn(import.meta.env)) && import.meta.env.VITE_SENTRY_TRACE_API === "1";
const traceTargets = apiTargets(traceCrossOrigin ? url : undefined);
await startTelemetry({
  env: import.meta.env,
  propagateTo: traceTargets,
  tags: { "ls.session_id": session },
});
globalThis.fetch = sessionBaggageFetch(globalThis.fetch.bind(globalThis), traceTargets, session);

/** The build has single sign-on: its paid pages include the setup page (git-ignored and empty in the open build). */
const hasSingleSignOn = Object.keys(import.meta.glob("./paid/sso.tsx")).length > 0;

/** The build's gate for signed-out visitors (git-ignored and absent in the open build): see `Paid.Gate`. */
const gateFile = Object.values(import.meta.glob("./paid/gate.tsx"))[0];
const hasGate = gateFile !== undefined;
async function loadGate() {
  await gateFile?.();
  return paid.Gate;
}

/** The browser may restore a page it left for the issuer just as it was, its loader included: load it again. */
const startOverWhenRestored = () => addEventListener("pageshow", (e) => e.persisted && location.reload());

/** Reads the control plane when one is configured. False when the person has to sign in first. */
async function open(): Promise<boolean> {
  if (globalThis.isSecureContext === false) {
    root.render(<InsecurePage />);
    return false;
  }
  // Unset or empty (an unset repository variable reaches the build as "") means sample data; "/" means this origin.
  if (!url) return true;
  const base = url.replace(/\/$/, "");
  if (!(issuer && clientId)) {
    if (org) await load(createClient(org, base), org);
    return true;
  }
  const signInSettings = {
    issuer,
    clientId,
    redirectUri: `${location.origin}/`,
    hostedDomain: import.meta.env.VITE_OIDC_HOSTED_DOMAIN,
    // "1" or "0" overrides the issuer's default (Keycloak: on, Cognito: off).
    signUp: setting("VITE_OIDC_SIGNUP") ? setting("VITE_OIDC_SIGNUP") === "1" : undefined,
    apiBase: base,
    providers: parseProviders(setting("VITE_OIDC_PROVIDERS")),
    singleSignOn: hasSingleSignOn,
  };
  // "1": the API signs the person in and keeps the tokens; the browser holds only its HttpOnly session cookie, so a
  // reload stays signed in (locksmith#1189). Only with the API on this origin: its CORS allows no credentials.
  const cookieSession =
    setting("VITE_OIDC_COOKIE_SESSION") === "1" && new URL(base || "/", location.origin).origin === location.origin;
  const auth = cookieSession
    ? createCookieAuth(signInSettings)
    : createAuth({
        ...signInSettings,
        // The API's audience, requested as the access token's `aud` (Cognito sets none otherwise).
        resource: setting("VITE_OIDC_RESOURCE") || undefined,
      });
  // An invite link's page names the address it is for and hands it to the issuer's page (no sign-in needed to ask).
  const inviteToken = /^#\/invite\/([\w-]+)$/.exec(location.hash)?.[1];
  const invited = inviteToken ? previewInvite(base, inviteToken) : Promise.resolve(undefined);
  // The sign-in page says what the invite is for, so whoever signs in from it has agreed to join.
  const INVITE_SHOWN = "ls.invite-shown";
  const signIn = (notice?: string) => {
    root.render(<SignIn auth={auth} notice={notice} />);
    void invited.then((invite) => {
      if (!inviteToken || typeof invite !== "object") return;
      sessionStorage.setItem(INVITE_SHOWN, inviteToken);
      root.render(<SignIn auth={auth} notice={notice} invite={invite} />);
    });
  };
  // A build with a gate (the cloud's waiting list) shows it to a signed-out visitor first. An invite link and an MCP
  // client signing its agent in go straight to the sign-in page.
  const page = (notice?: string) => {
    if (!hasGate || inviteToken || location.pathname === "/connect") return signIn(notice);
    void loadGate()
      .then((Gate) =>
        root.render(
          Gate ? <Gate notice={notice} showSignIn={() => signIn()} /> : <SignIn auth={auth} notice={notice} />,
        ),
      )
      .catch(() => signIn(notice));
  };
  root.render(<Loader fill label="Signing in" />);
  await auth.start();
  const s = auth.getState();
  // Still loading: a reload is on its way back through the issuer. Keep the loader up; the sign-in page would flash.
  if (s.status === "loading") {
    // Back from the issuer's page without signing in, the browser may restore this page as it was: start over,
    // and this time the sign-in page shows (one trip to the issuer per tab).
    startOverWhenRestored();
    return false;
  }
  if (s.status === "tested") {
    const { TestedPage } = await import("./TestedPage");
    root.render(<TestedPage worked={s.worked} />);
    return false;
  }
  if (s.status !== "signed-in") {
    page(s.notice ?? takeDeletedNotice());
    return false;
  }
  // A session that ends later (expiry, Sign out) goes back to the sign-in page.
  auth.subscribe((n) => {
    if (n.status === "signed-out") page(n.notice);
    // Signing out: off to the issuer, which sends the browser back to the sign-in page.
    if (n.status === "loading") {
      startOverWhenRestored();
      root.render(<Loader fill label="Signing out" />);
    }
  });
  const token = () => auth.token();
  // Signed in by the session cookie: a 401 means it ended, and the person goes back to the sign-in page.
  const cookie = auth.cookie ? { onUnauthorized: () => auth.ended?.() } : undefined;
  const client = (orgId: string) => createClient(orgId, base, token, cookie);
  const account = client("");
  // They deleted their account and it is not erased yet: the page that undoes it, in place of everything else. An
  // invite link stays in the address, and opens once they keep the account.
  const keepAccount = async () => {
    const { KeepAccountPage } = await import("./AccountDeletion");
    root.render(
      <KeepAccountPage
        read={() => account.send<AccountDeletionView>("GET", "/v1/me/deletion")}
        keep={async () => {
          await account.send("DELETE", "/v1/me/deletion");
          location.reload();
        }}
        signOut={() => void auth.signOut()}
      />,
    );
  };
  if (s.user.leaving) {
    await keepAccount();
    return false;
  }
  // An invite link is #/invite/<token>. The token is spent here and leaves the address bar either way.
  const invite = /^#\/invite\/([\w-]+)$/.exec(location.hash)?.[1];
  if (invite) {
    const told = sessionStorage.getItem(INVITE_SHOWN) === invite;
    sessionStorage.removeItem(INVITE_SHOWN);
    // Signed in before the link was opened: ask first. A link the API no longer knows gets its refusal below.
    // (Back from the issuer, the link was not in the address yet when this page loaded, so it is read now.)
    const early = await invited;
    const read = told ? "gone" : early && early !== "failed" ? early : await previewInvite(base, invite);
    // Never joined unasked: the link stays in the address, so opening it again tries again.
    if (read === "failed") throw new Error("This invite link could not be opened. Reload the page to try again.");
    const open = read === "gone" ? undefined : read;
    const join =
      !open ||
      (await new Promise<boolean>((answer) => {
        const who = auth.getState();
        root.render(
          <InviteConfirmPage
            invite={open}
            email={who.status === "signed-in" ? who.user.email : undefined}
            join={() => answer(true)}
            notNow={() => answer(false)}
            signOut={() => void auth.signOut()}
          />,
        );
      }));
    root.render(<Loader fill label="Signing in" />);
    // A new member starts on Home, not on User Management (self-host trial 8).
    history.replaceState(null, "", `${location.pathname}#/home`);
    try {
      if (join) rememberOrg((await account.acceptInvite(invite)).org_id); // open the organization just joined
    } catch (e) {
      // The API answers every refused invite the same way (404, or not-invited for a user it has not met). Anything
      // else (network, expired session, server error) is not about the account, so it keeps the general message.
      const status = (e as { status?: number } | null)?.status;
      if (status !== 404 && problemType(e) !== "urn:locksmith:problem:not-invited")
        throw new Error("This invite link could not be opened. Try again, or ask whoever invited you for a new one.");
      const who = auth.getState();
      root.render(
        <InviteRefusedPage
          email={who.status === "signed-in" ? who.user.email : undefined}
          signOut={() => void auth.signOut()}
        />,
      );
      return false;
    }
  }
  // A one-time setup link (#/setup/<token>, printed in a new self-hosted install's logs) makes this person its owner.
  const setup = /^#\/setup\/([\w-]+)$/.exec(location.hash)?.[1];
  if (setup) {
    history.replaceState(null, "", `${location.pathname}#/home`);
    try {
      rememberOrg(
        (
          await account.send<{ org_id: string }>("POST", "/v1/setup", {
            token: setup,
          })
        ).org_id,
      );
    } catch {
      throw new Error("This setup link does not work any more. Restart Locksmith and use the new link in its logs.");
    }
  }
  // Back from a setup or invite link, the sign-in is recorded now that the link has let this user in.
  if (invite || setup) await account.send("POST", "/v1/auth/sign-in").catch(() => undefined);
  // A code by email, when the user's own setting or the workspace asks for one: the page, then the call again.
  const codes = codeApi((method, path, body) => account.send(method, path, body));
  const askCode = async () => {
    await new Promise<void>((done) =>
      root.render(<EmailCodePage api={codes} done={done} signOut={() => void auth.signOut()} />),
    );
    root.render(<Loader fill label="Signing in" />);
  };
  // A workspace that refuses this sign-in's method (such as one that requires single sign-on) or its network (an IP
  // allowlist) says what to do.
  const notAllowed = (e: unknown, others?: OtherWorkspace[]) =>
    root.render(refusedSignInPage(e, () => void auth.signOut(), others));
  let listed;
  try {
    // The user's own 2FA setting gates every workspace, the one the list is read through included.
    for (;;) {
      try {
        listed = await account.listOrgs();
        break;
      } catch (e) {
        if (problemType(e) !== SECOND_STEP) throw e;
        await askCode();
      }
    }
  } catch (e) {
    if (problemType(e) === DELETION_PENDING) {
      await keepAccount();
      return false;
    }
    // A self-hosted install lets in invited users only.
    if ((e as { problem?: { type?: string } }).problem?.type === "urn:locksmith:problem:not-invited") {
      page((e as Error).message);
      return false;
    }
    if (refusedSignIn(e)) {
      notAllowed(e);
      return false;
    }
    throw e;
  }
  // The signed-in user, read once: the workspace whose single sign-on they came through, and the terms below.
  const me = await account.getMe().catch(() => null);
  // In no workspace yet (decision WA-2: invited and single sign-on users get none of their own, and anyone can delete
  // their last one): create one before the console, which always shows a workspace.
  if (listed.length === 0 && setting("VITE_SINGLE_WORKSPACE") !== "1") {
    const { FirstWorkspacePage, suggestedWorkspaceName } = await import("./FirstWorkspace");
    const who = auth.getState();
    const email = who.status === "signed-in" ? who.user.email : undefined;
    // They may be here because they deleted their only workspace: it can come back. Nothing to restore on a failure.
    const deleted = await account
      .send<{ items: DeletedWorkspace[] }>("GET", "/v1/me/deleted-orgs")
      .then((l) => l.items)
      .catch(() => []);
    root.render(
      <FirstWorkspacePage
        deleted={deleted}
        codes={stepUpApi((method, path, body) => account.send(method, path, body))}
        restore={async (w) => {
          await withFreshCode(() => account.send("POST", `/v1/orgs/${encodeURIComponent(w.id)}/restore`, {}));
          rememberOrg(w.id);
          location.reload();
        }}
        suggested={suggestedWorkspaceName(me?.email ?? email)}
        create={async (name) => {
          const made = await account.send<{ id: string }>("POST", "/v1/orgs", {
            name,
          });
          rememberOrg(made.id);
          location.reload();
        }}
        signOut={() => void auth.signOut()}
      />,
    );
    return false;
  }
  const { orgs: mine, ssoWorkspace } = openableOrgs(listed, me?.single_sign_on_workspace ?? null);
  const browserTimezone = () => {
    try {
      return localZone() || undefined;
    } catch {
      return undefined;
    }
  };
  // A link that names its workspace opens that one, when the user is in it.
  const linked = linkedOrg(location.hash);
  const chosen = mine.find((o) => o.id === linked) ?? chooseOrg(mine, ssoWorkspace);
  // The workspace's sign-in rules: a code by email first when it (or the user) asks for one, and a page saying how to
  // sign in when it does not accept this sign-in's method.
  const gate = chosen ? client(chosen.id) : account;
  for (;;) {
    try {
      await gate.send("GET", "/v1/orgs/current");
      break;
    } catch (e) {
      if (problemType(e) === SECOND_STEP) {
        await askCode();
        continue;
      }
      if (refusedSignIn(e)) {
        // The way out: the user's other workspaces, the one they signed in through (single sign-on) first.
        const others = mine
          .filter((o) => o.id !== chosen?.id)
          .sort((a, b) => Number(b.id === ssoWorkspace) - Number(a.id === ssoWorkspace));
        notAllowed(
          e,
          others.map((o) => ({
            id: o.id,
            name: o.name,
            open: () => {
              rememberOrg(o.id);
              location.reload();
            },
          })),
        );
        return false;
      }
      // Anything else surfaces where it did before: in the load below.
      break;
    }
  }
  // The terms of service, on an install that has them (Locksmith Cloud): accepted once per version, before the
  // console. The API, the CLI and agents never wait on this, so it never keeps anyone from their secrets.
  if (me?.terms && !me.terms.accepted) {
    const terms = me.terms;
    await new Promise<void>((done) =>
      root.render(
        <TermsPage
          terms={terms}
          accept={(version) => account.send("POST", "/v1/me/terms", { version })}
          done={done}
          signOut={() => void auth.signOut()}
        />,
      ),
    );
    root.render(<Loader fill label="Signing in" />);
  }
  // An MCP client signing its agent in (c1-connect-agent): the Connect page instead of the console.
  if (location.pathname === "/connect") {
    const { Connect, readRequest } = await import("./Connect");
    const request = readRequest(location.search);
    // An app signing in to the hub MCP (m2-hub-authorize): the Authorize page, when the API says the request's
    // resource is the hub's. Any other resource (the gateway's MCP) keeps the agent Connect page.
    if (!("error" in request) && chosen) {
      const { Authorize, readHubRequest } = await import("./Authorize");
      const hub = readHubRequest(request, location.search);
      type ConsentData = import("./Authorize").Consent;
      const load = async (orgId: string): Promise<ConsentData | null> => {
        if (!hub) return null;
        const q = new URLSearchParams({
          client_id: hub.clientId,
          resource: hub.resource,
          scope: hub.scope,
        });
        try {
          return await client(orgId).send<ConsentData>("GET", `/v1/oauth/consent?${q.toString()}`);
        } catch (e) {
          if ((e as { status?: number } | null)?.status === 404) return null;
          throw e;
        }
      };
      if (hub && (await load(chosen.id).catch(() => null))) {
        root.render(
          <StrictMode>
            <Authorize
              app={hub}
              orgs={mine}
              initialOrg={chosen.id}
              person={s.user.name ?? s.user.email ?? ""}
              load={load}
              authorize={(orgId, body) =>
                client(orgId).send<{ redirect_to: string }>("POST", "/v1/oauth/hub/authorize", {
                  client_id: hub.clientId,
                  redirect_uri: hub.redirectUri,
                  resource: hub.resource,
                  code_challenge: hub.codeChallenge,
                  code_challenge_method: hub.codeChallengeMethod,
                  ...(hub.state !== undefined ? { state: hub.state } : {}),
                  ...body,
                })
              }
            />
          </StrictMode>,
        );
        return false;
      }
    }
    root.render(
      <StrictMode>
        <Connect
          request={request}
          orgs={mine}
          initialOrg={chosen?.id}
          approve={(orgId, r) =>
            client(orgId).send<{ redirect_to: string; granted: number }>("POST", "/v1/oauth/authorize", {
              client_id: r.clientId,
              redirect_uri: r.redirectUri,
              code_challenge: r.codeChallenge,
              code_challenge_method: r.codeChallengeMethod,
              ...(r.state !== undefined ? { state: r.state } : {}),
              // The person's timezone, for the agent's profile on the Agents page.
              ...(browserTimezone() ? { timezone: browserTimezone() } : {}),
            })
          }
        />
      </StrictMode>,
    );
    return false;
  }
  // The chosen workspace is named on every request.
  const api = chosen ? client(chosen.id) : account;
  try {
    await load(
      api,
      "current",
      { name: s.user.name ?? s.user.email ?? "", email: s.user.email ?? "" },
      chosen && { orgs: mine, chosen },
    );
  } catch (e) {
    if (!refusedSignIn(e)) throw e;
    notAllowed(e);
    return false;
  }
  return true;
}

/** A share link is #/s/<key>: it opens for anyone who has it, signed in or not, and never loads the console. */
const shareKey = /^#\/s\/([A-Za-z0-9_-]{43})$/.exec(location.hash)?.[1];
/** Password reset (self-hosted): #/forgot and #/reset/<token> open without signing in, like a share link. */
const forgot = location.hash === "#/forgot";
const reset = /^#\/reset\/([A-Za-z0-9_-]{43})$/.exec(location.hash)?.[1];

// A one-time link (a share, an invite, a setup or a password reset) pasted into a tab that is already open changes only
// the part after the "#", which loads nothing: start over, so the link opens here as it does in a new tab.
addEventListener("hashchange", () => {
  if (/^#\/(s|invite|setup|reset)\/[\w-]+$/.test(location.hash)) location.reload();
});

try {
  if (settingsFailed) throw settingsFailed;
  if (shareKey) {
    const { SharedLinkPage } = await import("./Sharing");
    const { Toaster } = await import("@locksmith-hq/ui/sonner");
    root.render(
      <StrictMode>
        <SharedLinkPage client={url ? createClient("", url.replace(/\/$/, "")) : undefined} linkKey={shareKey} />
        <Toaster />
      </StrictMode>,
    );
  } else if (forgot || reset) {
    const { ForgotPasswordPage, ResetPasswordPage } = await import("./PasswordReset");
    const client = url ? createClient("", url.replace(/\/$/, "")) : undefined;
    root.render(
      <StrictMode>
        {reset ? <ResetPasswordPage client={client} token={reset} /> : <ForgotPasswordPage client={client} />}
      </StrictMode>,
    );
  } else if (await open()) {
    // Imported after the load: the console's stores copy ./data when their modules are first evaluated.
    const { Console } = await import("./Console");
    // Paid pages register themselves when a build has them. This folder is git-ignored and empty in the open build.
    await Promise.all(Object.values(import.meta.glob("./paid/*.tsx")).map((page) => page()));
    root.render(
      <StrictMode>
        <Console />
      </StrictMode>,
    );
  }
} catch (e) {
  reportError(e);
  // Never fall back to sample data here: it would look like the organization's own.
  root.render(
    <Alert variant="destructive" className="m-6 w-auto">
      <AlertTitle>The console could not open</AlertTitle>
      <AlertDescription>{e instanceof Error ? e.message : String(e)}</AlertDescription>
    </Alert>,
  );
}
