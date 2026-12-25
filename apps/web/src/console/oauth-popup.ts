// An OAuth sign-in in a popup, through the gateway: a connection's (TokenField.tsx) and an account at an MCP server
// (pages/McpSignIn.tsx), and a private build's own sign-ins, which it reads its own way. The gateway gets the token and
// seals it; this window learns only how the sign-in went.
import type { OAuthFlow, OAuthFlowStarted } from "@locksmith/control-plane-client";
import { useEffect, useRef, useState } from "react";
import { send } from "./live";
import { liveOffered, onLive } from "./live-updates";

/** How long a sign-in may take before the dialog stops waiting for it (the API's own limit is ten minutes). */
const WAIT_MS = 10 * 60 * 1000;
/** How often the dialog looks at the popup, and without live updates reads the sign-in too. */
const POLL_MS = 2000;

const REASONS: Record<string, string> = {
  denied: "The sign-in was turned down.",
  requested: "An owner of the organization must approve the install first. Connect again once they have.",
  not_installed: "Your account cannot reach that installation. Try again.",
  not_admin: "Only an owner of that organization, or the account itself, can connect its installation.",
  not_this_app: "Your account cannot reach that installation. Try again.",
  expired: "The sign-in took too long. Try again.",
  not_configured: "This install has no OAuth app for this provider. Use a token instead.",
};

type Failed = {
  at: "failed";
  /** The API's reason, when it gave one. */
  reason?: string;
  /** What to show when the reason is not one with words of its own. */
  why: string;
  /** Where the provider sends the browser back to, once a sign-in was started. */
  redirectUri?: string;
};
export type OAuthState<F = OAuthFlow> = { at: "idle" } | { at: "waiting" } | { at: "done"; flow: F } | Failed;

/** What a sign-in looks like while it is read: a flow of ours, or a private build's. */
type SignIn = { status: string; reason?: string | null };
/** What starting one answers. */
type Started = Pick<OAuthFlowStarted, "id" | "start_url" | "binding">;
const readFlow = (id: string) => send((r) => r.oauthSignIn(id));

/** What went wrong, in words. `more` are the words of reasons only the caller's sign-in has. */
export const oauthProblem = (s: Failed, more: Record<string, string> = {}): string =>
  (s.reason !== undefined ? (more[s.reason] ?? REASONS[s.reason]) : undefined) ?? s.why;

/**
 * Runs a sign-in in a popup. `begin` must be called in a click, or the browser blocks the popup. `readSignIn` answers how
 * a sign-in stands, by its id.
 */
export function useOAuthPopup<F extends SignIn = OAuthFlow>(
  onDone?: (flow: F) => void,
  readSignIn: (id: string) => Promise<F | undefined> = readFlow as unknown as (id: string) => Promise<F | undefined>,
) {
  const [state, setState] = useState<OAuthState<F>>({ at: "idle" });
  const stop = useRef<() => void>(() => {});
  const mounted = useRef(true);
  const done = useRef(onDone);
  done.current = onDone;
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      stop.current();
    };
  }, []);

  /**
   * Waits for the sign-in in `popup`. The gateway's start page asks this window for the flow's binding before it
   * sends the popup on to the provider, so a start link opened anywhere else starts nothing.
   */
  const watch = (flow: Started, popup: Window) => {
    const start = new URL(flow.start_url);
    const origin = start.origin;
    const redirectUri = origin + start.pathname.replace(/start$/, "callback");
    const until = Date.now() + WAIT_MS;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let over = false;
    let closedReads = 0;
    let bound = false;
    const finish = (next: OAuthState<F>) => {
      over = true;
      stop.current();
      setState(next);
      if (next.at === "done") done.current?.(next.flow);
    };
    const fail = (why: string, reason?: string) => finish({ at: "failed", why, reason, redirectUri });
    // With live updates the server says when the sign-in is over, so this only watches whether the popup was closed.
    const look = () => (liveOffered() && !popup.closed ? later() : read());
    const later = () => {
      if (Date.now() > until) return fail(REASONS.expired!);
      timer = setTimeout(look, POLL_MS);
    };
    const read = () => {
      if (over) return;
      clearTimeout(timer);
      readSignIn(flow.id)
        .then((now) => {
          if (over) return;
          if (now?.status === "done") return finish({ at: "done", flow: now });
          if (now?.status === "failed") return fail("The sign-in did not finish. Try again.", now.reason ?? undefined);
          // The last page closes the popup after the flow is done, so a popup closed on two reads in a row while the
          // flow still waits was closed by the user.
          closedReads = popup.closed ? closedReads + 1 : 0;
          if (closedReads >= 2) return fail("The sign-in window was closed. Try again.");
          later();
        })
        .catch((e: Error & { status?: number }) => {
          if (over) return;
          // A refusal ends the sign-in; a dropped connection or a server error is read again.
          if (e.status !== undefined && e.status < 500) return fail(e.message);
          later();
        });
    };
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== origin || e.source !== popup) return;
      const type = (e.data as { type?: unknown } | null)?.type;
      if (type === "locksmith-oauth-ready" && !bound) {
        bound = true;
        popup.postMessage({ type: "locksmith-oauth-binding", binding: flow.binding }, origin);
      }
      // The popup's last page posts `{type: "locksmith-oauth"}`: read the flow at once. It carries no token and is
      // only a hint; the API's answer decides.
      if (type === "locksmith-oauth") read();
    };
    window.addEventListener("message", onMessage);
    const unhear = onLive("connect", read);
    stop.current = () => {
      over = true;
      unhear();
      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      if (!popup.closed) popup.close();
    };
    popup.location.href = flow.start_url;
    later();
  };

  const begin = (start: () => Promise<Started | undefined>) => {
    stop.current();
    // Opened now, in the click, so the browser lets it through; it goes to the gateway once the flow exists.
    const popup = window.open("", "locksmith-oauth", "popup,width=600,height=720");
    let dropped = false;
    stop.current = () => {
      dropped = true;
      popup?.close();
    };
    setState({ at: "waiting" });
    start()
      .then((flow) => {
        if (dropped || !mounted.current) return popup?.close();
        if (!flow) {
          popup?.close();
          return setState({ at: "failed", why: "Signing in needs a live workspace." });
        }
        if (!popup) return setState({ at: "failed", why: "Allow pop-ups for this site, then try again." });
        watch(flow, popup);
      })
      .catch((e: Error) => {
        popup?.close();
        if (!dropped && mounted.current) setState({ at: "failed", why: e.message });
      });
  };

  return { state, begin };
}
