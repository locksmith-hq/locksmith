import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { Spinner } from "@locksmith-hq/ui/spinner";
import type { IntegrationProvider, OAuthFlowStarted } from "@locksmith/control-plane-client";
import { useEffect, useRef, useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import { secrets } from "./kit";
import { send } from "./live";
import { liveOffered, onLive } from "./live-updates";

type AuthField = IntegrationProvider["auth"][number]["fields"][number];

/**
 * A connection's secret sign-in field (an API token): typed in here and encrypted in this browser before it is sent,
 * or a secret the project already keeps (a connection of the workspace, `project` null, has none to pick). Either way the
 * API never sees the value.
 */
export function TokenField({ f, project, error }: { f: AuthField; project: string | null; error?: string }) {
  const own = secrets.filter((s) => s.project === project);
  const [fromSecret, setFromSecret] = useState(false);
  const toggle = (label: string) => (
    <Button
      type="button"
      variant="link"
      className="h-auto justify-self-start p-0 text-[13px]"
      onClick={() => setFromSecret((x) => !x)}
    >
      {label}
    </Button>
  );
  if (fromSecret && own.length > 0) {
    return (
      <Field>
        <FieldLabel required={f.required}>{f.label}</FieldLabel>
        <Dropdown aria-required={f.required} name={`auth.${f.name}`} aria-label={f.label}>
          {own.map((s) => (
            <Option key={s.id} value={s.id}>
              {s.env} / {s.name}
            </Option>
          ))}
        </Dropdown>
        <FieldDescription>{f.help ? `${f.help} ` : ""}The secret that holds it. Syncs never copy it.</FieldDescription>
        {toggle("Enter it instead")}
      </Field>
    );
  }
  return (
    <div className="grid gap-2">
      <PasswordField
        label={f.label}
        name={`auth.${f.name}.typed`}
        required={f.required}
        placeholder={f.example ?? ""}
        error={error}
        help={`${f.help ? `${f.help} ` : ""}Encrypted in your browser. Locksmith cannot read it.`}
      />
      {own.length > 0 && toggle("Use a project secret")}
    </div>
  );
}

/** How long a sign-in may take before the dialog stops waiting for it (the API's own limit is ten minutes). */
const OAUTH_WAIT_MS = 10 * 60 * 1000;
/** How often the dialog looks at the popup, and without live updates reads the sign-in too. */
const OAUTH_POLL_MS = 2000;

const OAUTH_REASONS: Record<string, string> = {
  denied: "The sign-in was turned down.",
  requested: "An owner of the organization must approve the install first. Connect again once they have.",
  not_installed: "Your account cannot reach that installation. Try again.",
  not_admin: "Only an owner of that organization, or the account itself, can connect its installation.",
  not_this_app: "Your account cannot reach that installation. Try again.",
  expired: "The sign-in took too long. Try again.",
  not_configured: "This install has no OAuth app for this provider. Use a token instead.",
};

type OAuthState = { at: "idle" } | { at: "waiting" } | { at: "done"; ref: string } | { at: "failed"; why: string };

/**
 * A connection's OAuth sign-in: a button that opens the provider's sign-in in a popup through the gateway. The gateway
 * swaps the code for a token set and seals it to the project's key (the workspace's, with no project); this dialog only learns the ref that names it, and
 * sends that with the connection. The popup's last page tells this window it is done; the API says how it went.
 */
export function OAuthSignIn({
  f,
  project,
  provider,
  name,
  install = false,
}: {
  f: AuthField;
  project: string | null;
  provider: string;
  name: string;
  /** The sign-in installs the provider's app (a GitHub App) instead of asking for consent. */
  install?: boolean;
}) {
  const [state, setState] = useState<OAuthState>({ at: "idle" });
  const stop = useRef<() => void>(() => {});
  const mounted = useRef(true);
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
  const watch = (flow: OAuthFlowStarted, popup: Window) => {
    const origin = new URL(flow.start_url).origin;
    const until = Date.now() + OAUTH_WAIT_MS;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let over = false;
    let closedReads = 0;
    let bound = false;
    const finish = (next: OAuthState) => {
      over = true;
      stop.current();
      setState(next);
    };
    // With live updates the server says when the sign-in is over, so this only watches whether the popup was closed.
    const look = () => (liveOffered() && !popup.closed ? later() : read());
    const later = () => {
      if (Date.now() > until) return finish({ at: "failed", why: OAUTH_REASONS.expired! });
      timer = setTimeout(look, OAUTH_POLL_MS);
    };
    const read = () => {
      if (over) return;
      clearTimeout(timer);
      send((r) => r.oauthSignIn(flow.id))
        .then((now) => {
          if (over) return;
          if (now?.status === "done" && now.credential_ref) return finish({ at: "done", ref: now.credential_ref });
          if (now?.status === "failed")
            return finish({
              at: "failed",
              why: OAUTH_REASONS[now.reason ?? ""] ?? "The sign-in did not finish. Try again.",
            });
          // The last page closes the popup after the flow is done, so a popup closed on two reads in a row while the
          // flow still waits was closed by the user.
          closedReads = popup.closed ? closedReads + 1 : 0;
          if (closedReads >= 2) return finish({ at: "failed", why: "The sign-in window was closed. Try again." });
          later();
        })
        .catch((e: Error & { status?: number }) => {
          if (over) return;
          // A refusal ends the sign-in; a dropped connection or a server error is read again.
          if (e.status !== undefined && e.status < 500) return finish({ at: "failed", why: e.message });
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

  const begin = () => {
    stop.current();
    // Opened now, in the click, so the browser lets it through; it goes to the gateway once the flow exists.
    const popup = window.open("", "locksmith-oauth", "popup,width=600,height=720");
    let dropped = false;
    stop.current = () => {
      dropped = true;
      popup?.close();
    };
    setState({ at: "waiting" });
    send((r) => r.startOAuthSignIn(project, provider))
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

  return (
    <Field>
      <FieldLabel required={f.required}>{f.label}</FieldLabel>
      {state.at === "done" ? (
        <div className="flex items-center gap-3">
          <Badge variant="secondary">{install ? `Installed on ${name}` : `Signed in to ${name}`}</Badge>
          <Button type="button" variant="link" className="h-auto p-0 text-[13px]" onClick={begin}>
            {install ? "Choose another installation" : "Sign in again"}
          </Button>
          <input type="hidden" name={`auth.${f.name}.ref`} value={state.ref} />
        </div>
      ) : (
        <Button
          type="button"
          variant="outline"
          className="justify-self-start"
          disabled={state.at === "waiting"}
          onClick={begin}
        >
          {state.at === "waiting" && <Spinner />}
          {state.at === "waiting"
            ? "Waiting for the sign-in…"
            : install
              ? `Install the ${name} App`
              : `Sign in with ${name}`}
        </Button>
      )}
      <FieldDescription>
        {state.at === "failed"
          ? state.why
          : install
            ? `Opens ${name} in a new window to install the app on an organization or account. Each sync uses a short-lived token for that installation only.`
            : `Opens ${name} in a new window. The token is encrypted for this ${project === null ? "workspace" : "project"}; Locksmith's API cannot read it.`}
      </FieldDescription>
    </Field>
  );
}

export type SignIn = Record<string, { secret_id?: string; credential_ref?: string; text?: string }>;

/**
 * A connect form's sign-in fields as the API takes them. A typed token is encrypted in this browser and stored for
 * the project first, and only its ref is sent with the connection.
 */
export async function signInOf(form: FormData, fields: AuthField[], project: string | null): Promise<SignIn> {
  const out: SignIn = {};
  for (const f of fields) {
    // An OAuth sign-in: the gateway already sealed the token set; the ref names it.
    const signedIn = String(form.get(`auth.${f.name}.ref`) ?? "");
    if (signedIn) {
      out[f.name] = { credential_ref: signedIn };
      continue;
    }
    const typed = String(form.get(`auth.${f.name}.typed`) ?? "").trim();
    const v = String(form.get(`auth.${f.name}`) ?? "").trim();
    if (f.sealed && typed) {
      const ref = await send((r) => r.sealConnectionToken(project, typed));
      if (ref) out[f.name] = { credential_ref: ref };
    } else if (v) {
      out[f.name] = f.sealed ? { secret_id: v } : { text: v };
    }
  }
  return out;
}
