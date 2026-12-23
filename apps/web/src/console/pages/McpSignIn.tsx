// Signing in to an MCP server with OAuth: one button that opens the server's own sign-in in a popup. The gateway finds
// the server's authorization server and registers Locksmith there by itself. For a vendor that takes no registration,
// an admin gives the client ID they got from it instead, with its secret sealed in this browser.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { Spinner } from "@locksmith-hq/ui/spinner";
import type { McpManualClient, OAuthFlow, OAuthFlowStarted } from "@locksmith/control-plane-client";
import { useState } from "react";
import { isLive, send } from "../live";
import { oauthProblem, useOAuthPopup } from "../oauth-popup";

const REASONS: Record<string, string> = {
  no_oauth: "This server does not offer OAuth. Pick another sign-in.",
  no_pkce: "This server's OAuth lacks PKCE, which Locksmith requires. Pick another sign-in.",
  unreachable: "The server's sign-in could not be reached. Try again.",
  exchange: "The server refused to finish the sign-in. Try again.",
  client_refused: "The server refused Locksmith's client. Try again.",
};
/** The vendor registers no client by itself: someone has to register Locksmith there. */
const NEEDS_CLIENT = ["needs_client", "registration_refused"];

/** On sample data no gateway signs anyone in, so the button answers at once. */
const SAMPLE_FLOW: OAuthFlow = { id: "oaf-sample", provider: "mcp", status: "done" };

export function McpSignIn({
  name,
  done,
  start,
  onDone,
  ownClient = false,
}: {
  /** The server's name, for the button. */
  name: string;
  /** A sign-in finished: says so in place of the button. */
  done: boolean;
  start: (client?: McpManualClient) => Promise<OAuthFlowStarted | undefined>;
  onDone: (flow: OAuthFlow) => void;
  /** The viewer may give a client of their own when the vendor registers none (admins, for a server). */
  ownClient?: boolean;
}) {
  const { state, begin } = useOAuthPopup(onDone);
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [asked, setAsked] = useState(false);
  const [redirectUri, setRedirectUri] = useState("");
  const needsClient = state.at === "failed" && NEEDS_CLIENT.includes(state.reason ?? "");
  if (needsClient && ownClient && !asked) {
    setAsked(true);
    setRedirectUri(state.redirectUri ?? "");
  }
  const go = () => {
    if (!isLive()) return onDone(SAMPLE_FLOW);
    begin(async () => {
      if (!asked) return start();
      const typed = clientSecret.trim();
      const ref = typed ? await send((r) => r.sealConnectionToken(null, typed)) : undefined;
      return start({ client_id: clientId.trim(), ...(ref ? { secret_ref: ref } : {}) });
    });
  };
  const waiting = state.at === "waiting";
  if (done && !waiting)
    return (
      <div className="flex items-center gap-3">
        <Badge variant="secondary">Signed in to {name}</Badge>
        <Button type="button" variant="link" className="h-auto p-0 text-[13px]" onClick={go}>
          Sign in again
        </Button>
      </div>
    );
  return (
    <div className="grid gap-4">
      {asked && (
        <>
          <Alert>
            <AlertDescription>
              {name} does not register apps by itself. Register an OAuth app there with this redirect URI, then enter
              its client ID.
            </AlertDescription>
          </Alert>
          {redirectUri && (
            <Field>
              <FieldLabel>Redirect URI</FieldLabel>
              <div className="flex min-w-0 items-center gap-2">
                <span className="mono min-w-0 text-sm break-all">{redirectUri}</span>
                <CopyButton value={redirectUri} label="redirect URI" />
              </div>
            </Field>
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel required htmlFor="mcp-client-id">
                Client ID
              </FieldLabel>
              <Input
                id="mcp-client-id"
                aria-required
                className="mono"
                value={clientId}
                spellCheck={false}
                autoComplete="off"
                onChange={(e) => setClientId(e.target.value)}
              />
            </Field>
            <PasswordField
              label="Client secret"
              value={clientSecret}
              autoComplete="off"
              onChange={(e) => setClientSecret(e.target.value)}
              help="Encrypted in your browser."
            />
          </div>
        </>
      )}
      <Button
        type="button"
        className="justify-self-start"
        disabled={waiting || (asked && !clientId.trim())}
        onClick={go}
      >
        {waiting && <Spinner />}
        {waiting ? "Waiting for the sign-in…" : `Sign in with ${name}`}
      </Button>
      {state.at === "failed" && !(needsClient && ownClient) ? (
        <p role="alert" className="m-0 text-[13px] text-destructive">
          {needsClient
            ? `${name} needs a client ID. An admin can set it in the server's settings.`
            : oauthProblem(state, REASONS)}
        </p>
      ) : (
        <FieldDescription>Opens {name} in a new window. Agents never see the token.</FieldDescription>
      )}
    </div>
  );
}
