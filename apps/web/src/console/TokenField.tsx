import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { Spinner } from "@locksmith-hq/ui/spinner";
import type { IntegrationProvider } from "@locksmith/control-plane-client";
import { useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import { secrets } from "./kit";
import { send } from "./live";
import { oauthProblem, useOAuthPopup } from "./oauth-popup";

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
  const { state, begin: open } = useOAuthPopup();
  const begin = () => open(() => send((r) => r.startOAuthSignIn(project, provider)));

  return (
    <Field>
      <FieldLabel required={f.required}>{f.label}</FieldLabel>
      {state.at === "done" ? (
        <div className="flex items-center gap-3">
          <Badge variant="secondary">{install ? `Installed on ${name}` : `Signed in to ${name}`}</Badge>
          <Button type="button" variant="link" className="h-auto p-0 text-[13px]" onClick={begin}>
            {install ? "Choose another installation" : "Sign in again"}
          </Button>
          <input type="hidden" name={`auth.${f.name}.ref`} value={state.flow.credential_ref ?? ""} />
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
          ? oauthProblem(state)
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
