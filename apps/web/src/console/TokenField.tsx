import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import type { IntegrationProvider } from "@locksmith/control-plane-client";
import { useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import { secrets } from "./kit";
import { send } from "./live";

type AuthField = IntegrationProvider["auth"][number]["fields"][number];

/**
 * A connection's secret sign-in field (an API token): typed in here and encrypted in this browser before it is sent,
 * or a secret the project already keeps. Either way the API never sees the value.
 */
export function TokenField({ f, project }: { f: AuthField; project: string }) {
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
        <FieldLabel>{f.label}</FieldLabel>
        <Dropdown name={`auth.${f.name}`} aria-label={f.label}>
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
        help={`${f.help ? `${f.help} ` : ""}Encrypted in your browser. Locksmith cannot read it.`}
      />
      {own.length > 0 && toggle("Use a project secret")}
    </div>
  );
}

export type SignIn = Record<string, { secret_id?: string; credential_ref?: string; text?: string }>;

/**
 * A connect form's sign-in fields as the API takes them. A typed token is encrypted in this browser and stored for
 * the project first, and only its ref is sent with the connection.
 */
export async function signInOf(form: FormData, fields: AuthField[], project: string): Promise<SignIn> {
  const out: SignIn = {};
  for (const f of fields) {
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
