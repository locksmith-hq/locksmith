// The fields of a PostgreSQL database: where it is, who agents sign in as and what they may do. The form that adds one
// and the binding's own form both use them.
import { Field, FieldContent, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Switch } from "@locksmith-hq/ui/switch";
import type { ClipboardEvent } from "react";
import { Dropdown, Option } from "../Dropdown";
import type { Fields } from "./pages/bindings-data";

type Set = (p: Partial<Fields>) => void;
type Text = "host" | "port" | "database" | "login";
type Err = (k: Text) => string | undefined;

function TextField({
  id,
  label,
  placeholder,
  value,
  error,
  hint,
  numeric,
  onChange,
  onPaste,
}: {
  id: string;
  label: string;
  placeholder: string;
  value: string;
  error: string | undefined;
  hint?: string | undefined;
  numeric?: boolean;
  onChange: (v: string) => void;
  onPaste?: ((e: ClipboardEvent<HTMLInputElement>) => void) | undefined;
}) {
  return (
    <Field data-invalid={!!error || undefined}>
      <FieldLabel htmlFor={id} required>
        {label}
      </FieldLabel>
      <Input
        id={id}
        aria-required
        className="mono"
        inputMode={numeric ? "numeric" : undefined}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        value={value}
        aria-invalid={!!error || undefined}
        onChange={(e) => onChange(e.target.value)}
        onPaste={onPaste}
      />
      {error ? <FieldError>{error}</FieldError> : hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  );
}

/** Where the database is. `onUrl` gets a pasted connection URL, which then never shows in the field. */
export function DatabaseAddress({
  id,
  f,
  set,
  err,
  onUrl,
}: {
  id: string;
  f: Pick<Fields, Text>;
  set: Set;
  err: Err;
  onUrl?: (url: string) => void;
}) {
  const paste = (e: ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData("text").trim();
    if (!onUrl || !/^postgres(ql)?:\/\//i.test(text)) return;
    e.preventDefault();
    onUrl(text);
  };
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-[1fr_6rem]">
        <TextField
          id={`${id}-host`}
          label="Host"
          placeholder="db.example.com"
          value={f.host}
          error={err("host")}
          hint={onUrl && "Or paste a postgresql:// URL here to fill in everything."}
          onChange={(host) => set({ host })}
          onPaste={paste}
        />
        <TextField
          id={`${id}-port`}
          label="Port"
          placeholder="5432"
          numeric
          value={f.port}
          error={err("port")}
          onChange={(port) => set({ port })}
        />
      </div>
      <TextField
        id={`${id}-database`}
        label="Database"
        placeholder="shop"
        value={f.database}
        error={err("database")}
        onChange={(database) => set({ database })}
      />
    </>
  );
}

/** The database user agents sign in as. */
export function DatabaseUser({ id, f, set, err }: { id: string; f: Pick<Fields, Text>; set: Set; err: Err }) {
  return (
    <TextField
      id={`${id}-login`}
      label="User"
      placeholder="agent_read"
      value={f.login}
      error={err("login")}
      hint="An agent can do whatever this user can, so give it only the rights agents need. Never a superuser."
      onChange={(login) => set({ login })}
    />
  );
}

/** Whether agents may write, and how the server proves who it is. */
export function DatabaseOptions({ id, f, set }: { id: string; f: Pick<Fields, "tls" | "readOnly">; set: Set }) {
  return (
    <>
      <Field orientation="horizontal">
        <FieldContent>
          <FieldLabel htmlFor={`${id}-read-only`}>Read only</FieldLabel>
          <FieldDescription>Queries that change data are refused.</FieldDescription>
        </FieldContent>
        <Switch
          data-plain=""
          id={`${id}-read-only`}
          checked={f.readOnly}
          onCheckedChange={(readOnly) => set({ readOnly })}
        />
      </Field>
      <Field>
        <FieldLabel htmlFor={`${id}-tls`}>Server certificate</FieldLabel>
        <Dropdown id={`${id}-tls`} value={f.tls} onChange={(v) => set({ tls: v as Fields["tls"] })}>
          <Option value="verify-full">Checked (verify-full)</Option>
          <Option value="require">Not checked (require)</Option>
        </Dropdown>
        <FieldDescription>
          {f.tls === "require"
            ? "Encrypted, but another server could pose as this one. Use it only when the certificate is self-signed."
            : "The server proves that it is this host. The connection is always encrypted."}
        </FieldDescription>
      </Field>
    </>
  );
}
