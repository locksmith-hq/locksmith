// The fields of an SSH server: where it is, who agents log in as, and its keys. The form that adds one and the binding's
// own form both use them.
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Textarea } from "@locksmith-hq/ui/textarea";
import type { Fields } from "./pages/bindings-data";

type Set = (p: Partial<Fields>) => void;
type Address = "host" | "port" | "login";

/** Where the server is and who agents log in as. */
export function ServerFields({
  id,
  f,
  set,
  err,
}: {
  id: string;
  f: Pick<Fields, Address>;
  set: Set;
  err: (k: Address) => string | undefined;
}) {
  const field = (k: Address, label: string, placeholder: string, numeric = false) => (
    <Field data-invalid={!!err(k) || undefined}>
      <FieldLabel htmlFor={`${id}-${k}`} required>
        {label}
      </FieldLabel>
      <Input
        id={`${id}-${k}`}
        aria-required
        className="mono"
        inputMode={numeric ? "numeric" : undefined}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        value={f[k]}
        aria-invalid={!!err(k) || undefined}
        onChange={(e) => set({ [k]: e.target.value })}
      />
      {err(k) && <FieldError>{err(k)}</FieldError>}
    </Field>
  );
  return (
    <div className="grid gap-4 sm:grid-cols-[1fr_6rem_9rem]">
      {field("host", "Host", "web-1.example.com")}
      {field("port", "Port", "22", true)}
      {field("login", "User", "deploy")}
    </div>
  );
}

/** A key pasted as text. */
export function KeyField({
  id,
  label,
  value,
  error,
  hint,
  placeholder = "ssh-ed25519 AAAA…",
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  error: string | undefined;
  hint?: React.ReactNode;
  placeholder?: string;
  onChange: (v: string) => void;
}) {
  return (
    <Field data-invalid={!!error || undefined}>
      <FieldLabel htmlFor={id} required>
        {label}
      </FieldLabel>
      <Textarea
        id={id}
        aria-required
        rows={3}
        className="mono field-sizing-fixed resize-none break-all"
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        value={value}
        aria-invalid={!!error || undefined}
        onChange={(e) => onChange(e.target.value)}
      />
      {error ? <FieldError>{error}</FieldError> : hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  );
}
