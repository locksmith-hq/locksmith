import type { IntegrationProvider } from "@locksmith/control-plane-client";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../Dropdown";

export type ProviderField = IntegrationProvider["config"][number];

/** One field of a provider's form: a plain input, or a choice. It is sent as `<prefix>.<field>`. */
export function ProviderInput({
  f,
  prefix,
  id,
  error,
}: {
  f: ProviderField;
  prefix: string;
  /** Sets the form apart when a page can show two: the input's id starts with it. */
  id?: string;
  error?: string;
}) {
  const name = `${prefix}.${f.name}`;
  const inputId = id ? `${id}-${name}` : name;
  // One with a default may be left empty: the API fills it in.
  const required = f.required && !f.default;
  const note = `${inputId}-note`;
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={inputId} required={required}>
        {f.label}
      </FieldLabel>
      {f.choices ? (
        <Dropdown name={name} defaultValue={f.default ?? f.choices[0]} aria-required={required} aria-label={f.label}>
          {f.choices.map((c) => (
            <Option key={c}>{c}</Option>
          ))}
        </Dropdown>
      ) : (
        <Input
          id={inputId}
          name={name}
          required={required}
          defaultValue={f.default ?? ""}
          placeholder={f.example ?? ""}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={error || f.help ? note : undefined}
        />
      )}
      {error ? (
        <FieldError id={note}>{error}</FieldError>
      ) : (
        f.help && <FieldDescription id={note}>{f.help}</FieldDescription>
      )}
    </Field>
  );
}
