import { cn } from "cn";
import { useId } from "react";
import type { ComponentProps } from "react";
import { mono } from "../classes/classes.js";
import { Field, FieldDescription, FieldError, FieldLabel } from "../field";
import { Button } from "../button";
import { Input } from "../input";

/** "Stripe secret-key" as an environment variable's name: STRIPE_SECRET_KEY. Underscores typed stay: Mail__Host. */
export const keyName = (text: string) =>
  text
    // Only after a small letter: a name already in capitals (S3BUCKET, AUTH0TOKEN) stays as it is.
    .replace(/([a-z][0-9]*)([A-Z])/g, "$1_$2")
    .replace(/^[^A-Za-z0-9_]+|[^A-Za-z0-9_]+$/g, "")
    .replace(/[^A-Za-z0-9_]+/g, "_")
    .toUpperCase();

export interface KeyNameFieldProps extends Omit<ComponentProps<"div">, "children"> {
  /** What is typed. Save `keyName(value)`, which is also what the field shows once it is left. */
  value: string;
  /** Called with the text on every change. */
  onValueChange: (value: string) => void;
  /** The environment the secret goes in, named when the name is taken there. */
  environment: string;
  /** The names this environment already has. */
  taken: string[];
  /**
   * An example name, for what the form adds: "Web server 1" for a server.
   * @default "Stripe secret key"
   */
  placeholder?: string;
  /** Offered when the name is taken: add a version to that secret instead. */
  onNewVersion?: (name: string) => void;
}

export function KeyNameField({
  value: text,
  onValueChange: setText,
  environment,
  taken,
  placeholder = "Stripe secret key",
  onNewVersion,
  ...props
}: KeyNameFieldProps) {
  const id = useId();
  const name = keyName(text);
  const used = taken.includes(name);
  const digit = /^\d/.test(name);
  return (
    <div data-slot="key-name-field" {...props}>
      <Field>
        <FieldLabel htmlFor={id} required>
          Name
        </FieldLabel>
        <Input
          id={id}
          required
          value={text}
          onChange={(e) => setText(e.target.value)}
          onBlur={() => setText(name)}
          placeholder={placeholder}
          aria-invalid={used || digit}
          aria-describedby={`${id}-note`}
          className="font-mono"
          spellCheck={false}
          autoComplete="off"
        />
        <div id={`${id}-note`} aria-live="polite" className="min-h-5">
          {used ? (
            <FieldError className="flex flex-wrap items-center gap-x-2">
              {environment} already has {name}.
              {onNewVersion && (
                <Button type="button" variant="link" onClick={() => onNewVersion(name)}>
                  Add a new version
                </Button>
              )}
            </FieldError>
          ) : digit ? (
            <FieldError>A name cannot start with a number.</FieldError>
          ) : (
            <FieldDescription>
              {name && name !== text ? (
                <>
                  Saved as <code className={cn(mono, "text-foreground")}>{name}</code>
                </>
              ) : (
                "Write it any way. It is saved in capitals with underscores."
              )}
            </FieldDescription>
          )}
        </div>
      </Field>
    </div>
  );
}
