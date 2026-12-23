// Where a secret's value is typed or pasted: Add secret, New version and Share a new value. A secret can be a key file
// (PEM, JSON), so the field keeps line breaks, which a one-line password input drops without a word. It is masked
// until its lock is opened, never spell-checked, and Session Replay blocks it whole.
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupTextarea } from "@locksmith-hq/ui/input-group";
import { Lock, LockOpen } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { plural } from "./kit";

/** The gateway relays no shorter value: it could not reliably strip one from an answer (`MIN_ENCODED_LEN`, ls-redact). */
const MIN_RELAY_BYTES = 8;

/** The value as it is saved: a line break copied after a one-line key goes, one inside or after a key file stays. */
export function secretValue(typed: string): string {
  return typed.trimEnd().includes("\n") ? typed : typed.replace(/\n+$/, "");
}

/** Reads the form's value once and clears the field: the console never keeps what was typed. */
export function takeSecretValue(form: HTMLFormElement): string {
  const field = form.elements.namedItem("value") as HTMLTextAreaElement | null;
  if (!field) return "";
  const value = secretValue(field.value);
  field.value = "";
  field.dispatchEvent(new Event("input", { bubbles: true }));
  return value;
}

/** Dots over each character, as a password input shows. A browser without the property draws nothing at all instead. */
function masked(): React.CSSProperties {
  return typeof CSS !== "undefined" && CSS.supports?.("-webkit-text-security", "disc")
    ? ({ WebkitTextSecurity: "disc" } as React.CSSProperties)
    : { color: "transparent", caretColor: "var(--foreground)" };
}

/** What to say about the value before it is saved, without showing any of it. */
function noteOf(value: string): { short: boolean; lines: number } {
  const v = secretValue(value);
  return {
    short: v !== "" && new TextEncoder().encode(v).length < MIN_RELAY_BYTES,
    lines: v === "" ? 0 : v.replace(/\n$/, "").split("\n").length,
  };
}

export function SecretValueField({
  label = "Value",
  placeholder = "Paste the value",
  help = "Encrypted in this browser before it is sent.",
  error,
  busy,
  autoFocus,
  relayed = true,
  onEdit,
}: {
  label?: string;
  placeholder?: string;
  help?: string;
  error?: string | undefined;
  /** While it saves, the field keeps its place but takes no input. */
  busy?: boolean;
  autoFocus?: boolean;
  /** Agents may use it through the gateway, which takes no short value. Off for a value shared with a person. */
  relayed?: boolean;
  onEdit?: () => void;
}) {
  const id = useId();
  const field = useRef<HTMLTextAreaElement>(null);
  const [shown, show] = useState(false);
  const [note, setNote] = useState({ short: false, lines: 0 });
  // The field holds its own value (it is never in React state); only what is said about it is kept here.
  useEffect(() => {
    const el = field.current;
    if (!el) return;
    const read = () => setNote(noteOf(el.value));
    el.addEventListener("input", read);
    return () => el.removeEventListener("input", read);
  }, []);
  return (
    <Field data-invalid={!!error || undefined}>
      <FieldLabel required htmlFor={id}>
        {label}
      </FieldLabel>
      <InputGroup data-sentry-block>
        <InputGroupTextarea
          ref={field}
          id={id}
          name="value"
          required
          rows={1}
          readOnly={busy}
          // oxlint-disable-next-line jsx-a11y/no-autofocus -- the dialog's one field
          autoFocus={autoFocus}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          placeholder={placeholder}
          aria-invalid={error ? "true" : undefined}
          aria-describedby={`${id}-note`}
          className="max-h-48 min-h-9 overflow-auto font-mono text-(length:--font-size-sm) break-all"
          // As tall as its lines, and masked like a password input, which cannot hold more than one.
          style={{ height: "auto", ...(shown ? {} : masked()) }}
          onChange={onEdit}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              e.currentTarget.form?.requestSubmit();
            }
          }}
        />
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-xs"
            className="aria-pressed:text-(--brand-text)"
            aria-pressed={shown}
            aria-label="Show value"
            onClick={() => show(!shown)}
          >
            {shown ? <LockOpen /> : <Lock />}
          </InputGroupButton>
        </InputGroupAddon>
      </InputGroup>
      {error ? (
        <FieldError id={`${id}-note`}>{error}</FieldError>
      ) : (
        <FieldDescription id={`${id}-note`} aria-live="polite">
          {relayed && note.short ? (
            <span className="text-(--warning-text)">
              Shorter than {MIN_RELAY_BYTES} characters: it can be saved and synced, but agents cannot use it through
              the gateway.
            </span>
          ) : note.lines > 1 ? (
            `${plural(note.lines, "line")}, saved with its line breaks. ${help}`
          ) : (
            help
          )}
        </FieldDescription>
      )}
    </Field>
  );
}
