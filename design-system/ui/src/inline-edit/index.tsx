import { Check, Pencil, X } from "lucide-react";
import { cn } from "cn";
import { useId, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { Spinner } from "../spinner";
import { Button } from "../button";
import { Input } from "../input";
import { press, ring, small } from "../classes/classes.js";

export interface InlineEditProps extends Omit<ComponentProps<"div">, "children"> {
  /** What it is: "Description". Names the button and the field. */
  label: string;
  /** The saved text. */
  value: string;
  /** Saves the text and updates `value`, or throws an Error whose message says what to change. */
  onSave: (text: string) => Promise<void>;
}

export function InlineEdit({ label, value, onSave, className, ...props }: InlineEditProps) {
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const trigger = useRef<HTMLButtonElement>(null);
  const id = useId();
  const close = () => {
    setDraft(null);
    setError("");
    // The button is back only after the render.
    requestAnimationFrame(() => trigger.current?.focus());
  };
  const save = async () => {
    if (draft === null || busy) return;
    const next = draft.trim();
    if (next === value) return close();
    setBusy(true);
    try {
      await onSave(next);
      close();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Not saved. Try again.");
    } finally {
      setBusy(false);
    }
  };
  if (draft === null)
    return (
      <div data-slot="inline-edit" className={cn("flex min-h-9 items-center", className)} {...props}>
        <button
          ref={trigger}
          type="button"
          onClick={() => setDraft(value)}
          aria-label={value ? `${value}. Edit ${label.toLowerCase()}` : undefined}
          className={cn(
            "group/edit -ml-2 inline-flex min-h-8 max-w-full items-center gap-2 rounded-md px-2 text-left",
            small,
            press,
            ring,
          )}
        >
          <span className={cn("truncate", !value && "text-muted-foreground")}>
            {value || `Add ${label.toLowerCase()}`}
          </span>
          <Pencil
            aria-hidden
            className="size-3.5 shrink-0 text-muted-foreground opacity-60 group-hover/edit:opacity-100"
          />
        </button>
      </div>
    );
  return (
    <div data-slot="inline-edit" className={className} {...props}>
      <form
        className="flex min-h-9 items-center gap-1.5"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <Input
          autoFocus
          aria-label={label}
          aria-invalid={!!error}
          aria-describedby={error ? id : undefined}
          value={draft}
          readOnly={busy}
          onFocus={(e) => e.target.select()}
          onChange={(e) => {
            setDraft(e.target.value);
            setError("");
          }}
          onKeyDown={(e) => {
            if (e.key !== "Escape") return;
            e.stopPropagation();
            // A save that is running cannot be called back.
            if (!busy) close();
          }}
          className="h-8 min-w-0 flex-1"
        />
        <Button type="submit" size="icon-sm" aria-label="Save" disabled={busy}>
          {busy ? <Spinner /> : <Check aria-hidden />}
        </Button>
        <Button type="button" size="icon-sm" variant="ghost" aria-label="Cancel" disabled={busy} onClick={close}>
          <X aria-hidden />
        </Button>
      </form>
      {error && (
        <p id={id} role="alert" className={cn("mt-1 text-(--destructive-text)", small)}>
          {error}
        </p>
      )}
    </div>
  );
}
