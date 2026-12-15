import { useState } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";
import { Lock, LockOpen } from "lucide-react";
import { CopyButton } from "../copy-button";
import { useLabels } from "../labels";

export interface SecretProps extends Omit<ComponentProps<"span">, "children"> {
  /** The secret. It is in the page only while revealed; hidden, twelve asterisks are shown whatever its length, so the length does not leak. */
  value: string;
  /**
   * What the value is, for the copy button's accessible name.
   * @default "value"
   */
  label?: string;
  /**
   * Start revealed, for a page whose own step already revealed the value (a share link's "Reveal secret").
   * @default false
   */
  defaultRevealed?: boolean;
}

// A secret value: sealed (always twelve asterisks, so the length does not leak) until it is unlocked. Session Replay
// blocks it whole (`data-sentry-block`): a recording shows an empty box of the same size, revealed or not. The value is
// never put in an attribute (title, aria-label, data-*), which replay masking does not cover.
export function Secret({ value, label = "value", defaultRevealed = false, className, ...props }: SecretProps) {
  const t = useLabels();
  const [shown, show] = useState(defaultRevealed);
  return (
    <span data-slot="secret" data-sentry-block className={cn("ls-copyid ls-secret", className)} {...props}>
      {shown ? (
        <span>{value}</span>
      ) : (
        <span className="ls-sealed" role="img" aria-label={t.hiddenValue}>
          ************
        </span>
      )}
      <button
        type="button"
        className="ls-copy-button"
        aria-pressed={shown}
        aria-label={t.revealValue} // one name; aria-pressed says whether it is shown
        onClick={() => show(!shown)}
      >
        {shown ? <LockOpen /> : <Lock />}
      </button>
      <CopyButton value={value} label={label} />
    </span>
  );
}
