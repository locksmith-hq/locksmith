import { cn } from "cn";
import { useState } from "react";
import type { ComponentProps } from "react";
import { Spinner } from "../spinner";
import { Button } from "../button";
import { plural, small } from "../classes/classes.js";

export interface SaveBarProps extends Omit<ComponentProps<"div">, "children"> {
  /** The settings that differ from what is saved. With none, the bar says all is saved. */
  changed: string[];
  /** Saves them. When it rejects, the bar says so and keeps the changes. */
  onSave: () => Promise<void>;
  /** Puts the saved settings back. */
  onDiscard: () => void;
}

export function SaveBar({ changed, onSave, onDiscard, className, ...props }: SaveBarProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const none = !changed.length;
  // Putting every setting back by hand ends the failure too.
  if (error && none) setError(false);
  return (
    <div
      data-slot="save-bar"
      className={cn(
        "flex min-h-13 flex-wrap items-center gap-x-3 gap-y-2 border-t px-4 py-2 transition-colors duration-180",
        none ? "bg-secondary" : "bg-(--warning-weak)",
        className,
      )}
      {...props}
    >
      <p role="status" className={cn("mr-auto", small, none ? "text-muted-foreground" : "text-(--warning-text)")}>
        {error ? (
          "Not saved. Your changes are still here."
        ) : none ? (
          "All changes saved"
        ) : (
          <>
            <b className="font-semibold">{plural(changed.length, "unsaved change")}</b>: {changed.join(", ")}
          </>
        )}
      </p>
      {!none && (
        <>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={busy}
            onClick={() => {
              setError(false);
              onDiscard();
            }}
          >
            Discard
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              setError(false);
              onSave()
                .catch(() => setError(true))
                .finally(() => setBusy(false));
            }}
          >
            {busy && <Spinner />}
            Save changes
          </Button>
        </>
      )}
    </div>
  );
}
