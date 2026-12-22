import { useEffect, useState } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";
import { Check, Copy, X } from "lucide-react";
import { useLabels } from "../labels";

export interface CopyButtonProps extends Omit<ComponentProps<"button">, "children" | "value"> {
  /** The text copied to the clipboard. */
  value: string;
  /**
   * What is being copied. It completes the accessible name, as in "Copy id".
   * @default "id"
   */
  label?: string;
}

export function CopyButton({ value, label = "id", className, onClick, ...props }: CopyButtonProps) {
  const t = useLabels();
  // The tick shows only once the clipboard took the text: it is missing on insecure origins and can be
  // blocked in frames, and a false tick would make someone paste whatever was copied before.
  const [state, set] = useState<"idle" | "ok" | "fail">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => set("idle"), 1400);
    return () => clearTimeout(t);
  }, [state]);
  const said = state === "ok" ? t.copied : state === "fail" ? t.copyFailed : "";
  return (
    <button
      type="button"
      data-slot="copy-button"
      data-fail={state === "fail" || undefined}
      aria-label={said || t.copy(label)}
      className={cn("ls-copy-button", state === "ok" && "ls-done", className)}
      onClick={(e) => {
        const p = navigator.clipboard?.writeText(value);
        if (p)
          p.then(
            () => set("ok"),
            () => set("fail"),
          );
        else set("fail");
        onClick?.(e);
      }}
      {...props}
    >
      {state === "ok" ? <Check /> : state === "fail" ? <X /> : <Copy />}
      <span role="status" className="sr-only">
        {said}
      </span>
    </button>
  );
}
