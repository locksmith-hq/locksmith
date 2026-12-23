import { Copy, Download } from "lucide-react";
import { cn } from "cn";
import { useId, useState } from "react";
import type { ComponentProps } from "react";
import { Checkbox } from "../checkbox";
import { mono, plate, quiet, small } from "../classes/classes.js";
import { Button } from "../button";

export interface RecoveryCodesProps extends Omit<ComponentProps<"section">, "children"> {
  /** The codes, shown this one time. */
  codes: string[];
  /** Called when Done is pressed, which needs the box ticked first. */
  onDone: () => void;
}

export function RecoveryCodes({ codes, onDone, className, ...props }: RecoveryCodesProps) {
  const [kept, setKept] = useState(false);
  const [said, setSaid] = useState("");
  const id = useId();
  const text = codes.join("\n");
  const longest = Math.max(0, ...codes.map((c) => c.length));
  const download = () => {
    const href = `data:text/plain,${encodeURIComponent(`${text}\n`)}`;
    const a = Object.assign(document.createElement("a"), { href, download: "locksmith-recovery-codes.txt" });
    a.click();
    setSaid("Downloaded");
  };
  return (
    <section
      data-slot="recovery-codes"
      aria-label="Recovery codes"
      className={cn(plate, "max-w-md overflow-hidden", className)}
      {...props}
    >
      <div className="p-4">
        <p className={small}>Each code signs you in once if you lose your phone. They are shown only now.</p>
        <ol
          className={cn("mt-3 grid gap-x-6 rounded-lg border bg-(--well) px-4 py-2", mono, "text-[13px]")}
          // Two columns where the longest code and its number fit on one line in each, else one.
          style={{
            gridTemplateColumns: `repeat(auto-fit, minmax(min(100%, max(50% - 0.75rem, ${longest}ch + 2rem)), 1fr))`,
          }}
        >
          {codes.map((c, i) => (
            <li key={c} className="flex h-7 items-center gap-3 whitespace-nowrap">
              <span aria-hidden className="w-4 text-right text-muted-foreground">
                {i + 1}
              </span>
              {c}
            </li>
          ))}
        </ol>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="outline" onClick={download}>
            <Download aria-hidden /> Download
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() =>
              void (navigator.clipboard?.writeText(text) ?? Promise.reject()).then(
                () => setSaid("Copied"),
                () => setSaid("Copy failed. Download them instead."),
              )
            }
          >
            <Copy aria-hidden /> Copy all
          </Button>
          <span role="status" className={quiet}>
            {said}
          </span>
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-t bg-secondary px-4 py-2.5">
        <label htmlFor={id} className={cn("flex min-h-8 cursor-pointer items-center gap-2.5", small)}>
          <Checkbox id={id} checked={kept} onCheckedChange={(v) => setKept(v === true)} />I stored them somewhere safe
        </label>
        <Button type="button" size="sm" disabled={!kept} onClick={onDone}>
          Done
        </Button>
      </div>
    </section>
  );
}
