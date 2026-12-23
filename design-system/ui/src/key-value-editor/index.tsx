import { Plus, Trash2 } from "lucide-react";
import { cn } from "cn";
import { useRef, useState } from "react";
import type { ComponentProps } from "react";
import { Button } from "../button";
import { plural, small } from "../classes/classes.js";
import { Input } from "../input";

export interface Pair {
  key: string;
  value: string;
}

/** Pasted lines as pairs: "Name: value" or "NAME=value". Empty lines and # comments are left out. */
export const pairsFrom = (text: string): Pair[] =>
  text.split(/\r?\n/).flatMap((line) => {
    const m = /^\s*([^\s:=#][^:=]*?)\s*[:=]\s*(.*?)\s*$/.exec(line);
    return m ? [{ key: m[1], value: m[2] }] : [];
  });

export interface KeyValueEditorProps extends Omit<ComponentProps<"fieldset">, "children"> {
  /** What the pairs are: "Headers". */
  label: string;
  /** The rows. For values that are not secret: they are shown as typed. */
  value: Pair[];
  /** Called with the rows on every change, empty ones included. */
  onValueChange: (value: Pair[]) => void;
}

export function KeyValueEditor({
  label,
  value: rows,
  onValueChange: setRows,
  className,
  ...props
}: KeyValueEditorProps) {
  const box = useRef<HTMLFieldSetElement>(null);
  const [said, setSaid] = useState("");
  const focusLast = () =>
    requestAnimationFrame(() => {
      const all = box.current?.querySelectorAll<HTMLInputElement>("[data-key]");
      all?.[all.length - 1]?.focus();
    });
  const count = (k: string) =>
    rows.filter((r) => r.key.trim() && r.key.trim().toLowerCase() === k.trim().toLowerCase()).length;
  const twice = [...new Set(rows.filter((r) => count(r.key) > 1).map((r) => r.key.trim().toLowerCase()))];
  const edit = (at: number, p: Partial<Pair>) => setRows(rows.map((r, i) => (i === at ? { ...r, ...p } : r)));
  return (
    <fieldset ref={box} data-slot="key-value-editor" className={cn("min-w-0", className)} {...props}>
      <legend className={cn("mb-2 font-medium", small)}>{label}</legend>
      <ul className="space-y-2">
        {rows.map((r, i) => (
          <li key={i} className="flex gap-2">
            <Input
              data-key
              aria-label={`Name ${i + 1}`}
              placeholder="Name"
              value={r.key}
              aria-invalid={count(r.key) > 1}
              onChange={(e) => edit(i, { key: e.target.value })}
              onPaste={(e) => {
                const found = pairsFrom(e.clipboardData.getData("text"));
                // One word is a normal paste; lines of pairs fill rows.
                if (!found.length) return;
                e.preventDefault();
                setRows([...rows.slice(0, i), ...(r.key || r.value ? [r] : []), ...found, ...rows.slice(i + 1)]);
                setSaid(`${plural(found.length, "row")} added`);
              }}
              className="min-w-0 flex-2 font-mono text-[13px]"
              spellCheck={false}
            />
            <Input
              aria-label={`Value ${i + 1}`}
              placeholder="Value"
              value={r.value}
              onChange={(e) => edit(i, { value: e.target.value })}
              className="min-w-0 flex-3 font-mono text-[13px]"
              spellCheck={false}
            />
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={`Remove ${r.key || `row ${i + 1}`}`}
              onClick={() => {
                setRows(rows.filter((_, n) => n !== i));
                setSaid("Row removed");
                focusLast();
              }}
            >
              <Trash2 aria-hidden />
            </Button>
          </li>
        ))}
      </ul>
      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => {
            setRows([...rows, { key: "", value: "" }]);
            focusLast();
          }}
        >
          <Plus aria-hidden /> Add row
        </Button>
        <span role="status" className={cn(small, twice.length ? "text-(--destructive-text)" : "text-muted-foreground")}>
          {twice.length
            ? `${twice.join(" and ")} is here twice. The last one wins.`
            : said || "Paste several lines to fill rows."}
        </span>
      </div>
    </fieldset>
  );
}
