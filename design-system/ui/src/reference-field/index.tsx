import { cn } from "cn";
import { useId, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { ScopeChip } from "../scope-chip";
import { Field, FieldDescription, FieldError, FieldLabel } from "../field";
import { mono } from "../classes/classes.js";
import { Input } from "../input";

export interface ReferenceFieldProps extends Omit<ComponentProps<"div">, "children"> {
  /** The field's label. */
  label: string;
  /** The text, with each secret as `{{NAME}}`. Names only: the field never sees a value. */
  value: string;
  /** Called with the text on every change. */
  onValueChange: (value: string) => void;
  /** The names that can be referred to. */
  names: string[];
  /** The form cannot be saved without it: a star follows the label. */
  required?: boolean;
}

const PART = /\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g;
// After a caret that is inside a finished reference: the rest of its name and its close.
const REST = /^[A-Za-z0-9_]*\s*\}\}/;

export function ReferenceField({
  label,
  value: text,
  onValueChange: setText,
  names,
  required,
  ...props
}: ReferenceFieldProps) {
  const [caret, setCaret] = useState(-1);
  const [at, setAt] = useState(0);
  const box = useRef<HTMLInputElement>(null);
  const id = useId();
  // The reference being typed: an open "{{" before the caret with no close yet.
  const open = caret < 0 ? null : /\{\{\s*([A-Za-z0-9_]*)$/.exec(text.slice(0, caret));
  const hits = open ? names.filter((n) => n.includes(open[1].toUpperCase())) : [];
  const active = Math.min(at, Math.max(hits.length - 1, 0));
  const bad = [...text.matchAll(PART)].map((m) => m[1]).filter((n) => !names.includes(n));
  const insert = (n: string) => {
    const head = text.slice(0, open!.index) + `{{${n}}}`;
    setText(head + text.slice(caret).replace(REST, ""));
    setCaret(-1);
    requestAnimationFrame(() => {
      box.current?.focus();
      box.current?.setSelectionRange(head.length, head.length);
    });
  };
  const track = (el: HTMLInputElement) => setCaret(el.selectionStart ?? -1);
  let from = 0;
  const parts: (string | { name: string })[] = [];
  for (const m of text.matchAll(PART)) {
    parts.push(text.slice(from, m.index), { name: m[1] });
    from = m.index + m[0].length;
  }
  parts.push(text.slice(from));
  return (
    <div data-slot="reference-field" {...props}>
      <Field className="relative">
        <FieldLabel htmlFor={id} required={required}>
          {label}
        </FieldLabel>
        <Input
          ref={box}
          id={id}
          role="combobox"
          required={required}
          aria-expanded={hits.length > 0}
          aria-controls={`${id}-list`}
          aria-autocomplete="list"
          aria-activedescendant={hits.length ? `${id}-${active}` : undefined}
          aria-invalid={bad.length > 0}
          aria-describedby={`${id}-note`}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setAt(0);
            track(e.target);
          }}
          onClick={(e) => {
            // A click inside a finished reference only moves the caret; typing there opens the list.
            const el = e.currentTarget;
            if (REST.test(text.slice(el.selectionStart ?? 0))) setCaret(-1);
            else track(el);
          }}
          onBlur={() => setCaret(-1)}
          onKeyDown={(e) => {
            if (!hits.length) return;
            if (e.key === "ArrowDown") setAt((active + 1) % hits.length);
            else if (e.key === "ArrowUp") setAt((active - 1 + hits.length) % hits.length);
            else if (e.key === "Enter" || e.key === "Tab") insert(hits[active]);
            else if (e.key === "Escape") setCaret(-1);
            else return;
            e.preventDefault();
          }}
          className="font-mono text-[13px]"
          spellCheck={false}
          autoComplete="off"
        />
        <ul
          id={`${id}-list`}
          role="listbox"
          aria-label="Secrets"
          hidden={!hits.length}
          className="absolute top-full z-30 mt-1 w-full max-w-xs rounded-xl border border-input bg-popover p-1 [box-shadow:var(--shadow-md)]"
        >
          {hits.map((n, i) => (
            <li
              key={n}
              id={`${id}-${i}`}
              role="option"
              aria-selected={i === active}
              onMouseDown={(e) => {
                e.preventDefault();
                insert(n);
              }}
              className={cn(
                mono,
                "flex h-8 cursor-pointer items-center rounded-md px-2",
                i === active && "bg-state-hover",
              )}
            >
              {n}
            </li>
          ))}
        </ul>
        <div id={`${id}-note`} aria-live="polite">
          {bad.length ? (
            <FieldError>No secret here is called {bad.join(" or ")}.</FieldError>
          ) : (
            <FieldDescription>Type {"{{"} to put a secret in. Its value is filled in when it is used.</FieldDescription>
          )}
        </div>
      </Field>
      <p
        className={cn(
          "mt-3 flex min-h-10 flex-wrap items-center gap-y-1 rounded-lg border bg-(--well) px-3 py-1.5",
          mono,
        )}
      >
        <span className="sr-only">Reads as: </span>
        {parts.map((x, i) =>
          typeof x === "string" ? (
            <span key={i} className="whitespace-pre-wrap [overflow-wrap:anywhere]">
              {x}
            </span>
          ) : names.includes(x.name) ? (
            <ScopeChip key={i}>{x.name}</ScopeChip>
          ) : (
            <span key={i} className="text-(--destructive-text) line-through">
              {x.name}
            </span>
          ),
        )}
      </p>
    </div>
  );
}
