// Lab: forms and settings. Changing things safely: what is unsaved, what can be undone, and what a rule will cover.
import { useEffect, useId, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";
import { Check, CircleAlert, Copy, Download, Minus, Plus, Trash2, Undo2 } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { Pill } from "@locksmith-hq/ui/pill";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Switch } from "@locksmith-hq/ui/switch";
import { gridMove, mono, plate, plural, quiet, ringIn, small } from "./parts";
import type { Candidate } from "./parts";

/* ---------- SaveBar ---------- */
interface SaveBarProps extends ComponentProps<"div"> {
  /** The settings that differ from what is saved. The bar is empty when there are none. */
  changed: string[];
  onSave: () => Promise<void>;
  onDiscard: () => void;
}
export function SaveBar({ changed, onSave, onDiscard, className, ...props }: SaveBarProps) {
  const [busy, setBusy] = useState(false);
  const [failed, setError] = useState(false);
  const none = !changed.length;
  // Putting every setting back by hand ends the failure too.
  const error = failed && !none;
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

/* ---------- UndoBar ---------- */
export interface UndoBarProps extends ComponentProps<"div"> {
  /** What was done: "billing-old archived". Never for revoking access: that must take effect at once. */
  done: string;
  seconds?: number;
  onUndo: () => void;
  /** Time ran out: do it for good. */
  onEnd: () => void;
}
export function UndoBar({ done, seconds = 8, onUndo, onEnd, className, ...props }: UndoBarProps) {
  const [left, setLeft] = useState(seconds);
  const [held, setHeld] = useState(false);
  const end = useRef(onEnd);
  end.current = onEnd;
  useEffect(() => {
    if (held) return;
    if (left <= 0) return end.current();
    const t = setTimeout(() => setLeft(left - 1), 1000);
    return () => clearTimeout(t);
  }, [left, held]);
  return (
    <div
      data-slot="undo-bar"
      onMouseEnter={() => setHeld(true)}
      onMouseLeave={() => setHeld(false)}
      onFocus={() => setHeld(true)}
      onBlur={() => setHeld(false)}
      className={cn(
        "relative flex min-h-12 items-center gap-3 overflow-hidden rounded-xl bg-foreground py-2 pr-2 pl-4 text-background",
        small,
        className,
      )}
      {...props}
    >
      <p role="status" className="mr-auto">
        {done}
      </p>
      <span aria-hidden className={cn(mono, "w-14 text-right opacity-80")}>
        {held ? "Paused" : `${left}s`}
      </span>
      <Button size="sm" variant="secondary" onClick={onUndo}>
        <Undo2 aria-hidden /> Undo
      </Button>
      <i
        aria-hidden
        className="absolute inset-x-0 bottom-0 h-0.5 origin-left bg-brand transition-transform duration-1000 ease-linear motion-reduce:transition-none"
        style={{ transform: `scaleX(${left / seconds})` }}
      />
    </div>
  );
}

/* ---------- WeekHours ---------- */
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const two = (h: number) => `${String(h).padStart(2, "0")}:00`;
/** The hours that are on, as ranges: [8,9,10,14] is "08:00 to 11:00, 14:00 to 15:00". */
export function hourRanges(on: boolean[]): string {
  const out: string[] = [];
  for (let h = 0; h < on.length; h++) {
    if (!on[h]) continue;
    const from = h;
    while (on[h + 1]) h++;
    out.push(`${two(from)} to ${two(h + 1)}`);
  }
  return out.join(", ") || "never";
}
interface WeekHoursProps extends Omit<ComponentProps<"div">, "onChange"> {
  /** Seven days from Monday, 24 hours each. */
  defaultHours: boolean[][];
  zone: string;
  onChange?: (hours: boolean[][]) => void;
}
export function WeekHours({ defaultHours, zone, onChange, className, ...props }: WeekHoursProps) {
  const [hours, setHours] = useState(defaultHours);
  const [stop, setStop] = useState<[number, number]>([0, 9]);
  // While the pointer is down, every cell it enters takes this value.
  const paint = useRef<boolean | null>(null);
  const painted = useRef(false);
  useEffect(() => {
    const up = () => void (paint.current = null);
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", up);
    return () => {
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", up);
    };
  }, []);
  const save = (next: boolean[][]) => {
    setHours(next);
    onChange?.(next);
  };
  const set = (d: number, h: number, v: boolean) =>
    save(hours.map((row, i) => (i === d ? row.map((x, j) => (j === h ? v : x)) : row)));
  const total = hours.flat().filter(Boolean).length;
  const preset = (f: (d: number, h: number) => boolean) =>
    save(DAYS.map((_, d) => Array.from({ length: 24 }, (_, h) => f(d, h))));
  return (
    <div data-slot="week-hours" className={cn(plate, "overflow-hidden", className)} {...props}>
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2.5">
        <p role="status" className={cn("mr-auto", small)}>
          <b className="font-semibold">{plural(total, "hour")}</b>{" "}
          <span className="text-muted-foreground">a week, {zone} time</span>
        </p>
        <Button size="xs" variant="outline" onClick={() => preset((d, h) => d < 5 && h >= 9 && h < 18)}>
          Work hours
        </Button>
        <Button size="xs" variant="outline" onClick={() => preset(() => true)}>
          Always
        </Button>
        <Button size="xs" variant="outline" onClick={() => preset(() => false)}>
          Clear
        </Button>
      </div>
      <div className="relative overflow-x-auto p-4">
        <div
          role="grid"
          aria-label="Hours allowed"
          aria-multiselectable
          className="grid min-w-[620px] touch-pan-x gap-y-1 select-none"
          onKeyDown={(e) => {
            const to = gridMove(e, 7, 24);
            if (to) setStop(to);
          }}
        >
          <div aria-hidden className={cn("grid grid-cols-[44px_repeat(24,minmax(0,1fr))] text-muted-foreground", mono)}>
            <span />
            {Array.from({ length: 24 }, (_, h) => (
              <span key={h}>{h % 6 === 0 ? String(h).padStart(2, "0") : ""}</span>
            ))}
          </div>
          {DAYS.map((d, r) => (
            <div key={d} role="row" className="grid grid-cols-[44px_repeat(24,minmax(0,1fr))] items-center">
              <span role="rowheader" className={cn("font-medium", small)}>
                {d}
                <span className="sr-only">, {hourRanges(hours[r])}</span>
              </span>
              {hours[r].map((on, h) => (
                <span key={h} role="gridcell" aria-selected={on} className={cn("px-px", h % 6 === 0 && "pl-0.5")}>
                  <button
                    type="button"
                    data-cell={`${r},${h}`}
                    tabIndex={stop[0] === r && stop[1] === h ? 0 : -1}
                    aria-pressed={on}
                    aria-label={`${d} ${two(h)}`}
                    onFocus={() => setStop([r, h])}
                    onPointerDown={(e) => {
                      // A finger may be scrolling the grid, so touch sets one hour at a time, on the tap.
                      painted.current = e.pointerType !== "touch" && e.button === 0;
                      if (!painted.current) return;
                      paint.current = !on;
                      set(r, h, !on);
                    }}
                    onPointerEnter={() => paint.current !== null && set(r, h, paint.current)}
                    // A mouse already set it on the way down; this is touch, the keyboard and assistive technology.
                    onClick={(e) => {
                      if (!painted.current || e.detail === 0) set(r, h, !on);
                      painted.current = false;
                    }}
                    className={cn(
                      "block h-6 w-full cursor-pointer rounded-xs transition-colors duration-120",
                      on
                        ? "bg-brand hover:bg-brand/85"
                        : "bg-(--well) [box-shadow:inset_0_0_0_1px_var(--input)] hover:bg-state-hover",
                      ringIn,
                    )}
                  />
                </span>
              ))}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ---------- RecoveryCodes ---------- */
interface RecoveryCodesProps extends ComponentProps<"section"> {
  codes: string[];
  onDone?: () => void;
}
function RecoveryCodes({ codes, onDone, className, ...props }: RecoveryCodesProps) {
  const [kept, setKept] = useState(false);
  const [said, setSaid] = useState("");
  const id = useId();
  const text = codes.join("\n");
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
          className={cn(
            "mt-3 grid grid-cols-2 gap-x-6 rounded-lg border bg-(--well) px-4 py-2 max-[420px]:grid-cols-1",
            mono,
          )}
        >
          {codes.map((c, i) => (
            <li key={c} className="flex h-7 items-center gap-3 text-[13px]">
              <span aria-hidden className="w-4 text-right text-muted-foreground">
                {i + 1}
              </span>
              {c}
            </li>
          ))}
        </ol>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={download}>
            <Download aria-hidden /> Download
          </Button>
          <Button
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
        <Button size="sm" disabled={!kept} onClick={onDone}>
          Done
        </Button>
      </div>
    </section>
  );
}

/* ---------- CidrField ---------- */
/** An IPv4 address as a number, or null when it is not one. */
function ipv4(text: string): number | null {
  const parts = text.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => n * 256 + Number(p), 0);
}
/** The first address of a range and how many it holds, or null when it cannot be read. A bare address is a range of one. */
export function cidr(text: string): { from: number; size: number } | null {
  const [ip, bits = "32", more] = text.trim().split("/");
  const at = ipv4(ip);
  if (at === null || more !== undefined || !/^\d{1,2}$/.test(bits) || Number(bits) > 32) return null;
  const size = 2 ** (32 - Number(bits));
  return { from: Math.floor(at / size) * size, size };
}
const dotted = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
interface CidrFieldProps extends ComponentProps<"div"> {
  label: string;
  /** The address this person is on now, to warn before they lock themselves out. */
  yourIp: string;
  defaultText?: string;
}
// shortcut: IPv4 only; read ranges with an address library when this is kept and IPv6 is needed.
function CidrField({ label, yourIp, defaultText = "", ...props }: CidrFieldProps) {
  const [text, setText] = useState(defaultText);
  const id = useId();
  const range = cidr(text);
  const mine = ipv4(yourIp);
  const inside = range && mine !== null && mine >= range.from && mine < range.from + range.size;
  const bad = text.trim() !== "" && !range;
  return (
    <div data-slot="cidr-field" {...props}>
      <Field>
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <Input
          id={id}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="203.0.113.0/24"
          aria-invalid={bad}
          aria-describedby={`${id}-n`}
          className="font-mono text-[13px]"
          spellCheck={false}
          autoComplete="off"
        />
        <div id={`${id}-n`} aria-live="polite" className="min-h-10 space-y-0.5">
          {bad ? (
            <FieldError>Write an address, or a range such as 203.0.113.0/24.</FieldError>
          ) : range ? (
            <>
              <FieldDescription>
                {range.size === 1 ? (
                  "One address"
                ) : (
                  <>
                    {plural(range.size, "address", "addresses")}, <code className={mono}>{dotted(range.from)}</code> to{" "}
                    <code className={mono}>{dotted(range.from + range.size - 1)}</code>
                  </>
                )}
              </FieldDescription>
              <p
                className={cn(
                  "flex items-center gap-1.5",
                  small,
                  inside ? "text-(--live-text)" : "text-(--warning-text)",
                )}
              >
                {inside ? <Check aria-hidden className="size-4" /> : <CircleAlert aria-hidden className="size-4" />}
                {inside ? `Includes you (${yourIp})` : `Leaves you out: you are on ${yourIp}`}
              </p>
            </>
          ) : (
            <FieldDescription>
              You are on <code className={mono}>{yourIp}</code>.{" "}
              <Button type="button" variant="link" onClick={() => setText(`${yourIp}/32`)}>
                Use my address
              </Button>
            </FieldDescription>
          )}
        </div>
      </Field>
    </div>
  );
}

/* ---------- RoleCompare ---------- */
interface RoleCompareProps extends Omit<ComponentProps<"fieldset">, "onChange"> {
  roles: { name: string; people: number }[];
  /** What each role may do, in the order of `roles`. */
  can: { what: string; roles: boolean[] }[];
  current: string;
  onChange?: (role: string) => void;
}
function RoleCompare({ roles, can, current, onChange, className, ...props }: RoleCompareProps) {
  const [pick, setPick] = useState(current);
  const name = useId();
  const now = roles.findIndex((r) => r.name === current);
  const at = roles.findIndex((r) => r.name === pick);
  const gains = can.filter((c) => c.roles[at] && !c.roles[now]).map((c) => c.what.toLowerCase());
  const loses = can.filter((c) => !c.roles[at] && c.roles[now]).map((c) => c.what.toLowerCase());
  return (
    <fieldset data-slot="role-compare" className={cn(plate, "min-w-0 overflow-hidden", className)} {...props}>
      <legend className="sr-only">Role</legend>
      <div className="relative overflow-x-auto">
        <table className={cn("w-full min-w-[480px] border-collapse", small)}>
          <thead>
            <tr className="border-b border-input">
              <td className="w-2/5" />
              {roles.map((r) => (
                <th
                  key={r.name}
                  scope="col"
                  className={cn("p-0 text-left align-top font-normal", pick === r.name && "bg-(--brand-weak)")}
                >
                  <label className="flex cursor-pointer items-start gap-2 px-3 py-2.5 has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-brand">
                    <input
                      type="radio"
                      name={name}
                      value={r.name}
                      checked={pick === r.name}
                      onChange={() => {
                        setPick(r.name);
                        onChange?.(r.name);
                      }}
                      className="mt-0.5 size-4 accent-brand outline-none"
                    />
                    <span>
                      <b className="block font-semibold">{r.name}</b>
                      <span className={cn(quiet, pick === r.name && "text-foreground")}>
                        {r.name === current ? "Now" : plural(r.people, "person", "people")}
                      </span>
                    </span>
                  </label>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {can.map((c) => (
              <tr key={c.what} className="border-b last:border-0">
                <th scope="row" className="px-4 py-2 text-left font-normal">
                  {c.what}
                </th>
                {c.roles.map((yes, i) => (
                  <td key={roles[i].name} className={cn("px-3 py-2", pick === roles[i].name && "bg-(--brand-weak)")}>
                    {yes ? (
                      <Check aria-hidden className="size-4 text-(--brand-text)" />
                    ) : (
                      <Minus aria-hidden className="size-4 text-muted-foreground" />
                    )}
                    <span className="sr-only">{yes ? "Yes" : "No"}</span>
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p role="status" className={cn("min-h-10 border-t bg-secondary px-4 py-2.5", small)}>
        {pick === current
          ? `Stays ${current}. Nothing changes.`
          : [gains.length && `Gains: ${gains.join(", ")}.`, loses.length && `Loses: ${loses.join(", ")}.`]
              .filter(Boolean)
              .join(" ")}
      </p>
    </fieldset>
  );
}

/* ---------- KeyValueEditor ---------- */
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
interface KeyValueEditorProps extends Omit<ComponentProps<"fieldset">, "defaultValue"> {
  label: string;
  defaultValue: Pair[];
}
function KeyValueEditor({ label, defaultValue, className, ...props }: KeyValueEditorProps) {
  const next = useRef(defaultValue.length);
  const [rows, setRows] = useState(() => defaultValue.map((p, id) => ({ ...p, id })));
  const box = useRef<HTMLFieldSetElement>(null);
  const [said, setSaid] = useState("");
  const row = (p: Pair) => ({ ...p, id: next.current++ });
  const focusLast = () =>
    requestAnimationFrame(() => {
      const all = box.current?.querySelectorAll<HTMLInputElement>("[data-key]");
      all?.[all.length - 1]?.focus();
    });
  const count = (k: string) =>
    rows.filter((r) => r.key.trim() && r.key.trim().toLowerCase() === k.trim().toLowerCase()).length;
  const twice = [...new Set(rows.filter((r) => count(r.key) > 1).map((r) => r.key.trim().toLowerCase()))];
  const edit = (id: number, p: Partial<Pair>) => setRows(rows.map((r) => (r.id === id ? { ...r, ...p } : r)));
  return (
    <fieldset ref={box} data-slot="key-value-editor" className={cn("min-w-0", className)} {...props}>
      <legend className={cn("mb-2 font-medium", small)}>{label}</legend>
      <ul className="space-y-2">
        {rows.map((r, i) => (
          <li key={r.id} className="flex gap-2">
            <Input
              data-key
              aria-label={`Name ${i + 1}`}
              placeholder="Name"
              value={r.key}
              aria-invalid={count(r.key) > 1}
              onChange={(e) => edit(r.id, { key: e.target.value })}
              onPaste={(e) => {
                const found = pairsFrom(e.clipboardData.getData("text"));
                // One word is a normal paste; lines of pairs fill rows.
                if (!found.length) return;
                e.preventDefault();
                setRows([
                  ...rows.slice(0, i),
                  ...(r.key || r.value ? [r] : []),
                  ...found.map(row),
                  ...rows.slice(i + 1),
                ]);
                setSaid(`${plural(found.length, "row")} added`);
              }}
              className="min-w-0 flex-2 font-mono text-[13px]"
              spellCheck={false}
            />
            <Input
              aria-label={`Value ${i + 1}`}
              placeholder="Value"
              value={r.value}
              onChange={(e) => edit(r.id, { value: e.target.value })}
              className="min-w-0 flex-3 font-mono text-[13px]"
              spellCheck={false}
            />
            <Button
              size="icon"
              variant="ghost"
              aria-label={`Remove ${r.key || `row ${i + 1}`}`}
              onClick={() => {
                setRows(rows.filter((x) => x.id !== r.id));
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
          size="sm"
          variant="outline"
          onClick={() => {
            setRows([...rows, row({ key: "", value: "" })]);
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

/* ---------- demos ---------- */
function SaveDemo() {
  const start = { "Two-factor authentication required": true, "Agents may ask for production": false };
  const [saved, setSaved] = useState<Record<string, boolean>>(start);
  const [now, setNow] = useState({ ...start, "Agents may ask for production": true } as Record<string, boolean>);
  const tries = useRef(0);
  const id = useId();
  return (
    <div className={cn(plate, "overflow-hidden")}>
      {Object.keys(now).map((k, i) => (
        <div key={k} className="flex min-h-13 items-center justify-between gap-4 px-4 not-first:border-t">
          <Label htmlFor={`${id}${i}`}>{k}</Label>
          <Switch id={`${id}${i}`} checked={now[k]} onCheckedChange={(v) => setNow({ ...now, [k]: v })} />
        </div>
      ))}
      <SaveBar
        changed={Object.keys(now).filter((k) => now[k] !== saved[k])}
        onDiscard={() => setNow(saved)}
        onSave={async () => {
          await new Promise((done) => setTimeout(done, 700));
          // The first save fails, to show that nothing is lost.
          if (!tries.current++) throw new Error("offline");
          setSaved(now);
        }}
      />
    </div>
  );
}
function UndoDemo() {
  const [state, setState] = useState<"on" | "going" | "gone">("on");
  return (
    <div className="max-w-md space-y-3">
      <div className={cn(plate, "flex min-h-13 items-center justify-between gap-3 px-4", small)}>
        <span className={cn("font-medium", state !== "on" && "text-muted-foreground line-through")}>billing-old</span>
        {state === "on" ? (
          <Button size="sm" variant="outline" onClick={() => setState("going")}>
            Archive
          </Button>
        ) : state === "gone" ? (
          <Button size="sm" variant="ghost" onClick={() => setState("on")}>
            Start again
          </Button>
        ) : (
          <Pill tone="warning">Archived</Pill>
        )}
      </div>
      <div className="min-h-12">
        {state === "going" && (
          <UndoBar done="billing-old archived" onUndo={() => setState("on")} onEnd={() => setState("gone")} />
        )}
      </div>
    </div>
  );
}

export const FORMS: Candidate[] = [
  {
    id: "save-bar",
    name: "SaveBar",
    where: "Settings and Policies",
    why: "You should never wonder if a setting was saved. One bar names what is unsaved, and keeps your changes when saving fails, as the first try here does.",
    demo: () => <SaveDemo />,
  },
  {
    id: "undo-bar",
    name: "UndoBar",
    where: "Projects and secrets, archive and remove",
    why: "Asking “are you sure?” every time teaches people to press yes. For steps that can be taken back, act now and offer a few seconds to undo. The clock waits while you point at it. Not for revoking access, which takes effect at once.",
    demo: () => <UndoDemo />,
  },
  {
    id: "week-hours",
    name: "WeekHours",
    where: "Policies, when an agent may work",
    why: "A start and an end time cannot say “weekdays, and Saturday morning”. Drag across the week to paint the hours, or use the arrow keys and Space.",
    demo: () => (
      <WeekHours
        zone="Jerusalem"
        defaultHours={DAYS.map((_, d) =>
          Array.from({ length: 24 }, (_, h) => (d < 5 ? h >= 9 && h < 18 : d === 5 && h >= 9 && h < 12)),
        )}
      />
    ),
  },
  {
    id: "recovery-codes",
    name: "RecoveryCodes",
    where: "Account, Authentication",
    why: "The codes are easy to click past, and nobody finds out until the phone is lost. Download or copy them in one press. Done stays off until you say they are stored.",
    replaces: "The code list in two-factor setup",
    demo: () => (
      <RecoveryCodes
        codes={["demo-0001", "demo-0002", "demo-0003", "demo-0004", "demo-0005", "demo-0006", "demo-0007", "demo-0008"]}
      />
    ),
  },
  {
    id: "cidr-field",
    name: "CidrField",
    where: "API keys and Access, allowed addresses",
    why: "One wrong digit in a range locks out the team. See how many addresses it covers, the first and last, and whether you are still inside.",
    demo: () => (
      <div className="grid gap-6 sm:grid-cols-2">
        <CidrField label="Office" yourIp="203.0.113.42" defaultText="203.0.113.0/24" />
        <CidrField label="VPN" yourIp="203.0.113.42" defaultText="198.51.100.8/29" />
      </div>
    ),
  },
  {
    id: "role-compare",
    name: "RoleCompare",
    where: "Members, change role",
    why: "A role’s name does not say what it allows. Compare what each can do, and read exactly what this person gains or loses before you save.",
    demo: () => (
      <RoleCompare
        current="Member"
        roles={[
          { name: "Viewer", people: 4 },
          { name: "Member", people: 11 },
          { name: "Admin", people: 2 },
        ]}
        can={[
          { what: "See secret names", roles: [true, true, true] },
          { what: "Add and rotate secrets", roles: [false, true, true] },
          { what: "Approve agent requests", roles: [false, true, true] },
          { what: "Change policies", roles: [false, false, true] },
          { what: "Invite people", roles: [false, false, true] },
        ]}
      />
    ),
  },
  {
    id: "key-value-editor",
    name: "KeyValueEditor",
    where: "MCP servers and Webhooks, headers",
    why: "For servers that need several headers. Paste a whole block to fill the rows, and see a name that is there twice before it surprises you.",
    demo: () => (
      <KeyValueEditor
        label="Headers"
        defaultValue={[
          { key: "Accept", value: "application/json" },
          { key: "X-Team", value: "billing" },
          { key: "x-team", value: "platform" },
        ]}
      />
    ),
  },
];
