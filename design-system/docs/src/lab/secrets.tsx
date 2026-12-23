// Lab: secrets. Names, versions, where they are used and how they are referred to. No component here takes a value.
import { useId, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";
import { ChevronDown, CircleAlert, CircleCheck, CircleDashed, Copy, History, Plus, RotateCw } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ButtonGroup } from "@locksmith-hq/ui/button-group";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { ScopeChip } from "@locksmith-hq/ui/scope-chip";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Switch } from "@locksmith-hq/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { gridMove, mono, plate, plural, quiet, ring, small } from "./parts";
import type { Candidate } from "./parts";

/* ---------- EnvMatrix ---------- */
export interface EnvMatrixProps extends ComponentProps<"div"> {
  environments: { name: string; production?: boolean }[];
  /** Per secret, what each environment holds: its version and age in days, or null when it is not set there. */
  secrets: { name: string; in: Record<string, { version: number; days: number } | null> }[];
  /** Days after which a value counts as old. */
  oldAfter?: number;
  onOpen?: (secret: string, environment: string) => void;
}
export function EnvMatrix({ environments, secrets, oldAfter = 90, onOpen, className, ...props }: EnvMatrixProps) {
  const [gaps, setGaps] = useState(false);
  const [stop, setStop] = useState<[number, number]>([0, 0]);
  const id = useId();
  const missing = (s: EnvMatrixProps["secrets"][number]) => environments.some((e) => !s.in[e.name]);
  const rows = gaps ? secrets.filter(missing) : secrets;
  const row = Math.min(stop[0], Math.max(rows.length - 1, 0));
  return (
    <div data-slot="env-matrix" className={cn(plate, "overflow-hidden", className)} {...props}>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b bg-secondary px-4 py-2.5">
        <p className={small}>
          <b className="font-semibold">{plural(secrets.filter(missing).length, "secret")}</b> not set in every
          environment
        </p>
        <div className="flex items-center gap-2">
          <Label htmlFor={id}>Only gaps</Label>
          <Switch id={id} data-plain checked={gaps} onCheckedChange={setGaps} />
        </div>
      </div>
      <div className="overflow-x-auto">
        <table
          role="grid"
          aria-label="Secrets by environment"
          className={cn("w-full border-collapse", small)}
          onKeyDown={(e) => {
            const to = gridMove(e, rows.length, environments.length);
            if (to) setStop(to);
          }}
        >
          <thead>
            <tr className="border-b border-input">
              <th scope="col" className={cn("px-4 py-2.5 text-left font-semibold", quiet)}>
                Secret
              </th>
              {environments.map((e) => (
                <th
                  key={e.name}
                  scope="col"
                  className={cn(
                    "px-3 py-2.5 text-left text-xs font-semibold",
                    e.production ? "text-(--warning-text)" : "text-muted-foreground",
                  )}
                >
                  {e.name}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((s, r) => (
              <tr key={s.name} className="border-b last:border-0">
                <th scope="row" className={cn(mono, "px-4 text-left font-medium")}>
                  {s.name}
                </th>
                {environments.map((e, c) => {
                  const v = s.in[e.name];
                  const old = v && v.days > oldAfter;
                  return (
                    <td key={e.name} className="p-1">
                      <button
                        type="button"
                        data-cell={`${r},${c}`}
                        tabIndex={row === r && stop[1] === c ? 0 : -1}
                        onFocus={() => setStop([r, c])}
                        onClick={() => onOpen?.(s.name, e.name)}
                        className={cn(
                          "flex h-9 w-full min-w-28 cursor-pointer items-center gap-2 rounded-md border border-transparent px-2 text-left transition-colors duration-120 hover:bg-state-hover",
                          !v && "border-dashed border-(--control-border) text-muted-foreground",
                          ring,
                        )}
                      >
                        <span className="sr-only">
                          {s.name} in {e.name}:{" "}
                        </span>
                        {v ? (
                          <>
                            <span className={mono}>v{v.version}</span>
                            <span className={cn("text-xs", old ? "text-(--warning-text)" : "text-muted-foreground")}>
                              {v.days}d{old ? " old" : ""}
                            </span>
                          </>
                        ) : (
                          <>
                            <Plus aria-hidden className="size-3.5" />
                            <span className="text-xs">Not set</span>
                          </>
                        )}
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ---------- VersionRail ---------- */
export interface VersionRailProps extends Omit<ComponentProps<"section">, "onSelect"> {
  secret: string;
  /** Newest last. The last one is current. */
  versions: { n: number; when: string; by: string; how: string }[];
  onRestore?: (version: number) => void;
}
export function VersionRail({ secret, versions, onRestore, className, ...props }: VersionRailProps) {
  const last = versions[versions.length - 1];
  const [pick, setPick] = useState(last.n);
  const [current, setCurrent] = useState(last.n);
  const v = versions.find((x) => x.n === pick)!;
  const name = useId();
  return (
    <section
      data-slot="version-rail"
      aria-label={`Versions of ${secret}`}
      className={cn(plate, "overflow-hidden", className)}
      {...props}
    >
      <fieldset className="overflow-x-auto px-4 pt-5 pb-4">
        <legend className="sr-only">Version</legend>
        <div className="relative flex min-w-max">
          <span aria-hidden className="absolute inset-x-10 top-[11px] h-0.5 bg-input" />
          {versions.map((x) => (
            <label
              key={x.n}
              className="group/v relative flex min-w-20 flex-1 cursor-pointer flex-col items-center gap-1.5"
            >
              <input
                type="radio"
                name={name}
                checked={pick === x.n}
                onChange={() => setPick(x.n)}
                aria-label={`Version ${x.n}, ${x.when}${x.n === current ? ", current" : ""}`}
                className="peer absolute inset-0 cursor-pointer opacity-0"
              />
              <span
                aria-hidden
                className={cn(
                  "z-10 grid h-6 min-w-9 place-items-center rounded-md border border-input bg-card px-1.5 transition-colors duration-120 peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-brand group-hover/v:border-(--control-border)",
                  mono,
                  x.n === current && "border-brand bg-brand font-medium text-brand-foreground",
                  pick === x.n && x.n !== current && "border-foreground font-medium",
                )}
              >
                v{x.n}
              </span>
              <span aria-hidden className={cn("text-xs", pick === x.n ? "font-medium" : "text-muted-foreground")}>
                {x.when}
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      <div
        className="flex min-h-14 flex-wrap items-center gap-x-4 gap-y-2 border-t bg-secondary px-4 py-2.5"
        aria-live="polite"
      >
        <p className={cn("mr-auto", small)}>
          <b className="font-semibold">Version {v.n}</b> {v.how} by {v.by}
        </p>
        {pick === current ? (
          <span className={cn("inline-flex items-center gap-1.5 font-medium text-(--brand-text)", small)}>
            <CircleCheck aria-hidden className="size-4" /> In use now
          </span>
        ) : (
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setCurrent(pick);
              onRestore?.(pick);
            }}
          >
            <History aria-hidden /> Use version {pick} again
          </Button>
        )}
      </div>
    </section>
  );
}

/* ---------- KeyNameField ---------- */
/** "Stripe secret-key" as an environment variable's name: STRIPE_SECRET_KEY. */
export const keyName = (text: string) =>
  text
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+/, "")
    .toUpperCase();
export interface KeyNameFieldProps extends ComponentProps<"div"> {
  environment: string;
  /** The names this environment already has. */
  taken: string[];
  defaultText?: string;
  onNewVersion?: (name: string) => void;
}
export function KeyNameField({ environment, taken, defaultText = "", onNewVersion, ...props }: KeyNameFieldProps) {
  const [text, setText] = useState(defaultText);
  const id = useId();
  const name = keyName(text).replace(/_+$/, "");
  const used = taken.includes(name);
  const digit = /^\d/.test(name);
  return (
    <div data-slot="key-name-field" {...props}>
      <Field>
        <FieldLabel htmlFor={id}>Name</FieldLabel>
        <Input
          id={id}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onBlur={() => setText(name)}
          placeholder="Stripe secret key"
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
              <Button type="button" variant="link" onClick={() => onNewVersion?.(name)}>
                Add a new version
              </Button>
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

/* ---------- RotationPlan ---------- */
export interface RotationPlanProps extends Omit<ComponentProps<"fieldset">, "onChange"> {
  /** When the value last changed, in milliseconds. */
  lastRotated: number;
  now?: number;
}
const DAY = 86_400_000;
export function RotationPlan({ lastRotated, now = Date.now(), className, ...props }: RotationPlanProps) {
  const [every, setEvery] = useState("90");
  const [overlap, setOverlap] = useState("24");
  const step = Number(every);
  const first = Math.max(lastRotated + step * DAY, now);
  const dates = step ? [0, 1, 2].map((i) => new Date(first + i * step * DAY)) : [];
  const day = (d: Date) => d.toLocaleDateString("en", { month: "short", day: "numeric", year: "numeric" });
  const due = step > 0 && lastRotated + step * DAY <= now;
  return (
    <fieldset data-slot="rotation-plan" className={cn(plate, "overflow-hidden", className)} {...props}>
      <legend className="sr-only">Rotation plan</legend>
      <div className="grid gap-4 p-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <span className={cn("block font-medium", small)}>Rotate every</span>
          <ToggleGroup type="single" value={every} onValueChange={(v) => v && setEvery(v)} aria-label="Rotate every">
            <ToggleGroupItem value="30">30d</ToggleGroupItem>
            <ToggleGroupItem value="60">60d</ToggleGroupItem>
            <ToggleGroupItem value="90">90d</ToggleGroupItem>
            <ToggleGroupItem value="0">Never</ToggleGroupItem>
          </ToggleGroup>
        </div>
        <div className="space-y-1.5">
          <span className={cn("block font-medium", small)}>Old value keeps working for</span>
          <ToggleGroup
            type="single"
            value={overlap}
            onValueChange={(v) => v && setOverlap(v)}
            disabled={!step}
            aria-label="Old value keeps working for"
          >
            <ToggleGroupItem value="0">0h</ToggleGroupItem>
            <ToggleGroupItem value="24">24h</ToggleGroupItem>
            <ToggleGroupItem value="72">3d</ToggleGroupItem>
          </ToggleGroup>
        </div>
      </div>
      <div className="border-t bg-secondary px-4 py-3" aria-live="polite">
        {step ? (
          <ol className="grid grid-cols-3 gap-3">
            {dates.map((d, i) => (
              <li
                key={i}
                className={cn("border-t-2 pt-2", i ? "border-input" : due ? "border-warning" : "border-brand")}
              >
                <time dateTime={d.toISOString()} className={cn("block font-medium", small)}>
                  {day(d)}
                </time>
                <span className={quiet}>
                  {i === 0 ? (due ? "Due now" : `Next, in ${Math.round((first - now) / DAY)} days`) : "Then"}
                </span>
              </li>
            ))}
          </ol>
        ) : (
          <p className={cn("text-(--warning-text)", small)}>This value stays the same until someone changes it.</p>
        )}
        {step > 0 && overlap === "0" && (
          <Alert variant="warning" className="mt-3">
            <CircleAlert aria-hidden />
            <AlertDescription className="text-current">
              With no overlap, anything still holding the old value fails the moment it rotates.
            </AlertDescription>
          </Alert>
        )}
      </div>
    </fieldset>
  );
}

/* ---------- SyncTargets ---------- */
export interface SyncTarget {
  name: string;
  detail: string;
  /** The version the target holds, or null before its first sync. */
  version: number | null;
  error?: string;
}
export interface SyncTargetsProps extends ComponentProps<"section"> {
  secret: string;
  version: number;
  targets: SyncTarget[];
  onSync?: (target: string) => Promise<void>;
}
export function SyncTargets({ secret, version, targets, onSync, className, ...props }: SyncTargetsProps) {
  const [rows, setRows] = useState(targets);
  const [busy, setBusy] = useState<string[]>([]);
  const good = rows.filter((t) => t.version === version && !t.error).length;
  const sync = async (name: string) => {
    setBusy((b) => [...b, name]);
    await onSync?.(name);
    setRows((r) => r.map((t) => (t.name === name ? { ...t, version, error: undefined } : t)));
    setBusy((b) => b.filter((x) => x !== name));
  };
  return (
    <section
      data-slot="sync-targets"
      aria-label={`Where ${secret} is synced`}
      className={cn(plate, className)}
      {...props}
    >
      <header className="flex flex-wrap items-baseline gap-x-3 border-b px-4 py-3">
        <h3 className={cn(mono, "text-[13px] font-medium")}>{secret}</h3>
        <span className={cn(mono, "text-muted-foreground")}>v{version}</span>
        <p
          role="status"
          className={cn("ml-auto", small, good === rows.length ? "text-(--live-text)" : "text-(--warning-text)")}
        >
          {good} of {rows.length} up to date
        </p>
      </header>
      <ul className="divide-y">
        {rows.map((t) => {
          const working = busy.includes(t.name);
          const ok = t.version === version && !t.error;
          const Icon = ok ? CircleCheck : t.error ? CircleAlert : CircleDashed;
          return (
            <li key={t.name} className={cn("flex min-h-14 flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2", small)}>
              {working ? (
                <Spinner className="size-4" />
              ) : (
                <Icon
                  aria-hidden
                  className={cn(
                    "size-4",
                    ok ? "text-(--live-text)" : t.error ? "text-(--destructive-text)" : "text-(--warning-text)",
                  )}
                />
              )}
              <span className="min-w-0 flex-1 basis-48">
                <b className="font-semibold">{t.name}</b> <span className="text-muted-foreground">{t.detail}</span>
                <span className={cn("block", t.error ? "text-(--destructive-text)" : "text-muted-foreground")}>
                  {working
                    ? "Sending the sealed value"
                    : t.error
                      ? t.error
                      : ok
                        ? `Has v${version}`
                        : t.version === null
                          ? "Not synced yet"
                          : `Still on v${t.version}, ${plural(version - t.version, "version")} behind`}
                </span>
              </span>
              {!ok && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={working}
                  onClick={() => void sync(t.name)}
                  aria-label={`${t.error ? "Try again" : "Sync now"}: ${t.name}`}
                >
                  <RotateCw aria-hidden /> {t.error ? "Try again" : "Sync now"}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/* ---------- ReferenceField ---------- */
export interface ReferenceFieldProps extends ComponentProps<"div"> {
  label: string;
  defaultText?: string;
  /** The names that can be referred to. */
  names: string[];
}
const PART = /\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g;
export function ReferenceField({ label, defaultText = "", names, ...props }: ReferenceFieldProps) {
  const [text, setText] = useState(defaultText);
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
    setText(head + text.slice(caret).replace(/^\}\}/, ""));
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
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <Input
          ref={box}
          id={id}
          role="combobox"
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
          onClick={(e) => track(e.currentTarget)}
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

/* ---------- UsageStrip ---------- */
export interface UsageStripProps extends ComponentProps<"div"> {
  /** Uses per day, oldest first; the last is today. */
  days: number[];
  last: string;
}
export function UsageStrip({ days, last, className, ...props }: UsageStripProps) {
  const total = days.reduce((a, b) => a + b, 0);
  const top = Math.max(...days, 1);
  const quietDays = [...days].reverse().findIndex((n) => n > 0);
  return (
    <div data-slot="usage-strip" className={cn("flex items-center gap-3", className)} {...props}>
      <span aria-hidden className="flex h-6 w-28 shrink-0 items-end gap-px">
        {days.map((n, i) => (
          <i
            key={i}
            className={cn("min-w-0 flex-1 rounded-[1px]", n ? "bg-brand" : "bg-input")}
            style={{ height: n ? `${Math.max(16, (n / top) * 100)}%` : 2 }}
          />
        ))}
      </span>
      <span className={small}>
        {total ? (
          <>
            <span className="block">Used {last}</span>
            <span className={cn(quiet, quietDays > 13 && "text-(--warning-text)")}>
              {quietDays > 13 ? `Quiet for ${quietDays} days` : `${plural(total, "call")} in ${days.length} days`}
            </span>
          </>
        ) : (
          <>
            <span className="block text-(--warning-text)">Not used in {days.length} days</span>
            <span className={quiet}>Check before removing</span>
          </>
        )}
      </span>
    </div>
  );
}

/* ---------- CopyAs ---------- */
export interface CopyAsProps extends ComponentProps<"div"> {
  /** What can be copied, the most common first. */
  formats: { label: string; text: string }[];
}
export function CopyAs({ formats, className, ...props }: CopyAsProps) {
  const [said, setSaid] = useState("");
  const copy = (f: CopyAsProps["formats"][number]) =>
    void (navigator.clipboard?.writeText(f.text) ?? Promise.reject()).then(
      () => setSaid(`${f.label} copied`),
      () => setSaid("Copy failed"),
    );
  return (
    <div data-slot="copy-as" className={cn("inline-flex items-center gap-3", className)} {...props}>
      <ButtonGroup>
        <Button size="sm" variant="outline" onClick={() => copy(formats[0])}>
          <Copy aria-hidden /> Copy {formats[0].label.toLowerCase()}
        </Button>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="icon-sm" variant="outline" aria-label="Copy as something else">
              <ChevronDown aria-hidden />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-80">
            {formats.map((f) => (
              <DropdownMenuItem key={f.label} onSelect={() => copy(f)} className="flex-col items-start gap-0 py-1.5">
                <span className="font-medium">{f.label}</span>
                <code className={cn(mono, "w-full truncate text-muted-foreground")}>{f.text}</code>
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </ButtonGroup>
      <span role="status" className={cn(small, "text-muted-foreground")}>
        {said}
      </span>
    </div>
  );
}

/* ---------- demos ---------- */
const wait = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));
const NAMES = ["DATABASE_URL", "DATABASE_PASSWORD", "OPENAI_API_KEY", "STRIPE_SECRET_KEY"];

export const SECRETS: Candidate[] = [
  {
    id: "env-matrix",
    name: "EnvMatrix",
    where: "Secret Management, Secrets",
    why: "The table repeats STRIPE_SECRET_KEY once per environment, so a gap is invisible until a deploy fails. One row per secret shows what is missing and what is old.",
    demo: () => (
      <EnvMatrix
        environments={[{ name: "development" }, { name: "staging" }, { name: "production", production: true }]}
        secrets={[
          {
            name: "STRIPE_SECRET_KEY",
            in: { development: null, staging: { version: 2, days: 30 }, production: { version: 4, days: 12 } },
          },
          {
            name: "DATABASE_URL",
            in: {
              development: { version: 1, days: 61 },
              staging: { version: 5, days: 6 },
              production: { version: 2, days: 48 },
            },
          },
          {
            name: "OPENAI_API_KEY",
            in: { development: { version: 3, days: 15 }, staging: null, production: { version: 7, days: 3 } },
          },
          {
            name: "SENTRY_AUTH_TOKEN",
            in: {
              development: { version: 1, days: 97 },
              staging: { version: 1, days: 97 },
              production: { version: 1, days: 97 },
            },
          },
        ]}
      />
    ),
  },
  {
    id: "version-rail",
    name: "VersionRail",
    where: "A secret’s History",
    why: "Versions are listed as log entries. The rail shows them in order with the one in use lit, and puts “use this again” beside the version you picked.",
    demo: () => (
      <VersionRail
        secret="STRIPE_SECRET_KEY"
        versions={[
          { n: 1, when: "Aug 2", by: "Dana", how: "created" },
          { n: 2, when: "Sep 14", by: "the rotation plan", how: "rotated" },
          { n: 3, when: "Oct 30", by: "Sam", how: "replaced" },
          { n: 4, when: "Dec 11", by: "the rotation plan", how: "rotated" },
        ]}
      />
    ),
  },
  {
    id: "key-name-field",
    name: "KeyNameField",
    where: "Add secret and Import",
    why: "Type a name any way and see how it will be saved. A name that is taken offers a new version on the spot, not an error after you submit.",
    demo: () => (
      <div className="grid gap-6 sm:grid-cols-2">
        <KeyNameField environment="staging" taken={NAMES} defaultText="Sentry auth-token" />
        <KeyNameField environment="staging" taken={NAMES} defaultText="DATABASE_URL" />
      </div>
    ),
  },
  {
    id: "rotation-plan",
    name: "RotationPlan",
    where: "Lifecycle, Rotation",
    why: "A rotation interval is abstract. This turns it into the next three dates, and warns when no overlap would cut off whatever still holds the old value.",
    demo: () => <RotationPlan lastRotated={Date.now() - 52 * DAY} className="max-w-xl" />,
  },
  {
    id: "sync-targets",
    name: "SyncTargets",
    where: "A secret’s details and Integrations",
    why: "Connection health is per connection. This is per secret: which places have the current version, which are behind, and why one failed.",
    demo: () => (
      <SyncTargets
        secret="DATABASE_URL"
        version={5}
        onSync={() => wait(1100)}
        targets={[
          { name: "GitHub Actions", detail: "acme/api", version: 5 },
          { name: "Kubernetes", detail: "staging / api", version: 3 },
          {
            name: "AWS Secrets Manager",
            detail: "us-east-1",
            version: 4,
            error: "The role may not write this secret. Allow PutSecretValue on it.",
          },
        ]}
      />
    ),
  },
  {
    id: "reference-field",
    name: "ReferenceField",
    where: "New binding, and values made of other secrets",
    why: "Bindings take a template with a placeholder you must know by heart. Type {{ to pick a secret, and see at once when a name does not exist.",
    demo: () => (
      <ReferenceField
        label="Connection string"
        names={NAMES}
        defaultText="postgres://app:{{DATABASE_PASSWORD}}@db.internal/app"
      />
    ),
  },
  {
    id: "usage-strip",
    name: "UsageStrip",
    where: "Secrets and Agents tables",
    why: "“Updated 48d ago” does not say if a secret is in use. A month of calls in one cell shows what is busy, gone quiet or safe to remove.",
    demo: () => (
      <ul className={cn(plate, "max-w-lg divide-y")}>
        {(
          [
            [
              "OPENAI_API_KEY",
              [
                12, 18, 9, 0, 0, 22, 31, 28, 19, 14, 0, 0, 25, 33, 41, 30, 22, 0, 0, 38, 44, 29, 35, 27, 0, 0, 40, 52,
                47, 21,
              ],
              "2 minutes ago",
            ],
            [
              "TAX_API_KEY",
              [3, 0, 0, 5, 2, 0, 0, 4, 1, 0, 6, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
              "17 days ago",
            ],
            ["SENTRY_AUTH_TOKEN", Array<number>(30).fill(0), "never"],
          ] as [string, number[], string][]
        ).map(([n, days, last]) => (
          <li key={n} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
            <code className={cn(mono, "font-medium")}>{n}</code>
            <UsageStrip days={days} last={last} className="w-68" />
          </li>
        ))}
      </ul>
    ),
  },
  {
    id: "copy-as",
    name: "CopyAs",
    where: "A secret’s row menu and details",
    why: "People copy a secret’s name, then retype it as a path or a variable. One button gives each form. It never copies the value.",
    demo: () => (
      <CopyAs
        formats={[
          { label: "Name", text: "STRIPE_SECRET_KEY" },
          { label: "Path", text: "billing/production/STRIPE_SECRET_KEY" },
          { label: "Shell variable", text: '"$STRIPE_SECRET_KEY"' },
          { label: "Node.js", text: "process.env.STRIPE_SECRET_KEY" },
        ]}
      />
    ),
  },
];
