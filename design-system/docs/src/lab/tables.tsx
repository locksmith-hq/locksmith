// Lab: tables and lists. Finding rows, changing them in place, and knowing how far a bulk action got.
import { useEffect, useId, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  Pencil,
  RefreshCw,
  RotateCw,
  Search,
  WifiOff,
  X,
} from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Progress } from "@locksmith-hq/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { mono, plate, plural, press, quiet, ring, ringIn, small } from "./parts";
import type { Candidate } from "./parts";

/* ---------- QueryBar ---------- */
export interface QueryBarProps extends Omit<ComponentProps<"div">, "onChange"> {
  /** What can be asked about, and the answers it takes. */
  fields: Record<string, string[]>;
  defaultTokens?: string[];
  onChange?: (tokens: string[], text: string) => void;
}
export function QueryBar({ fields, defaultTokens = [], onChange, className, ...props }: QueryBarProps) {
  const [tokens, setTokens] = useState(defaultTokens);
  const [text, setText] = useState("");
  const [open, setOpen] = useState(false);
  const [at, setAt] = useState(-1);
  const box = useRef<HTMLInputElement>(null);
  const id = useId();
  const [field, answer] = text.includes(":") ? text.split(":", 2) : [text, null];
  const hits =
    answer === null
      ? Object.keys(fields)
          .filter((f) => f.startsWith(field.toLowerCase()))
          .map((f) => `${f}:`)
      : (fields[field] ?? []).filter((v) => v.includes(answer.toLowerCase())).map((v) => `${field}:${v}`);
  const shown = open ? hits.filter((h) => !tokens.includes(h)) : [];
  const save = (next: string[], rest: string) => {
    setTokens(next);
    setText(rest);
    setAt(-1);
    onChange?.(next, rest);
  };
  const take = (hit: string) => {
    if (hit.endsWith(":")) save(tokens, hit);
    else save(tokens.includes(hit) ? tokens : [...tokens, hit], "");
    box.current?.focus();
  };
  return (
    <div
      data-slot="query-bar"
      className={cn("relative", className)}
      onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}
      {...props}
    >
      <div
        className="flex min-h-9 flex-wrap items-center gap-1.5 rounded-lg border border-input bg-(--well) py-1 pr-1 pl-2.5 has-[input:focus-visible]:outline-2 has-[input:focus-visible]:outline-offset-2 has-[input:focus-visible]:outline-brand"
        onMouseDown={(e) => {
          if (e.target !== e.currentTarget) return;
          e.preventDefault();
          box.current?.focus();
        }}
      >
        <Search aria-hidden className="size-4 shrink-0 text-muted-foreground" />
        {tokens.map((t) => {
          const [k, v] = t.split(":");
          return (
            <span key={t} className={cn("inline-flex h-6 items-center rounded-md border bg-card pl-2", mono)}>
              <span className="text-muted-foreground">{k}:</span>
              {v}
              <button
                type="button"
                aria-label={`Remove ${t}`}
                onClick={() => {
                  save(
                    tokens.filter((x) => x !== t),
                    text,
                  );
                  box.current?.focus();
                }}
                className={cn(
                  "ml-1 grid size-6 place-items-center rounded-r-md text-muted-foreground hover:text-foreground",
                  press,
                  ringIn,
                )}
              >
                <X aria-hidden className="size-3" />
              </button>
            </span>
          );
        })}
        <input
          ref={box}
          role="combobox"
          aria-label="Search and filter"
          aria-expanded={shown.length > 0}
          aria-controls={`${id}-list`}
          aria-autocomplete="list"
          aria-activedescendant={at >= 0 && shown[at] ? `${id}-${at}` : undefined}
          value={text}
          placeholder={tokens.length ? "" : "Search, or filter by agent, result or host"}
          onFocus={() => setOpen(true)}
          onChange={(e) => {
            setOpen(true);
            save(tokens, e.target.value);
          }}
          onKeyDown={(e) => {
            if (e.key === "Backspace" && !text && tokens.length) save(tokens.slice(0, -1), tokens[tokens.length - 1]);
            else if (e.key === "Escape" && shown.length) setOpen(false);
            else if (e.key === "ArrowDown" && shown.length) setAt((at + 1) % shown.length);
            else if (e.key === "ArrowUp" && shown.length) setAt(at <= 0 ? shown.length - 1 : at - 1);
            else if (e.key === "Enter" && shown[at]) take(shown[at]);
            else if (e.key === "Enter" && answer && fields[field]?.includes(answer)) take(text);
            else return;
            e.preventDefault();
          }}
          className={cn("h-6 min-w-40 flex-1 bg-transparent outline-none placeholder:text-muted-foreground", small)}
          spellCheck={false}
          autoComplete="off"
        />
        {(tokens.length > 0 || text) && (
          <Button size="xs" variant="ghost" onClick={() => save([], "")}>
            Clear
          </Button>
        )}
      </div>
      <ul
        id={`${id}-list`}
        role="listbox"
        aria-label="Suggestions"
        hidden={!shown.length}
        className="absolute top-full left-0 z-30 mt-1 w-64 rounded-xl border border-input bg-popover p-1 [box-shadow:var(--shadow-md)]"
      >
        {shown.map((h, i) => (
          <li
            key={h}
            id={`${id}-${i}`}
            role="option"
            aria-selected={i === at}
            onMouseDown={(e) => {
              e.preventDefault();
              take(h);
            }}
            className={cn(
              mono,
              "flex h-8 cursor-pointer items-center rounded-md px-2 hover:bg-state-hover",
              i === at && "bg-state-hover",
            )}
          >
            {h}
          </li>
        ))}
      </ul>
    </div>
  );
}

/* ---------- SavedViews ---------- */
interface SavedViewsProps extends ComponentProps<"div"> {
  views: { name: string; count?: number }[];
  /** The filters differ from the open view's. */
  changed?: boolean;
  onOpen?: (name: string) => void;
  onSave?: (name: string) => void;
}
function SavedViews({ views, changed = false, onOpen, onSave, className, ...props }: SavedViewsProps) {
  const [list, setList] = useState(views);
  const [on, setOn] = useState(views[0]?.name);
  const [dirty, setDirty] = useState(changed);
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const id = useId();
  const taken = list.some((v) => v.name.toLowerCase() === name.trim().toLowerCase());
  return (
    <div data-slot="saved-views" className={cn("flex flex-wrap items-center gap-2", className)} {...props}>
      <ToggleGroup
        type="single"
        value={on}
        aria-label="Saved views"
        onValueChange={(v) => {
          if (!v) return;
          setOn(v);
          setDirty(false);
          onOpen?.(v);
        }}
        className="max-w-full flex-wrap"
      >
        {list.map((v) => (
          <ToggleGroupItem key={v.name} value={v.name}>
            {v.name}
            {v.count !== undefined && <span className={cn(mono, "text-muted-foreground")}>{v.count}</span>}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      {dirty && (
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <Button size="sm" variant="outline">
              Save as view
            </Button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-72" aria-label="Save as view">
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                const n = name.trim();
                if (!n || taken) return;
                setList([...list, { name: n }]);
                setOn(n);
                setDirty(false);
                setOpen(false);
                setName("");
                onSave?.(n);
              }}
            >
              <Label htmlFor={id}>View name</Label>
              <Input
                id={id}
                value={name}
                onChange={(e) => setName(e.target.value)}
                aria-invalid={taken}
                aria-describedby={`${id}-n`}
              />
              <p id={`${id}-n`} className={cn(quiet, taken && "text-(--destructive-text)")}>
                {taken ? "A view already has this name." : "Keeps the filters, the columns and the order."}
              </p>
              <Button size="sm" type="submit" disabled={!name.trim() || taken}>
                Save
              </Button>
            </form>
          </PopoverContent>
        </Popover>
      )}
    </div>
  );
}

/* ---------- ColumnPicker ---------- */
interface ColumnPickerProps extends ComponentProps<"div"> {
  columns: { name: string; shown: boolean; fixed?: boolean }[];
  onColumns?: (columns: ColumnPickerProps["columns"]) => void;
}
function ColumnPicker({ columns, onColumns, className, ...props }: ColumnPickerProps) {
  const [list, setList] = useState(columns);
  const [said, setSaid] = useState("");
  const save = (next: typeof list) => {
    setList(next);
    onColumns?.(next);
  };
  const move = (i: number, by: number) => {
    const next = [...list];
    [next[i], next[i + by]] = [next[i + by], next[i]];
    save(next);
    setSaid(`${list[i].name} is now column ${i + by + 1} of ${list.length}`);
  };
  return (
    <div data-slot="column-picker" className={cn("w-72", className)} {...props}>
      <div className="flex min-h-8 items-center justify-between gap-2 pl-1">
        <h3 className={cn("font-semibold", small)}>Columns</h3>
        <Button size="xs" variant="ghost" disabled={list === columns} onClick={() => save(columns)}>
          Reset
        </Button>
      </div>
      <ul className="mt-1">
        {list.map((c, i) => (
          <li key={c.name} className="flex h-9 items-center gap-1 rounded-md pl-1 hover:bg-state-hover">
            <label className={cn("flex h-full min-w-0 flex-1 cursor-pointer items-center gap-2.5", small)}>
              <Checkbox
                checked={c.shown}
                disabled={c.fixed}
                onCheckedChange={(v) => save(list.map((x) => (x === c ? { ...x, shown: v === true } : x)))}
              />
              {c.name}
              {c.fixed && <span className={quiet}>Always shown</span>}
            </label>
            {!c.fixed && (
              <>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`Move ${c.name} up`}
                  disabled={i === 0 || list[i - 1].fixed}
                  onClick={() => move(i, -1)}
                >
                  <ArrowUp aria-hidden />
                </Button>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`Move ${c.name} down`}
                  disabled={i === list.length - 1}
                  onClick={() => move(i, 1)}
                >
                  <ArrowDown aria-hidden />
                </Button>
              </>
            )}
          </li>
        ))}
      </ul>
      <span role="status" className="sr-only">
        {said}
      </span>
    </div>
  );
}

/* ---------- PagerBar ---------- */
export interface PagerBarProps extends ComponentProps<"nav"> {
  total: number;
  /** What a row is, in the plural. */
  noun: string;
  sizes?: number[];
  onPage?: (page: number, size: number) => void;
}
export function PagerBar({ total, noun, sizes = [10, 25, 50], onPage, className, ...props }: PagerBarProps) {
  const [size, setSize] = useState(sizes[0]);
  const [page, setPage] = useState(1);
  const pages = Math.max(1, Math.ceil(total / size));
  const id = useId();
  const go = (p: number, s = size) => {
    setPage(p);
    setSize(s);
    onPage?.(p, s);
  };
  const first = total ? (page - 1) * size + 1 : 0;
  return (
    <nav
      data-slot="pager-bar"
      aria-label={`Pages of ${noun}`}
      className={cn("flex flex-wrap items-center gap-x-5 gap-y-2 border-t px-4 py-2", small, className)}
      {...props}
    >
      <p role="status" className="mr-auto whitespace-nowrap tabular-nums">
        <b className="font-semibold">
          {first} to {Math.min(page * size, total)}
        </b>{" "}
        <span className="text-muted-foreground">
          of {total.toLocaleString("en")} {noun}
        </span>
      </p>
      <div className="flex items-center gap-2 whitespace-nowrap">
        <Label htmlFor={id} className="font-normal text-muted-foreground">
          Rows
        </Label>
        {/* A new size keeps the first row you were looking at on the page. */}
        <Select
          value={String(size)}
          onValueChange={(v) => go(Math.floor(Math.max(first - 1, 0) / Number(v)) + 1, Number(v))}
        >
          <SelectTrigger id={id} size="sm" className="w-18">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {sizes.map((s) => (
              <SelectItem key={s} value={String(s)}>
                {s}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="flex items-center gap-1">
        <Button
          size="icon-sm"
          variant="outline"
          aria-label="Previous page"
          disabled={page === 1}
          onClick={() => go(page - 1)}
        >
          <ChevronLeft aria-hidden />
        </Button>
        <span className="min-w-20 text-center whitespace-nowrap tabular-nums">
          Page {page} of {pages}
        </span>
        <Button
          size="icon-sm"
          variant="outline"
          aria-label="Next page"
          disabled={page === pages}
          onClick={() => go(page + 1)}
        >
          <ChevronRight aria-hidden />
        </Button>
      </div>
    </nav>
  );
}

/* ---------- InlineEdit ---------- */
interface InlineEditProps extends Omit<ComponentProps<"div">, "defaultValue"> {
  label: string;
  defaultValue: string;
  /** Saves the text, or throws an Error whose message says what to change. */
  onSave: (text: string) => Promise<void>;
}
function InlineEdit({ label, defaultValue, onSave, className, ...props }: InlineEditProps) {
  const [value, setValue] = useState(defaultValue);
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
      setValue(next);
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
            close();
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

/* ---------- BulkProgress ---------- */
export interface BulkProgressProps extends ComponentProps<"section"> {
  /** What is done to each: "Rotating" and "rotated". */
  doing: string;
  done: string;
  items: string[];
  /** Does one; throws an Error whose message says why it could not. */
  run: (item: string) => Promise<void>;
}
export function BulkProgress({ doing, done, items, run, className, ...props }: BulkProgressProps) {
  const [ok, setOk] = useState<string[]>([]);
  const [failed, setFailed] = useState<{ item: string; why: string }[]>([]);
  const [queue, setQueue] = useState<string[]>([]);
  const stop = useRef(false);
  useEffect(() => () => void (stop.current = true), []);
  const start = async (list: string[]) => {
    stop.current = false;
    setFailed([]);
    setQueue(list);
    for (const item of list) {
      if (stop.current) break;
      try {
        await run(item);
        setOk((o) => [...o, item]);
      } catch (e) {
        setFailed((f) => [...f, { item, why: e instanceof Error ? e.message : "It did not work." }]);
      }
      setQueue((q) => q.slice(1));
    }
    setQueue([]);
  };
  const busy = queue.length > 0;
  const left = items.filter((i) => !ok.includes(i));
  const title = busy
    ? `${doing} ${queue[0]}`
    : failed.length
      ? `${ok.length} ${done}, ${failed.length} failed`
      : ok.length === items.length
        ? `All ${items.length} ${done}`
        : ok.length
          ? `Stopped. ${ok.length} ${done}, ${left.length} left as they were`
          : `${plural(items.length, "secret")} selected`;
  return (
    <section
      data-slot="bulk-progress"
      aria-label={`${doing} ${items.length}`}
      className={cn(plate, "p-4", className)}
      {...props}
    >
      <div className="flex min-h-8 flex-wrap items-center justify-between gap-3">
        <p role="status" className={cn("min-w-0 font-medium [overflow-wrap:anywhere]", small)}>
          {title}
        </p>
        {busy ? (
          <Button size="sm" variant="outline" onClick={() => (stop.current = true)}>
            Stop after this one
          </Button>
        ) : (
          left.length > 0 && (
            <Button size="sm" variant={failed.length ? "outline" : "default"} onClick={() => void start(left)}>
              <RotateCw aria-hidden />
              {failed.length
                ? `Retry ${left.length}`
                : ok.length
                  ? `Continue with ${left.length}`
                  : `Rotate ${items.length}`}
            </Button>
          )
        )}
      </div>
      <Progress
        value={((ok.length + failed.length) / items.length) * 100}
        data-size="sm"
        aria-label={`${ok.length + failed.length} of ${items.length} finished`}
        className="mt-3"
      />
      {failed.length > 0 && (
        <ul className="mt-3 divide-y border-t">
          {failed.map((f) => (
            <li key={f.item} className={cn("flex items-start gap-2 py-2", small)}>
              <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-(--destructive-text)" />
              <span>
                <code className={cn(mono, "font-medium")}>{f.item}</code>
                <span className="block text-muted-foreground">{f.why}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* ---------- OutcomeBar ---------- */
interface OutcomeBarProps extends Omit<ComponentProps<"div">, "onSelect"> {
  label: string;
  parts: { name: string; count: number; tone: "good" | "wait" | "bad" | "off" }[];
  /** The one the list is filtered to, or null for all of them. */
  onSelect?: (name: string | null) => void;
}
const TONE = { good: "bg-brand", wait: "bg-warning", bad: "bg-destructive", off: "bg-(--control-border)" };
function OutcomeBar({ label, parts, onSelect, className, ...props }: OutcomeBarProps) {
  const [on, setOn] = useState<string | null>(null);
  const total = parts.reduce((t, p) => t + p.count, 0);
  const pick = (n: string) => {
    const next = on === n ? null : n;
    setOn(next);
    onSelect?.(next);
  };
  return (
    <div data-slot="outcome-bar" role="group" aria-label={label} className={className} {...props}>
      <div aria-hidden className="flex h-3 gap-0.5 overflow-hidden rounded-sm">
        {parts
          .filter((p) => p.count)
          .map((p) => (
            <i
              key={p.name}
              className={cn(
                "block min-w-1 transition-opacity duration-150",
                TONE[p.tone],
                on && on !== p.name && "opacity-25",
              )}
              style={{ flexGrow: p.count, flexBasis: 0 }}
            />
          ))}
      </div>
      <div className="mt-2 -ml-2 flex flex-wrap gap-1">
        {parts.map((p) => (
          <button
            key={p.name}
            type="button"
            aria-pressed={on === p.name}
            disabled={!p.count}
            onClick={() => pick(p.name)}
            className={cn(
              "inline-flex h-8 items-center gap-2 rounded-md px-2 disabled:pointer-events-none disabled:text-muted-foreground",
              small,
              press,
              ring,
              on === p.name && "bg-state-active font-medium",
            )}
          >
            <i aria-hidden className={cn("size-2 rounded-xs", TONE[p.tone])} />
            {p.name}
            <span className={cn(mono, "text-muted-foreground")}>
              {p.count.toLocaleString("en")}
              <span className="sr-only"> of {total}</span>
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}

/* ---------- Freshness ---------- */
interface FreshnessProps extends ComponentProps<"div"> {
  state: "live" | "stale" | "offline";
  /** When the data on screen was read: "2:58 PM". */
  at: string;
  onRefresh: () => Promise<void>;
}
function Freshness({ state, at, onRefresh, className, ...props }: FreshnessProps) {
  const [busy, setBusy] = useState(false);
  return (
    <div data-slot="freshness" className={cn("inline-flex min-h-8 items-center gap-2", small, className)} {...props}>
      {state === "offline" ? (
        <WifiOff aria-hidden className="size-4 text-(--destructive-text)" />
      ) : (
        <i aria-hidden className={cn("size-2 rounded-full", state === "live" ? "bg-(--live-text)" : "bg-warning")} />
      )}
      <span role="status" className={state === "live" ? "text-muted-foreground" : ""}>
        {busy
          ? "Refreshing"
          : state === "live"
            ? "Up to date"
            : state === "stale"
              ? `Showing ${at}`
              : `No connection. Showing ${at}`}
      </span>
      {state !== "live" && (
        <Button
          size="xs"
          variant="ghost"
          disabled={busy}
          onClick={() => {
            setBusy(true);
            void onRefresh().finally(() => setBusy(false));
          }}
        >
          <RefreshCw aria-hidden className={cn(busy && "motion-safe:animate-spin")} />
          {state === "offline" ? "Try again" : "Refresh"}
        </Button>
      )}
    </div>
  );
}

/* ---------- demos ---------- */
const wait = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));
function FreshDemo() {
  const [state, setState] = useState<FreshnessProps["state"]>("stale");
  return (
    <div className="flex flex-col items-start gap-3">
      <Freshness state={state} at="2:58 PM" onRefresh={() => wait(900).then(() => setState("live"))} />
      <ToggleGroup
        type="single"
        value={state}
        onValueChange={(v) => v && setState(v as FreshnessProps["state"])}
        aria-label="State to show"
      >
        <ToggleGroupItem value="live">Live</ToggleGroupItem>
        <ToggleGroupItem value="stale">Stale</ToggleGroupItem>
        <ToggleGroupItem value="offline">Offline</ToggleGroupItem>
      </ToggleGroup>
    </div>
  );
}
function BulkDemo() {
  // The first try is refused; a retry goes through.
  const tried = useRef(false);
  return (
    <BulkProgress
      doing="Rotating"
      done="rotated"
      items={["DATABASE_URL", "STRIPE_SECRET_KEY", "OPENAI_API_KEY", "SENTRY_AUTH_TOKEN", "TAX_API_KEY"]}
      run={async (item) => {
        await wait(650);
        if (item === "STRIPE_SECRET_KEY" && !tried.current) {
          tried.current = true;
          throw new Error("Stripe did not answer in 10 seconds. The old value still works.");
        }
      }}
    />
  );
}

export const TABLES: Candidate[] = [
  {
    id: "query-bar",
    name: "QueryBar",
    where: "Activity, Sessions, Secrets",
    why: "Three dropdowns take six clicks to say one thing. Type agent:claude-laptop result:refused, with suggestions as you go. Backspace opens the last filter again.",
    demo: () => (
      <QueryBar
        defaultTokens={["agent:claude-laptop", "result:refused"]}
        fields={{
          agent: ["claude-laptop", "codex-billing", "ci-deploy"],
          result: ["allowed", "refused", "waiting"],
          host: ["api.github.com", "api.stripe.com", "api.openai.com"],
          environment: ["production", "staging", "development"],
        }}
      />
    ),
  },
  {
    id: "saved-views",
    name: "SavedViews",
    where: "Above any long table",
    why: "The same filters are set again every morning. Keep them as a named view with its count, and be offered a save only when you changed something.",
    demo: () => (
      <SavedViews
        changed
        views={[
          { name: "Everything", count: 214 },
          { name: "Refused today", count: 12 },
          { name: "Production", count: 58 },
        ]}
      />
    ),
  },
  {
    id: "column-picker",
    name: "ColumnPicker",
    where: "Secrets, Agents and Certificates",
    why: "People read a table for different reasons. Hide the ones you never read and put the rest in your order, by mouse or keyboard, without dragging.",
    demo: () => (
      <div className={cn(plate, "w-fit p-3")}>
        <ColumnPicker
          columns={[
            { name: "Name", shown: true, fixed: true },
            { name: "Environment", shown: true },
            { name: "Last used", shown: true },
            { name: "Rotation", shown: true },
            { name: "Created by", shown: false },
          ]}
        />
      </div>
    ),
  },
  {
    id: "pager-bar",
    name: "PagerBar",
    where: "Secrets and every paged table",
    why: "The footer on Secrets stacks into three lines. This stays on one, says which rows you see, and keeps your place when you change the page size.",
    replaces: "The Secrets table footer",
    demo: () => (
      <div className={cn(plate, "overflow-hidden")}>
        <p className={cn("px-4 py-6 text-center text-muted-foreground", small)}>The table’s rows</p>
        <PagerBar total={134} noun="secrets" />
      </div>
    ),
  },
  {
    id: "inline-edit",
    name: "InlineEdit",
    where: "Agent, project and secret descriptions",
    why: "Fixing one word should not need a whole form. Edit it where it stands: Enter saves, Escape puts it back, and a refusal is explained under the field.",
    demo: () => (
      <dl className={cn("grid max-w-lg grid-cols-[110px_minmax(0,1fr)] items-start gap-x-4", small)}>
        <dt className="pt-2 text-muted-foreground">Name</dt>
        <dd>
          <InlineEdit
            label="Name"
            defaultValue="claude-laptop"
            onSave={async (t) => {
              await wait(500);
              if (!t) throw new Error("An agent needs a name.");
              if (t === "ci-deploy") throw new Error("Another agent is called ci-deploy.");
            }}
          />
        </dd>
        <dt className="pt-2 text-muted-foreground">Description</dt>
        <dd>
          <InlineEdit label="Description" defaultValue="" onSave={() => wait(500)} />
        </dd>
      </dl>
    ),
  },
  {
    id: "bulk-progress",
    name: "BulkProgress",
    where: "Secrets, after a bulk action",
    why: "When two of five fail, one message at the end is not enough. This shows which one it is on, lists each failure with its reason, and retries only those.",
    demo: () => <BulkDemo />,
  },
  {
    id: "outcome-bar",
    name: "OutcomeBar",
    where: "Activity, Session page, Agents",
    why: "How much was refused is only visible by scrolling. One bar shows the split, and pressing a part filters the list to it.",
    demo: () => (
      <OutcomeBar
        label="Calls by result"
        parts={[
          { name: "Allowed", count: 1284, tone: "good" },
          { name: "Waited for approval", count: 96, tone: "wait" },
          { name: "Refused", count: 41, tone: "bad" },
          { name: "Timed out", count: 0, tone: "off" },
        ]}
      />
    ),
  },
  {
    id: "freshness",
    name: "Freshness",
    where: "Page headers with live data",
    why: "You cannot tell a quiet page from a stuck one. This says if the data is current, how old it is when it is not, and offers the one fix.",
    replaces: "LiveNotice",
    demo: () => <FreshDemo />,
  },
];
