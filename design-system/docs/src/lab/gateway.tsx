// Lab: agent gateway. Who may use what, why a call was allowed, and stopping it.
import { useId, useMemo, useState } from "react";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";
import {
  ArrowRight,
  Ban,
  Check,
  ChevronDown,
  CircleCheck,
  CircleMinus,
  CirclePause,
  CircleX,
  EyeOff,
  Hand,
  KeyRound,
  Pause,
  Play,
  Plus,
  X,
} from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Link } from "@locksmith-hq/ui/link";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { Pill } from "@locksmith-hq/ui/pill";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Skeleton } from "@locksmith-hq/ui/skeleton";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { gridMove, mono, plate, plural, press, quiet, ring, small } from "./parts";
import type { Candidate } from "./parts";

/* ---------- AccessMatrix ---------- */
export interface MatrixAgent {
  id: string;
  logo?: string;
  identity?: boolean;
}
export interface AccessMatrixProps extends Omit<ComponentProps<"div">, "onChange"> {
  agents: MatrixAgent[];
  secrets: { name: string; scope: string; production?: boolean }[];
  /** The grants there are, as "agent/secret/scope". */
  granted: string[];
  /** Called with what to give and what to end, once the user applies. */
  onApply?: (change: { give: string[]; end: string[] }) => void;
}
export function AccessMatrix({ agents, secrets, granted, onApply, className, ...props }: AccessMatrixProps) {
  const [saved, setSaved] = useState(granted);
  const [on, setOn] = useState(granted);
  const [stop, setStop] = useState<[number, number]>([0, 0]);
  const give = on.filter((k) => !saved.includes(k));
  const end = saved.filter((k) => !on.includes(k));
  const changed = give.length + end.length;
  return (
    <div data-slot="access-matrix" className={cn(plate, "overflow-hidden", className)} {...props}>
      <div className="overflow-x-auto">
        <table
          role="grid"
          aria-label="Which agent may use which secret"
          className={cn("w-full border-collapse", small)}
          onKeyDown={(e) => {
            const to = gridMove(e, secrets.length, agents.length);
            if (to) setStop(to);
          }}
        >
          <thead>
            <tr className="border-b border-input">
              <th scope="col" className={cn("px-4 py-2.5 text-left font-semibold", quiet)}>
                Secret
              </th>
              {agents.map((a) => (
                <th key={a.id} scope="col" className="min-w-24 px-2 py-2.5 text-center font-medium">
                  <span className="flex flex-col items-center gap-1.5">
                    <AgentLogo logo={a.logo} type={a.identity ? "agent_identity" : "person"} size={24} />
                    <span className="text-xs whitespace-nowrap">{a.id}</span>
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {secrets.map((s, r) => (
              <tr key={s.name + s.scope} className="border-b last:border-0">
                <th scope="row" className="px-4 py-2 text-left font-normal">
                  <span className={cn(mono, "block font-medium")}>{s.name}</span>
                  <span className={cn("text-xs", s.production ? "text-(--warning-text)" : "text-muted-foreground")}>
                    {s.scope}
                  </span>
                </th>
                {agents.map((a, c) => {
                  const key = `${a.id}/${s.name}/${s.scope}`;
                  const has = on.includes(key);
                  const dirty = has !== saved.includes(key);
                  return (
                    <td key={a.id} className="p-1 text-center">
                      <button
                        type="button"
                        data-cell={`${r},${c}`}
                        tabIndex={stop[0] === r && stop[1] === c ? 0 : -1}
                        aria-pressed={has}
                        aria-label={`${a.id} may use ${s.name} in ${s.scope}${dirty ? ", not applied yet" : ""}`}
                        onFocus={() => setStop([r, c])}
                        onClick={() => setOn((v) => (has ? v.filter((k) => k !== key) : [...v, key]))}
                        className={cn(
                          "group/cell relative inline-grid h-9 w-full min-w-11 cursor-pointer place-items-center rounded-md border transition-colors duration-120",
                          has
                            ? "border-transparent bg-(--brand-weak) text-(--scope-text)"
                            : "border-transparent hover:bg-state-hover",
                          dirty && "border-dashed border-(--control-border)",
                          dirty && !has && "text-(--destructive-text)",
                          ring,
                        )}
                      >
                        {has ? (
                          <Check aria-hidden className="size-4" />
                        ) : dirty ? (
                          <X aria-hidden className="size-4" />
                        ) : (
                          <Plus
                            aria-hidden
                            className="size-3.5 text-muted-foreground opacity-35 group-hover/cell:opacity-100"
                          />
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
      <div className="flex min-h-13 flex-wrap items-center gap-2 border-t bg-secondary px-4 py-2">
        <p role="status" className={cn("mr-auto", small, !changed && "text-muted-foreground")}>
          {changed
            ? [give.length && plural(give.length, "grant") + " to give", end.length && `${end.length} to end`]
                .filter(Boolean)
                .join(", ")
            : `${plural(saved.length, "grant")}. Pick a cell to give or end access.`}
        </p>
        {changed > 0 && (
          <>
            <Button size="sm" variant="ghost" onClick={() => setOn(saved)}>
              Discard
            </Button>
            <Button
              size="sm"
              onClick={() => {
                onApply?.({ give, end });
                setSaved(on);
              }}
            >
              Apply changes
            </Button>
          </>
        )}
      </div>
    </div>
  );
}

/* ---------- ExpiryCell ---------- */
const HOUR = 3_600_000;
export function until(at: number, now: number): string {
  const m = Math.max(0, Math.round((at - now) / 60_000));
  if (m < 60) return `${m}m`;
  if (m < 48 * 60) return `${Math.floor(m / 60)}h${m % 60 && m < 600 ? ` ${m % 60}m` : ""}`;
  return `${Math.floor(m / 1440)}d`;
}
export interface ExpiryCellProps extends Omit<ComponentProps<"button">, "onChange"> {
  /** What ends, for the panel's first line: "codex-billing on STRIPE_SECRET_KEY". */
  subject: string;
  /** When it ends in milliseconds, or null for no expiry. */
  expiresAt: number | null;
  onChange: (expiresAt: number | null) => void;
  now?: number;
}
export function ExpiryCell({ subject, expiresAt, onChange, now = Date.now(), className, ...props }: ExpiryCellProps) {
  const [open, setOpen] = useState(false);
  const over = expiresAt !== null && expiresAt <= now;
  const soon = expiresAt !== null && !over && expiresAt - now < 24 * HOUR;
  const text = expiresAt === null ? "No expiry" : over ? "Ended" : `in ${until(expiresAt, now)}`;
  const set = (v: number | null) => {
    onChange(v);
    setOpen(false);
  };
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          data-slot="expiry-cell"
          aria-label={`${text}. Change when ${subject} ends`}
          className={cn(
            "-mx-2 inline-flex h-7 items-center gap-1 rounded-md px-2 tabular-nums",
            small,
            press,
            ring,
            soon || expiresAt === null ? "text-(--warning-text)" : over && "text-muted-foreground",
            className,
          )}
          {...props}
        >
          {text}
          <ChevronDown aria-hidden className="size-3 opacity-70" />
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-64 gap-3 p-3" aria-label={`When ${subject} ends`}>
        <p className={small}>
          <b className="block font-semibold">{over ? "Give it again for" : "Ends this long from now"}</b>
          <span className="text-muted-foreground">{subject}</span>
        </p>
        <div className="grid grid-cols-4 gap-1.5">
          {(
            [
              ["1h", 1],
              ["8h", 8],
              ["1d", 24],
              ["7d", 168],
            ] as const
          ).map(([label, h]) => (
            <Button key={label} size="xs" variant="outline" onClick={() => set(now + h * HOUR)}>
              {label}
            </Button>
          ))}
        </div>
        {!over && (
          <Button size="sm" variant="destructive" onClick={() => set(now)}>
            End now
          </Button>
        )}
      </PopoverContent>
    </Popover>
  );
}

/* ---------- AccessRequest ---------- */
export interface AccessRequestProps extends ComponentProps<"section"> {
  agent: string;
  logo?: string;
  person?: string;
  secret: string;
  scope: string;
  call: string;
  /** The agent's own words. Shown as a quote, since nothing checks them. */
  reason?: string;
}
export function AccessRequest(p: AccessRequestProps) {
  const { agent, logo, person, secret, scope, call, reason, className, ...props } = p;
  const [state, setState] = useState<"asked" | "allowed" | "denied">("asked");
  const [length, setLength] = useState("once");
  const lengths: Record<string, string> = { once: "This call only", "1": "For 1 hour", "8": "For 8 hours" };
  const id = useId();
  return (
    <section
      data-slot="access-request"
      aria-labelledby={id}
      className={cn(plate, "max-w-lg overflow-hidden", className)}
      {...props}
    >
      <div className="flex gap-3 p-4">
        <AgentLogo logo={logo} size={32} />
        <div className="min-w-0 flex-1">
          <h3 id={id} className="text-sm leading-5 font-semibold">
            {agent} asks to use <span className="font-mono text-[13px] [overflow-wrap:anywhere]">{secret}</span>
          </h3>
          <p className={cn("text-muted-foreground", small)}>
            {person ? `${person}, ` : ""}
            {scope}
          </p>
          <p className={cn(mono, "mt-3 rounded-lg border bg-(--well) px-2.5 py-1.5 [overflow-wrap:anywhere]")}>
            {call}
          </p>
          {reason && (
            <blockquote className={cn("mt-3 text-muted-foreground", small)}>
              <span className="text-foreground">“{reason}”</span> The agent wrote this. It is not verified.
            </blockquote>
          )}
        </div>
      </div>
      <div className="flex min-h-14 flex-wrap items-center gap-2 border-t bg-secondary px-4 py-2" aria-live="polite">
        {state === "asked" ? (
          <>
            <Select value={length} onValueChange={setLength}>
              <SelectTrigger size="sm" aria-label="How long to allow it" className="mr-auto">
                <SelectValue />
              </SelectTrigger>
              <SelectContent position="popper">
                {Object.entries(lengths).map(([v, l]) => (
                  <SelectItem key={v} value={v}>
                    {l}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button size="sm" variant="destructive" onClick={() => setState("denied")}>
              Deny
            </Button>
            <Button size="sm" onClick={() => setState("allowed")}>
              Allow
            </Button>
          </>
        ) : (
          <>
            <p className={cn("mr-auto inline-flex items-center gap-2 font-medium", small)}>
              {state === "allowed" ? (
                <CircleCheck aria-hidden className="size-4 text-(--live-text)" />
              ) : (
                <CircleX aria-hidden className="size-4 text-(--destructive-text)" />
              )}
              {state === "allowed" ? `Allowed. ${lengths[length]}.` : "Denied. The agent was told no."}
            </p>
            <Button size="sm" variant="ghost" onClick={() => setState("asked")}>
              Change
            </Button>
          </>
        )}
      </div>
    </section>
  );
}

/* ---------- DurationField ---------- */
/** "90m", "2h", "3d", "1d 12h" in minutes, or null when it is not a length of time. */
export function minutesOf(text: string): number | null {
  const t = text.trim().toLowerCase();
  if (!/^(\d+\s*[mhdw]\s*)+$/.test(t)) return null;
  const unit = { m: 1, h: 60, d: 1440, w: 10_080 } as Record<string, number>;
  return [...t.matchAll(/(\d+)\s*([mhdw])/g)].reduce((sum, [, n, u]) => sum + Number(n) * unit[u], 0);
}
export interface DurationFieldProps extends Omit<ComponentProps<"div">, "onChange" | "defaultValue"> {
  label: string;
  defaultValue?: string;
  /** The longest the policy allows, written the same way: "7d". */
  max?: string;
  presets?: string[];
  now?: number;
  onChange?: (minutes: number | null) => void;
}
export function DurationField(p: DurationFieldProps) {
  const {
    label,
    defaultValue = "8h",
    max,
    presets = ["1h", "8h", "1d", "7d"],
    now = Date.now(),
    onChange,
    ...props
  } = p;
  const [text, setText] = useState(defaultValue);
  const id = useId();
  const m = minutesOf(text);
  const top = max ? minutesOf(max) : null;
  const error =
    m === null || m === 0
      ? "Write a number and a unit, such as 90m, 8h or 3d."
      : top !== null && m > top
        ? `The workspace policy allows ${max} at most.`
        : "";
  const set = (t: string) => {
    setText(t);
    onChange?.(minutesOf(t));
  };
  return (
    <div data-slot="duration-field" {...props}>
      <Field>
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id={id}
            value={text}
            onChange={(e) => set(e.target.value)}
            aria-invalid={!!error}
            aria-describedby={`${id}-note`}
            className="w-28 font-mono"
            spellCheck={false}
            autoComplete="off"
          />
          <ToggleGroup
            type="single"
            value={text}
            onValueChange={(v) => v && set(v)}
            aria-label={`${label}, common choices`}
          >
            {presets.map((x) => (
              <ToggleGroupItem key={x} value={x} disabled={top !== null && (minutesOf(x) ?? 0) > top}>
                {x}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
        </div>
        {error ? (
          <FieldError id={`${id}-note`}>{error}</FieldError>
        ) : (
          <FieldDescription id={`${id}-note`}>
            Ends{" "}
            {new Date(now + m! * 60_000).toLocaleString("en", {
              weekday: "short",
              month: "short",
              day: "numeric",
              hour: "numeric",
              minute: "2-digit",
            })}
            , your time.
          </FieldDescription>
        )}
      </Field>
    </div>
  );
}

/* ---------- DecisionTrace ---------- */
export interface TraceStep {
  check: string;
  found: string;
  result: "pass" | "stop" | "skipped";
  href?: string;
}
export interface DecisionTraceProps extends ComponentProps<"section"> {
  call: string;
  steps: TraceStep[];
}
export function DecisionTrace({ call, steps, className, ...props }: DecisionTraceProps) {
  const stopped = steps.find((s) => s.result === "stop");
  const Icon = { pass: CircleCheck, stop: CircleX, skipped: CircleMinus };
  return (
    <section
      data-slot="decision-trace"
      aria-label={`Why this call was ${stopped ? "refused" : "allowed"}`}
      className={cn(plate, className)}
      {...props}
    >
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b px-4 py-3">
        <Pill tone={stopped ? "danger" : undefined}>{stopped ? "Refused" : "Allowed"}</Pill>
        <code className={cn(mono, "[overflow-wrap:anywhere]")}>{call}</code>
      </header>
      <ol className="px-4 py-1.5">
        {steps.map((s) => {
          const I = Icon[s.result];
          return (
            <li
              key={s.check}
              className={cn(
                "grid grid-cols-[16px_minmax(0,1fr)] gap-x-3 border-b py-2 last:border-0 sm:grid-cols-[16px_140px_minmax(0,1fr)_auto]",
                small,
                s.result === "skipped" && "text-muted-foreground",
              )}
            >
              <I
                aria-hidden
                className={cn(
                  "mt-px size-4",
                  s.result === "pass" && "text-(--live-text)",
                  s.result === "stop" && "text-(--destructive-text)",
                )}
              />
              <span className="font-medium">
                {s.check}
                <span className="sr-only">
                  {s.result === "pass" ? ", passed" : s.result === "stop" ? ", refused here" : ", not checked"}
                </span>
              </span>
              <span className={cn("max-sm:col-start-2", s.result === "stop" && "text-(--destructive-text)")}>
                {s.found}
              </span>
              {s.href && (
                <Link href={s.href} className="w-fit max-sm:col-start-2">
                  Open rule
                </Link>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/* ---------- CallInspector ---------- */
export interface CallHeader {
  name: string;
  value: string;
  /** Who put it there: the agent, or Locksmith adding or removing it on the way. */
  by?: "added" | "removed";
}
export interface CallInspectorProps extends ComponentProps<"section"> {
  method: string;
  url: string;
  status: number;
  ms: number;
  request: CallHeader[];
  response: CallHeader[];
}
export function CallInspector(p: CallInspectorProps) {
  const { method, url, status, ms, request, response, className, ...props } = p;
  const [side, setSide] = useState("request");
  const rows = side === "request" ? request : response;
  const mark = {
    added: { Icon: KeyRound, text: "Added by Locksmith", cls: "text-(--scope-text) bg-(--brand-weak)" },
    removed: { Icon: EyeOff, text: "Hidden from the agent", cls: "text-(--warning-text) bg-(--warning-chip)" },
  };
  return (
    <section
      data-slot="call-inspector"
      aria-label={`${method} ${url}`}
      className={cn(plate, "overflow-hidden", className)}
      {...props}
    >
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b px-4 py-3">
        <code className={cn(mono, "mr-auto [overflow-wrap:anywhere]")}>
          <b className="font-medium text-(--brand-text)">{method}</b> {url}
        </code>
        <span className={cn(mono, "text-muted-foreground")}>{ms} ms</span>
        <Pill tone={status >= 500 ? "danger" : status >= 400 ? "warning" : undefined}>{status}</Pill>
      </header>
      <div className="px-4 pt-3">
        <ToggleGroup type="single" value={side} onValueChange={(v) => v && setSide(v)} aria-label="Side of the call">
          <ToggleGroupItem value="request">Request</ToggleGroupItem>
          <ToggleGroupItem value="response">Response</ToggleGroupItem>
        </ToggleGroup>
      </div>
      <dl className="px-4 py-2">
        {rows.map((h) => {
          const m = h.by && mark[h.by];
          return (
            <div
              key={h.name}
              className="grid gap-x-4 gap-y-0.5 border-b py-2 last:border-0 sm:grid-cols-[160px_minmax(0,1fr)_auto]"
            >
              <dt className={cn(mono, "leading-5 text-muted-foreground")}>{h.name}</dt>
              <dd className={cn(mono, "leading-5 [overflow-wrap:anywhere]")}>{h.value}</dd>
              {m && (
                <dd
                  className={cn(
                    "inline-flex h-5 w-fit items-center gap-1.5 rounded-sm px-1.5 text-xs font-medium",
                    m.cls,
                  )}
                >
                  <m.Icon aria-hidden className="size-3" />
                  {m.text}
                </dd>
              )}
            </div>
          );
        })}
      </dl>
    </section>
  );
}

/* ---------- SessionTrack ---------- */
export interface TrackCall {
  /** Seconds since the session started. */
  at: number;
  what: string;
  secret?: string;
  outcome: "ok" | "refused" | "failed";
}
export interface SessionTrackProps extends ComponentProps<"section"> {
  calls: TrackCall[];
  /** The session's length in seconds. */
  length: number;
}
const clock = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
export function SessionTrack({ calls, length, className, ...props }: SessionTrackProps) {
  const [i, setI] = useState(
    calls.findIndex((c) => c.outcome !== "ok") === -1 ? 0 : calls.findIndex((c) => c.outcome !== "ok"),
  );
  const now = calls[i];
  const tone = { ok: "bg-brand", refused: "bg-destructive", failed: "bg-warning" };
  const word = { ok: "Completed", refused: "Refused", failed: "Failed upstream" };
  return (
    <section
      data-slot="session-track"
      aria-label="Calls in this session"
      className={cn(plate, "p-4", className)}
      {...props}
    >
      <div className="relative h-12 rounded-lg border border-input bg-(--well) [box-shadow:var(--shadow-inset)] has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-brand">
        <div aria-hidden className="absolute inset-x-3 inset-y-0">
          {calls.map((c, n) => (
            <i
              key={n}
              className={cn(
                "absolute bottom-0 w-[3px] -translate-x-1/2 rounded-t-[1px] transition-[height,opacity] duration-120",
                tone[c.outcome],
                c.outcome === "ok" ? "h-4" : "h-7",
                n === i ? "h-full w-[3px] opacity-100" : "opacity-65",
              )}
              style={{ left: `${(c.at / length) * 100}%` }}
            />
          ))}
        </div>
        <input
          type="range"
          min={0}
          max={calls.length - 1}
          value={i}
          onChange={(e) => setI(Number(e.target.value))}
          onPointerDown={(e) => {
            // The nearest call in time, not the nearest step: the marks are not evenly spaced.
            const box = e.currentTarget.getBoundingClientRect();
            const t = ((e.clientX - box.left - 12) / (box.width - 24)) * length;
            e.preventDefault();
            e.currentTarget.focus();
            setI(calls.reduce((best, c, n) => (Math.abs(c.at - t) < Math.abs(calls[best].at - t) ? n : best), 0));
          }}
          aria-label="Call"
          aria-valuetext={`${i + 1} of ${calls.length}, ${clock(now.at)}, ${now.what}, ${word[now.outcome]}`}
          className="absolute inset-0 size-full cursor-pointer opacity-0"
        />
      </div>
      <div className={cn("mt-1 flex justify-between", mono, "text-muted-foreground")} aria-hidden>
        <span>0:00</span>
        <span>{clock(length)}</span>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className={cn(mono, "text-muted-foreground")}>{clock(now.at)}</span>
        <span className="text-sm font-medium [overflow-wrap:anywhere]">{now.what}</span>
        {now.secret && <span className={cn(mono, "text-muted-foreground")}>{now.secret}</span>}
        <span className="ml-auto">
          <Pill tone={now.outcome === "ok" ? undefined : now.outcome === "refused" ? "danger" : "warning"}>
            {word[now.outcome]}
          </Pill>
        </span>
      </div>
    </section>
  );
}

/* ---------- ToolPolicy ---------- */
export type Rule = "allow" | "ask" | "deny";
export interface ToolPolicyProps extends Omit<ComponentProps<"div">, "onChange"> {
  groups: { name: string; note: string; tools: { name: string; rule: Rule }[] }[];
  onChange?: (tool: string, rule: Rule) => void;
}
const RULES: [Rule, string, typeof Check][] = [
  ["allow", "Allow", Check],
  ["ask", "Ask", Hand],
  ["deny", "Deny", Ban],
];
function RulePick({ value, label, onPick }: { value: Rule | ""; label: string; onPick: (r: Rule) => void }) {
  return (
    <ToggleGroup type="single" value={value} onValueChange={(v) => v && onPick(v as Rule)} aria-label={label}>
      {RULES.map(([r, text, Icon]) => (
        <ToggleGroupItem
          key={r}
          value={r}
          className={cn(
            "gap-1.5 px-2.5",
            r === "allow" && "data-[state=on]:text-(--live-text)",
            r === "ask" && "data-[state=on]:text-(--warning-text)",
            r === "deny" && "data-[state=on]:text-(--destructive-text)",
          )}
        >
          <Icon aria-hidden className="size-3.5" />
          {text}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}
export function ToolPolicy({ groups, onChange, className, ...props }: ToolPolicyProps) {
  const [rules, setRules] = useState<Record<string, Rule>>(() =>
    Object.fromEntries(groups.flatMap((g) => g.tools.map((t) => [t.name, t.rule]))),
  );
  const set = (names: string[], rule: Rule) => {
    setRules((r) => ({ ...r, ...Object.fromEntries(names.map((n) => [n, rule])) }));
    names.forEach((n) => onChange?.(n, rule));
  };
  return (
    <div data-slot="tool-policy" className={cn(plate, "divide-y", className)} {...props}>
      {groups.map((g) => {
        const names = g.tools.map((t) => t.name);
        const shared = names.every((n) => rules[n] === rules[names[0]]) ? rules[names[0]] : "";
        return (
          <section key={g.name} aria-label={g.name} className="px-4 py-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <div className="mr-auto">
                <h3 className="text-sm font-semibold">{g.name}</h3>
                <p className={quiet}>{shared ? g.note : "Mixed: each tool has its own rule"}</p>
              </div>
              <RulePick value={shared} label={`Every tool in ${g.name}`} onPick={(r) => set(names, r)} />
            </div>
            <ul className="mt-2 ml-1 border-l pl-4">
              {names.map((n) => (
                <li key={n} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-1.5">
                  <code className={mono}>{n}</code>
                  <RulePick value={rules[n]} label={n} onPick={(r) => set([n], r)} />
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

/* ---------- ImpactList ---------- */
export interface ImpactListProps extends ComponentProps<"section"> {
  /** The step about to be taken: "Revoking STRIPE_SECRET_KEY". */
  action: string;
  /** What it reaches, or null while that is being read. */
  effects: { kind: string; stops: boolean; items: string[] }[] | null;
}
export function ImpactList({ action, effects, className, ...props }: ImpactListProps) {
  const stops = (effects ?? []).filter((e) => e.stops).reduce((n, e) => n + e.items.length, 0);
  return (
    <section
      data-slot="impact-list"
      aria-label={`What ${action} affects`}
      aria-busy={effects === null}
      className={cn("rounded-xl border bg-(--well)", stops > 0 && "border-(--destructive-border)", className)}
      {...props}
    >
      <p role="status" className={cn("px-4 pt-3 pb-2 text-sm font-semibold", stops > 0 && "text-(--destructive-text)")}>
        {effects === null
          ? "Reading what depends on this"
          : stops
            ? `${action} stops ${plural(stops, "thing")} at once`
            : `${action} stops nothing in use`}
      </p>
      {effects === null ? (
        <div className="space-y-2 px-4 pb-4">
          <Skeleton className="h-4 w-3/4" />
          <Skeleton className="h-4 w-1/2" />
        </div>
      ) : (
        <dl className="px-4 pb-3">
          {effects.map((e) => (
            <div key={e.kind} className={cn("grid gap-x-4 border-t py-2 sm:grid-cols-[150px_minmax(0,1fr)]", small)}>
              <dt className="inline-flex items-center gap-2 self-start font-medium">
                {e.stops ? (
                  <CircleX aria-hidden className="size-3.5 text-(--destructive-text)" />
                ) : (
                  <CircleCheck aria-hidden className="size-3.5 text-(--live-text)" />
                )}
                {e.kind}
              </dt>
              <dd className="text-muted-foreground [overflow-wrap:anywhere] max-sm:pl-5.5">
                {e.items.slice(0, 3).join(", ")}
                {e.items.length > 3 && ` and ${e.items.length - 3} more`}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}

/* ---------- LiveStrip ---------- */
export interface LiveStripProps extends ComponentProps<"div"> {
  agents: { name: string; logo?: string }[];
  last: string;
}
export function LiveStrip({ agents, last, className, ...props }: LiveStripProps) {
  const [paused, setPaused] = useState(false);
  return (
    <div
      data-slot="live-strip"
      data-paused={paused || undefined}
      className={cn(
        "flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border px-3 py-1.5",
        paused ? "border-(--destructive-border) bg-(--destructive-weak)" : "bg-card",
        small,
        className,
      )}
      {...props}
    >
      <p role="status" className="inline-flex items-center gap-2 font-semibold">
        {paused ? (
          <>
            <CirclePause aria-hidden className="size-4 text-(--destructive-text)" />
            <span className="text-(--destructive-text)">Every agent is paused</span>
          </>
        ) : (
          <>
            <LiveDot pulse />
            {plural(agents.length, "agent")} working
          </>
        )}
      </p>
      <span aria-hidden className={cn("flex -space-x-1.5", paused && "opacity-50 grayscale")}>
        {agents.slice(0, 4).map((a) => (
          <AgentLogo
            key={a.name}
            logo={a.logo}
            type={a.logo ? "person" : "agent_identity"}
            size={22}
            className="ring-2 ring-card"
          />
        ))}
      </span>
      <span className="min-w-0 flex-1 basis-40 truncate text-muted-foreground">
        {paused ? "New calls are refused. Secrets can still be read and exported." : last}
      </span>
      <Button size="xs" variant={paused ? "outline" : "destructive"} onClick={() => setPaused(!paused)}>
        {paused ? <Play aria-hidden /> : <Pause aria-hidden />}
        {paused ? "Resume agents" : "Pause agents"}
      </Button>
    </div>
  );
}

/* ---------- FlowMap ---------- */
export interface FlowMapProps extends ComponentProps<"figure"> {
  flows: { agent: string; logo?: string; host: string; calls: number; refused?: number }[];
}
export function FlowMap({ flows, className, ...props }: FlowMapProps) {
  const [pick, setPick] = useState<string | null>(null);
  const [held, setHeld] = useState<string | null>(null);
  const on = pick ?? held;
  const agents = [...new Map(flows.map((f) => [f.agent, f.logo]))];
  const hosts = [...new Set(flows.map((f) => f.host))];
  const most = Math.max(...flows.map((f) => f.calls));
  const ROW = 44;
  const height = Math.max(agents.length, hosts.length) * ROW;
  const y = (i: number, of: number) => (height / of) * (i + 0.5);
  const lit = (f: { agent: string; host: string }) => !on || f.agent === on || f.host === on;
  const node = (id: string, i: number, of: number, side: "left" | "right", body: ReactNode) => (
    <button
      key={id}
      type="button"
      aria-pressed={held === id}
      onMouseEnter={() => setPick(id)}
      onMouseLeave={() => setPick(null)}
      onFocus={() => setPick(id)}
      onBlur={() => setPick(null)}
      onClick={() => setHeld(held === id ? null : id)}
      className={cn(
        "absolute flex h-8 max-w-full -translate-y-1/2 items-center gap-2 rounded-lg border bg-card px-2 text-xs font-medium transition-opacity duration-120",
        side === "left" ? "right-0" : "left-0",
        press,
        ring,
        held === id && "border-brand",
        on && on !== id && !flows.some((f) => (f.agent === id || f.host === id) && lit(f)) && "opacity-40",
      )}
      style={{ top: y(i, of) }}
    >
      {body}
    </button>
  );
  return (
    <figure data-slot="flow-map" className={cn(plate, "p-4", className)} {...props}>
      <figcaption className="mb-2 text-sm font-semibold">
        Where agents send your keys <span className="font-normal text-muted-foreground">in the last 24 hours</span>
      </figcaption>
      <div className="grid grid-cols-[minmax(0,auto)_minmax(48px,1fr)_minmax(0,auto)]" style={{ height }}>
        <div className="relative w-32 sm:w-40">
          {agents.map(([a, logo], i) =>
            node(
              a,
              i,
              agents.length,
              "left",
              <>
                <AgentLogo logo={logo} type={logo ? "person" : "agent_identity"} size={18} />
                <span className="truncate">{a}</span>
              </>,
            ),
          )}
        </div>
        <svg aria-hidden viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" className="size-full" fill="none">
          {flows.map((f) => {
            const a = y(
              agents.findIndex(([n]) => n === f.agent),
              agents.length,
            );
            const b = y(hosts.indexOf(f.host), hosts.length);
            const all = f.refused === f.calls;
            return (
              <path
                key={f.agent + f.host}
                d={`M0 ${a} C50 ${a} 50 ${b} 100 ${b}`}
                vectorEffect="non-scaling-stroke"
                stroke={all ? "var(--destructive)" : "var(--brand)"}
                strokeWidth={1.5 + (f.calls / most) * 8}
                strokeDasharray={all ? "4 4" : undefined}
                className="transition-opacity duration-180"
                opacity={lit(f) ? (on ? 0.8 : 0.4) : 0.08}
              />
            );
          })}
        </svg>
        <div className="relative w-32 sm:w-40">
          {hosts.map((h, i) => node(h, i, hosts.length, "right", <code className="truncate font-mono">{h}</code>))}
        </div>
      </div>
      <p role="status" className={cn("mt-3 min-h-9 border-t pt-3", small, "text-muted-foreground")}>
        {on
          ? flows
              .filter(lit)
              .map(
                (f) =>
                  `${f.agent} to ${f.host}: ${plural(f.calls, "call")}${f.refused ? `, ${f.refused} refused` : ""}`,
              )
              .join(". ")
          : "Pick an agent or a host to see its calls. A dashed red line was refused every time."}
      </p>
    </figure>
  );
}

/* ---------- HostRuleField ---------- */
/** Whether a host pattern covers a host: "*.stripe.com" is one label or more under it, never stripe.com itself. */
export function covers(pattern: string, host: string): boolean {
  const p = pattern.trim().toLowerCase();
  return p.startsWith("*.") ? host.endsWith(p.slice(1)) && host.length > p.length - 1 : p === host;
}
export interface HostRuleFieldProps extends ComponentProps<"div"> {
  label: string;
  defaultPattern?: string;
  /** Hosts this workspace's agents called before, to test the pattern on. */
  seen: string[];
}
export function HostRuleField({ label, defaultPattern = "", seen, ...props }: HostRuleFieldProps) {
  const [text, setText] = useState(defaultPattern);
  const id = useId();
  const p = text.trim();
  const hits = useMemo(() => seen.filter((h) => covers(p, h)), [p, seen]);
  const error = !p
    ? ""
    : /^\*?\.?[a-z]*$/i.test(p)
      ? "This would cover a whole top-level domain. Name a host, such as api.example.com."
      : !/^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]+$/i.test(p)
        ? "Use a host name alone, without https:// or a path."
        : "";
  return (
    <div data-slot="host-rule-field" {...props}>
      <Field>
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        <Input
          id={id}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="api.example.com or *.example.com"
          aria-invalid={!!error}
          aria-describedby={`${id}-note`}
          className="font-mono"
          spellCheck={false}
          autoComplete="off"
        />
        <div id={`${id}-note`} aria-live="polite">
          {error ? (
            <FieldError>{error}</FieldError>
          ) : (
            <FieldDescription>
              {p
                ? `Covers ${hits.length} of the ${seen.length} hosts your agents called this month.`
                : "Hosts your agents called this month:"}
            </FieldDescription>
          )}
        </div>
        <ul className="flex flex-wrap gap-1.5">
          {seen.map((h) => {
            const hit = !error && hits.includes(h);
            return (
              <li
                key={h}
                className={cn(
                  "inline-flex h-6 items-center gap-1.5 rounded-md border px-2",
                  mono,
                  hit ? "border-(--brand-border) bg-(--brand-weak) text-(--scope-text)" : "text-muted-foreground",
                )}
              >
                {hit && <Check aria-hidden className="size-3" />}
                {h}
                {p && !error && <span className="sr-only">{hit ? ", covered" : ", not covered"}</span>}
              </li>
            );
          })}
        </ul>
      </Field>
    </div>
  );
}

/* ---------- demos ---------- */
function ExpiryDemo() {
  const [now] = useState(Date.now);
  const [rows, setRows] = useState<[string, string, number | null][]>([
    ["codex-billing", "STRIPE_SECRET_KEY", now + 2.2 * HOUR],
    ["review-bot", "OPENAI_API_KEY", now + 150 * HOUR],
    ["ci-deploy", "DATABASE_URL", null],
    ["claude-laptop", "TAX_API_KEY", now - HOUR],
  ]);
  return (
    <ul className={cn(plate, "max-w-md divide-y")}>
      {rows.map(([a, s, at], i) => (
        <li key={a} className={cn("flex items-center gap-4 px-4 py-2", small)}>
          <span className="min-w-0 flex-1">
            <b className="block font-semibold">{a}</b>
            <span className={cn(mono, "block truncate text-muted-foreground")}>{s}</span>
          </span>
          <span className="w-28">
            <ExpiryCell
              subject={`${a} on ${s}`}
              expiresAt={at}
              now={now}
              onChange={(v) => setRows((r) => r.map((x, n) => (n === i ? [x[0], x[1], v] : x)))}
            />
          </span>
        </li>
      ))}
    </ul>
  );
}
function TraceDemo() {
  const [refused, setRefused] = useState(true);
  return (
    <div className="space-y-3">
      <DecisionTrace
        call={refused ? "DELETE api.github.com/repos/acme/api" : "GET api.github.com/repos/acme/api"}
        steps={[
          { check: "Session", found: "claude-laptop, live for 12 more minutes", result: "pass" },
          { check: "Grant", found: "GITHUB_DEPLOY_TOKEN in acme-api / production", result: "pass" },
          { check: "Host", found: "api.github.com is bound to this secret", result: "pass" },
          refused
            ? { check: "Agent limits", found: "Rule 2 denies DELETE on /repos/*", result: "stop", href: "#/lab" }
            : { check: "Agent limits", found: "Rule 1 allows GET, 60 a minute", result: "pass", href: "#/lab" },
          { check: "Approval", found: refused ? "Not checked" : "None needed", result: refused ? "skipped" : "pass" },
        ]}
      />
      <Button size="sm" variant="outline" onClick={() => setRefused(!refused)}>
        Show {refused ? "an allowed" : "a refused"} call <ArrowRight aria-hidden />
      </Button>
    </div>
  );
}
function ImpactDemo() {
  const [state, setState] = useState("used");
  return (
    <div className="space-y-3">
      <ToggleGroup type="single" value={state} onValueChange={(v) => v && setState(v)} aria-label="State shown">
        <ToggleGroupItem value="used">In use</ToggleGroupItem>
        <ToggleGroupItem value="free">Unused</ToggleGroupItem>
        <ToggleGroupItem value="loading">Loading</ToggleGroupItem>
      </ToggleGroup>
      <ImpactList
        action="Revoking STRIPE_SECRET_KEY"
        effects={
          state === "loading"
            ? null
            : state === "free"
              ? [{ kind: "Older versions", stops: false, items: ["v1 to v3 stay in the history"] }]
              : [
                  { kind: "Live sessions", stops: true, items: ["codex-billing", "claude-laptop"] },
                  { kind: "Grants", stops: true, items: ["codex-billing", "claude-laptop", "ci-deploy", "review-bot"] },
                  { kind: "Keeps working", stops: false, items: ["Reading and exporting the value"] },
                ]
        }
      />
    </div>
  );
}
const AGENTS = [
  { id: "claude-laptop", logo: "claude" },
  { id: "codex-billing", logo: "openai" },
  { id: "cursor-web", logo: "cursor" },
  { id: "ci-deploy", identity: true },
];

export const GATEWAY: Candidate[] = [
  {
    id: "access-matrix",
    name: "AccessMatrix",
    where: "Agent Gateway, Grants",
    why: "Grants is one long list, so “what can this agent reach?” means reading 15 rows. The grid answers it at a glance, and edits are staged until you apply them.",
    demo: () => (
      <AccessMatrix
        agents={AGENTS}
        secrets={[
          { name: "STRIPE_SECRET_KEY", scope: "billing / production", production: true },
          { name: "OPENAI_API_KEY", scope: "acme-api / production", production: true },
          { name: "DATABASE_URL", scope: "acme-api / staging" },
          { name: "SENTRY_AUTH_TOKEN", scope: "acme-web / development" },
        ]}
        granted={[
          "claude-laptop/OPENAI_API_KEY/acme-api / production",
          "claude-laptop/DATABASE_URL/acme-api / staging",
          "codex-billing/STRIPE_SECRET_KEY/billing / production",
          "ci-deploy/DATABASE_URL/acme-api / staging",
          "ci-deploy/SENTRY_AUTH_TOKEN/acme-web / development",
        ]}
      />
    ),
  },
  {
    id: "expiry-cell",
    name: "ExpiryCell",
    where: "Agent Gateway, Grants and Sessions",
    why: "The Expires column says “in 2h” but changing it takes the row menu and a dialog. Here the cell itself extends or ends the grant.",
    replaces: "The plain text in the Expires column",
    demo: () => <ExpiryDemo />,
  },
  {
    id: "access-request",
    name: "AccessRequest",
    where: "Agents, Approvals and Notifications",
    why: "Deciding a held call means opening a row, then a dialog. This puts who, what, how long and the decision on one card, and labels the agent’s reason as unverified.",
    demo: () => (
      <AccessRequest
        agent="codex-billing"
        logo="openai"
        person="dana@acme.example"
        secret="STRIPE_SECRET_KEY"
        scope="billing / production"
        call="POST api.stripe.com/v1/refunds"
        reason="Refund the duplicate charge on order 4821"
      />
    ),
  },
  {
    id: "duration-field",
    name: "DurationField",
    where: "Give access, New agent, Secret sharing",
    why: "Grant length is a fixed list of choices. Type 90m or 3d, or press a preset, and read the exact end time before you save.",
    demo: () => (
      <div className="grid gap-6 sm:grid-cols-2">
        <DurationField label="Access lasts" />
        <DurationField label="Access lasts (over the limit)" defaultValue="30d" max="7d" />
      </div>
    ),
  },
  {
    id: "decision-trace",
    name: "DecisionTrace",
    where: "Session page and Activity",
    why: "Activity says a call was refused, not which rule refused it. The trace lists each check in order and links the one that decided.",
    demo: () => <TraceDemo />,
  },
  {
    id: "call-inspector",
    name: "CallInspector",
    where: "Session page, one action",
    why: "The promise is that agents never hold the key, but nothing shows it. This marks what Locksmith added on the way out and hid on the way back. Names and masks only.",
    demo: () => (
      <CallInspector
        method="POST"
        url="api.stripe.com/v1/refunds"
        status={200}
        ms={184}
        request={[
          { name: "content-type", value: "application/json" },
          { name: "user-agent", value: "codex_cli_rs/0.63.0" },
          { name: "authorization", value: "Bearer ••••••••", by: "added" },
        ]}
        response={[
          { name: "content-type", value: "application/json" },
          { name: "set-cookie", value: "••••••••", by: "removed" },
          { name: "request-id", value: "req_example" },
        ]}
      />
    ),
  },
  {
    id: "session-track",
    name: "SessionTrack",
    where: "Session page",
    why: "A session’s 58 calls are a paged list. The track shows bursts and refusals along its whole length; click a mark or use the arrow keys to step through.",
    demo: () => (
      <SessionTrack
        length={812}
        calls={[
          { at: 4, what: "GET api.github.com/user", secret: "GITHUB_DEPLOY_TOKEN", outcome: "ok" },
          { at: 21, what: "GET api.github.com/repos/acme/api", secret: "GITHUB_DEPLOY_TOKEN", outcome: "ok" },
          { at: 34, what: "Git fetch acme/api", secret: "GITHUB_DEPLOY_TOKEN", outcome: "ok" },
          { at: 160, what: "POST api.openai.com/v1/responses", secret: "OPENAI_API_KEY", outcome: "ok" },
          { at: 188, what: "POST api.openai.com/v1/responses", secret: "OPENAI_API_KEY", outcome: "failed" },
          { at: 214, what: "POST api.openai.com/v1/responses", secret: "OPENAI_API_KEY", outcome: "ok" },
          { at: 402, what: "Git push acme/api", secret: "GITHUB_DEPLOY_TOKEN", outcome: "ok" },
          { at: 455, what: "DELETE api.github.com/repos/acme/api", secret: "GITHUB_DEPLOY_TOKEN", outcome: "refused" },
          { at: 470, what: "GET api.github.com/repos/acme/api/pulls", secret: "GITHUB_DEPLOY_TOKEN", outcome: "ok" },
          { at: 760, what: "POST api.github.com/repos/acme/api/pulls", secret: "GITHUB_DEPLOY_TOKEN", outcome: "ok" },
        ]}
      />
    ),
  },
  {
    id: "tool-policy",
    name: "ToolPolicy",
    where: "Smith MCP, a server’s Tools",
    why: "Setting a rule per tool is slow on a server with 40 tools. Set a whole group at once, then change the exceptions.",
    demo: () => (
      <ToolPolicy
        groups={[
          {
            name: "Read",
            note: "Cannot change anything",
            tools: [
              { name: "list_issues", rule: "allow" },
              { name: "get_pull_request", rule: "allow" },
            ],
          },
          {
            name: "Write",
            note: "Changes data in the service",
            tools: [
              { name: "create_issue", rule: "ask" },
              { name: "merge_pull_request", rule: "ask" },
              { name: "delete_branch", rule: "deny" },
            ],
          },
        ]}
      />
    ),
  },
  {
    id: "impact-list",
    name: "ImpactList",
    where: "Revoke, rotate, block and delete dialogs",
    why: "Only deleting a secret says what else breaks. This gives every stopping action the same account: what ends now, and what keeps working.",
    replaces: "The usage list in the delete dialog",
    demo: () => <ImpactDemo />,
  },
  {
    id: "live-strip",
    name: "LiveStrip",
    where: "Top of Home and every Agent Gateway page",
    why: "The pause button is on Sessions and Policies only. The strip keeps who is working, the last call and the stop button in reach on every page.",
    demo: () => (
      <LiveStrip
        agents={[
          { name: "claude-laptop", logo: "claude" },
          { name: "codex-billing", logo: "openai" },
          { name: "ci-deploy" },
        ]}
        last="codex-billing called api.stripe.com, 6 seconds ago"
      />
    ),
  },
  {
    id: "flow-map",
    name: "FlowMap",
    where: "Home and Agent Gateway, Bindings",
    why: "Bindings lists hosts and Sessions lists agents, never both. The map shows which agent reaches which host and how much, so an odd line stands out.",
    demo: () => (
      <FlowMap
        flows={[
          { agent: "claude-laptop", logo: "claude", host: "api.openai.com", calls: 412 },
          { agent: "claude-laptop", logo: "claude", host: "api.github.com", calls: 96, refused: 1 },
          { agent: "codex-billing", logo: "openai", host: "api.stripe.com", calls: 58 },
          { agent: "ci-deploy", host: "api.github.com", calls: 230 },
          { agent: "ci-deploy", host: "paste.example", calls: 3, refused: 3 },
        ]}
      />
    ),
  },
  {
    id: "host-rule-field",
    name: "HostRuleField",
    where: "New binding and Agent limits",
    why: "A wildcard host is easy to get wrong and hard to notice. The pattern is tested, as you type, on hosts your agents really called.",
    demo: () => (
      <div className="max-w-lg">
        <HostRuleField
          label="Send this secret to"
          defaultPattern="*.stripe.com"
          seen={["api.stripe.com", "files.stripe.com", "stripe.com", "api.openai.com", "api.github.com"]}
        />
      </div>
    ),
  },
];
