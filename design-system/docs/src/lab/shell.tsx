// Lab: the shell. Getting around, knowing where you are, and what needs you next.
import { useEffect, useRef, useState } from "react";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";
import {
  Check,
  ChevronsUpDown,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  Clock,
  KeyRound,
  Search,
  ShieldQuestion,
  Terminal,
  TriangleAlert,
} from "lucide-react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Button } from "@locksmith-hq/ui/button";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Kbd, KbdGroup } from "@locksmith-hq/ui/kbd";
import { Link } from "@locksmith-hq/ui/link";
import { Pill } from "@locksmith-hq/ui/pill";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { mono, plate, plural, quiet, ring, ringIn, small } from "./parts";
import type { Candidate } from "./parts";

/* ---------- AttentionQueue ---------- */
export interface Attention {
  id: string;
  kind: "approval" | "expiring" | "failed";
  title: string;
  detail: string;
  /** What the button does: "Review". */
  action: string;
}
export interface AttentionQueueProps extends ComponentProps<"section"> {
  items: Attention[];
  onAct?: (id: string) => void;
}
const NEED = {
  approval: { Icon: ShieldQuestion, tone: "text-(--warning-text)", say: "Waiting for you" },
  failed: { Icon: CircleAlert, tone: "text-(--destructive-text)", say: "Failed" },
  expiring: { Icon: Clock, tone: "text-muted-foreground", say: "Ends soon" },
};
export function AttentionQueue({ items, onAct, className, ...props }: AttentionQueueProps) {
  const [list, setList] = useState(items);
  const [later, setLater] = useState<Attention[]>([]);
  const drop = (id: string) => setList((l) => l.filter((x) => x.id !== id));
  return (
    <section data-slot="attention-queue" aria-label="Needs you" className={cn(plate, className)} {...props}>
      <header className="flex min-h-12 items-center gap-3 border-b px-4">
        <h3 className="text-sm font-semibold">Needs you</h3>
        <span role="status" className={quiet}>
          {list.length ? plural(list.length, "thing") : "Nothing"}
        </span>
        {later.length > 0 && (
          <Button
            size="xs"
            variant="ghost"
            className="ml-auto"
            onClick={() => {
              setList([...list, ...later]);
              setLater([]);
            }}
          >
            Show {later.length} for later
          </Button>
        )}
      </header>
      {list.length ? (
        <ul className="divide-y">
          {list.map((x) => {
            const { Icon, tone, say } = NEED[x.kind];
            return (
              <li key={x.id} className={cn("flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5", small)}>
                <Icon aria-hidden className={cn("size-4 shrink-0", tone)} />
                <span className="min-w-0 flex-1 basis-56">
                  <span className="sr-only">{say}: </span>
                  <span className="block font-medium">{x.title}</span>
                  <span className="text-muted-foreground">{x.detail}</span>
                </span>
                <span className="flex gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Later: ${x.title}`}
                    onClick={() => {
                      drop(x.id);
                      setLater((l) => [...l, x]);
                    }}
                  >
                    Later
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    aria-label={`${x.action}: ${x.title}`}
                    onClick={() => {
                      drop(x.id);
                      onAct?.(x.id);
                    }}
                  >
                    {x.action}
                  </Button>
                </span>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className={cn("flex items-center gap-2 px-4 py-5 text-muted-foreground", small)}>
          <CircleCheck aria-hidden className="size-4 text-(--live-text)" /> Agents are working within their rules.
        </p>
      )}
    </section>
  );
}

/* ---------- SectionNav ---------- */
export interface SectionNavProps extends ComponentProps<"nav"> {
  sections: { id: string; name: string; flag?: string }[];
  /** The box that scrolls. The page itself when left out. */
  root?: React.RefObject<HTMLElement | null>;
}
export function SectionNav({ sections, root, className, ...props }: SectionNavProps) {
  const [on, setOn] = useState<string | undefined>(sections[0]?.id);
  useEffect(() => {
    const box = root?.current;
    const from: HTMLElement | Window = box ?? window;
    const read = () => {
      const top = (box?.getBoundingClientRect().top ?? 0) + 48;
      const el = box ?? document.documentElement;
      // At the very bottom the last section is the one being read, even when it is too short to reach the top.
      const end = el.scrollTop > 0 && el.scrollTop + el.clientHeight >= el.scrollHeight - 2;
      const past = sections.filter(
        (s) => (document.getElementById(s.id)?.getBoundingClientRect().top ?? Infinity) <= top,
      );
      setOn((end ? sections : past.length ? past : sections.slice(0, 1)).at(-1)?.id);
    };
    read();
    from.addEventListener("scroll", read, { passive: true });
    return () => from.removeEventListener("scroll", read);
  }, [root, sections]);
  return (
    <nav data-slot="section-nav" aria-label="On this page" className={className} {...props}>
      <ul className="border-l">
        {sections.map((s) => (
          <li key={s.id}>
            <a
              href={`#${s.id}`}
              aria-current={on === s.id ? "location" : undefined}
              onClick={(e) => {
                e.preventDefault();
                const el = document.getElementById(s.id);
                el?.scrollIntoView({
                  block: "start",
                  behavior: window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
                });
                el?.focus({ preventScroll: true });
              }}
              className={cn(
                "-ml-px flex min-h-8 items-center justify-between gap-2 border-l px-3 transition-colors duration-120",
                small,
                ringIn,
                on === s.id
                  ? "border-foreground font-medium"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {s.name}
              {s.flag && <span className="text-xs text-(--warning-text)">{s.flag}</span>}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/* ---------- ShortcutSheet ---------- */
export interface ShortcutSheetProps extends ComponentProps<"div"> {
  groups: { name: string; keys: { does: string; press: string[] }[] }[];
}
export function ShortcutSheet({ groups, className, ...props }: ShortcutSheetProps) {
  const [q, setQ] = useState("");
  const hits = groups
    .map((g) => ({
      ...g,
      keys: g.keys.filter((k) => `${k.does} ${k.press.join(" ")}`.toLowerCase().includes(q.trim().toLowerCase())),
    }))
    .filter((g) => g.keys.length);
  return (
    <div data-slot="shortcut-sheet" className={className} {...props}>
      <InputGroup>
        <InputGroupAddon>
          <Search aria-hidden />
        </InputGroupAddon>
        <InputGroupInput
          aria-label="Find a shortcut"
          placeholder="Find a shortcut"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </InputGroup>
      <div className="mt-4 grid gap-x-8 gap-y-5 sm:grid-cols-2">
        {hits.map((g) => (
          <section key={g.name} aria-label={g.name}>
            <h3 className={cn("mb-1 font-semibold", small)}>{g.name}</h3>
            <dl>
              {g.keys.map((k) => (
                <div
                  key={k.does}
                  className={cn("flex min-h-9 items-center justify-between gap-3 border-b last:border-0", small)}
                >
                  <dt>{k.does}</dt>
                  <dd>
                    <KbdGroup>
                      {k.press.map((p) => (
                        <Kbd key={p}>{p}</Kbd>
                      ))}
                    </KbdGroup>
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
      <p role="status" className={cn("text-muted-foreground", small)}>
        {!hits.length && `No shortcut for “${q}”.`}
      </p>
    </div>
  );
}

/* ---------- EnvironmentSwitcher ---------- */
export interface EnvironmentSwitcherProps extends ComponentProps<"div"> {
  project: string;
  environments: { name: string; secrets: number; production?: boolean }[];
  defaultEnvironment: string;
  onSwitch?: (name: string) => void;
}
export function EnvironmentSwitcher({
  project,
  environments,
  defaultEnvironment,
  onSwitch,
  className,
  ...props
}: EnvironmentSwitcherProps) {
  const [on, setOn] = useState(defaultEnvironment);
  const env = environments.find((e) => e.name === on);
  return (
    <div
      data-slot="environment-switcher"
      data-production={env?.production || undefined}
      className={cn(
        plate,
        "flex min-h-12 flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 transition-colors duration-180",
        env?.production && "border-(--warning-border) bg-(--warning-weak)",
        className,
      )}
      {...props}
    >
      <span className={cn("pl-1 text-muted-foreground", small)}>{project}</span>
      <span aria-hidden className="text-muted-foreground">
        /
      </span>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" variant="outline" aria-label={`Environment: ${on}. Switch`}>
            {on} <ChevronsUpDown aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-64">
          {environments.map((e) => (
            <DropdownMenuItem
              key={e.name}
              onSelect={() => {
                setOn(e.name);
                onSwitch?.(e.name);
              }}
            >
              <Check aria-hidden className={cn(e.name !== on && "invisible")} />
              <span className="flex-1">
                {e.name}
                {e.name === on && <span className="sr-only">, open now</span>}
              </span>
              {e.production && <TriangleAlert aria-label="Production" className="text-(--warning-text)" />}
              <span className={cn(mono, "text-muted-foreground")}>{e.secrets}</span>
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <p
        role="status"
        className={cn("ml-auto pr-1", small, env?.production ? "text-(--warning-text)" : "text-muted-foreground")}
      >
        {env?.production ? "Changes here reach live systems" : plural(env?.secrets ?? 0, "secret")}
      </p>
    </div>
  );
}

/* ---------- CommandEquivalent ---------- */
export interface CommandEquivalentProps extends ComponentProps<"div"> {
  /** The terminal commands that do what this page does. */
  commands: { does: string; run: string }[];
}
export function CommandEquivalent({ commands, className, ...props }: CommandEquivalentProps) {
  return (
    <div data-slot="command-equivalent" className={className} {...props}>
      <Popover>
        <PopoverTrigger asChild>
          <Button size="sm" variant="outline">
            <Terminal aria-hidden /> In the terminal
          </Button>
        </PopoverTrigger>
        <PopoverContent
          align="start"
          className="w-[min(420px,calc(100vw-32px))] p-0"
          aria-label="The same in the terminal"
        >
          <ul className="divide-y">
            {commands.map((c) => (
              <li key={c.run} className="flex items-center gap-2 py-2.5 pr-2 pl-4">
                <span className="min-w-0 flex-1">
                  <span className={cn("block", small)}>{c.does}</span>
                  <code className={cn(mono, "block text-muted-foreground [overflow-wrap:anywhere]")}>{c.run}</code>
                </span>
                <CopyButton value={c.run} label={c.run} />
              </li>
            ))}
          </ul>
        </PopoverContent>
      </Popover>
    </div>
  );
}

/* ---------- EntityPeek ---------- */
export interface EntityPeekProps extends Omit<ComponentProps<"button">, "children"> {
  name: string;
  icon: ReactNode;
  /** The few facts that answer "what is this?". */
  facts: { label: string; value: ReactNode }[];
  state?: ReactNode;
  href: string;
}
export function EntityPeek({ name, icon, facts, state, href, className, ...props }: EntityPeekProps) {
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          data-slot="entity-peek"
          className={cn(
            "cursor-pointer rounded-sm font-medium underline decoration-(--control-border) decoration-dotted underline-offset-4 hover:decoration-foreground hover:decoration-solid",
            ring,
            className,
          )}
          {...props}
        >
          {name}
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-72 p-0" aria-label={name}>
        <div className="flex items-center gap-3 px-4 pt-3.5 pb-3">
          {icon}
          <b className="min-w-0 flex-1 truncate text-sm font-semibold">{name}</b>
          {state}
        </div>
        <dl className={cn("space-y-1 px-4 pb-3", small)}>
          {facts.map((f) => (
            <div key={f.label} className="flex justify-between gap-4">
              <dt className="text-muted-foreground">{f.label}</dt>
              <dd className="text-right">{f.value}</dd>
            </div>
          ))}
        </dl>
        <div className={cn("border-t px-4 py-2.5", small)}>
          <Link href={href}>Open {name}</Link>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/* ---------- ConnectionTest ---------- */
export interface TestStep {
  name: string;
  /** Resolves with what it found, or throws an Error whose message says how to fix it. */
  run: () => Promise<string>;
}
export interface ConnectionTestProps extends ComponentProps<"section"> {
  target: string;
  steps: TestStep[];
}
export function ConnectionTest({ target, steps, className, ...props }: ConnectionTestProps) {
  const [found, setFound] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => void (live.current = false);
  }, []);
  const run = async () => {
    setFound([]);
    setError("");
    setBusy(true);
    try {
      for (const s of steps) {
        const said = await s.run();
        if (!live.current) return;
        setFound((f) => [...f, said]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "It did not work.");
    }
    setBusy(false);
  };
  const passed = found.length === steps.length;
  return (
    <section data-slot="connection-test" aria-label={`Test ${target}`} className={cn(plate, className)} {...props}>
      <header className="flex min-h-13 flex-wrap items-center gap-3 border-b px-4 py-2">
        <h3 className={cn(mono, "text-[13px] font-medium")}>{target}</h3>
        <span
          role="status"
          className={cn(
            "mr-auto",
            small,
            error ? "text-(--destructive-text)" : passed ? "text-(--live-text)" : "text-muted-foreground",
          )}
        >
          {busy
            ? `Checking ${steps[found.length]?.name.toLowerCase()}`
            : error
              ? `Stopped at ${steps[found.length].name.toLowerCase()}`
              : passed
                ? "Connected"
                : "Not tested yet"}
        </span>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void run()}>
          {error || passed ? "Test again" : "Test connection"}
        </Button>
      </header>
      <ol className="px-4 py-2">
        {steps.map((s, i) => {
          const ok = i < found.length;
          const now = i === found.length;
          const bad = now && !!error;
          return (
            <li key={s.name} className={cn("flex gap-3 py-1.5", small)}>
              <span className="grid h-[18px] place-items-center">
                {ok ? (
                  <CircleCheck aria-hidden className="size-4 text-(--live-text)" />
                ) : bad ? (
                  <CircleAlert aria-hidden className="size-4 text-(--destructive-text)" />
                ) : now && busy ? (
                  <Spinner className="size-4" />
                ) : (
                  <CircleDashed aria-hidden className="size-4 text-muted-foreground" />
                )}
              </span>
              <span className="min-w-0 flex-1">
                <span className={cn(ok || bad ? "font-medium" : "text-muted-foreground")}>{s.name}</span>
                {ok && <span className="text-muted-foreground"> {found[i]}</span>}
                {bad && <span className="mt-0.5 block text-(--destructive-text)">{error}</span>}
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/* ---------- demos ---------- */
const wait = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));
const SECTIONS = [
  { id: "lab-general", name: "General" },
  { id: "lab-authentication", name: "Authentication", flag: "2FA off" },
  { id: "lab-retention", name: "Retention" },
  { id: "lab-danger", name: "Delete workspace" },
];
function SectionDemo() {
  const box = useRef<HTMLDivElement>(null);
  return (
    <div className={cn(plate, "grid gap-4 p-4 sm:grid-cols-[180px_minmax(0,1fr)]")}>
      <SectionNav sections={SECTIONS} root={box} />
      <div
        ref={box}
        tabIndex={0}
        role="region"
        aria-label="Settings"
        className={cn("h-52 overflow-y-auto rounded-lg border bg-(--well) px-4", ring)}
      >
        {SECTIONS.map((s) => (
          <section key={s.id} id={s.id} tabIndex={-1} className="min-h-36 border-b py-3 outline-none last:border-0">
            <h4 className={cn("font-semibold", small)}>{s.name}</h4>
            <p className={cn("mt-1 text-muted-foreground", small)}>The settings of this section.</p>
          </section>
        ))}
      </div>
    </div>
  );
}
function TestDemo() {
  // The first run is refused; after the "fix", the second one passes.
  const tries = useRef(0);
  return (
    <ConnectionTest
      target="vault-sync.acme.example"
      steps={[
        { name: "Address", run: () => wait(400).then(() => "found in 12 ms") },
        { name: "Encryption", run: () => wait(400).then(() => "TLS 1.3, valid for 61 days") },
        {
          name: "Sign-in",
          run: async () => {
            await wait(600);
            if (!tries.current++)
              throw new Error(
                "The server refused the credential. It may have been rotated: add its new version, then test again.",
              );
            return "accepted";
          },
        },
        { name: "Permission", run: () => wait(400).then(() => "can read and write") },
      ]}
    />
  );
}

export const SHELL: Candidate[] = [
  {
    id: "attention-queue",
    name: "AttentionQueue",
    where: "Home, top",
    why: "Home shows notices one at a time as “1 of 3”, so the urgent one can hide behind the first. A short list shows them all, each with its one action.",
    replaces: "The notice carousel on Home",
    demo: () => (
      <AttentionQueue
        items={[
          {
            id: "a",
            kind: "approval",
            title: "claude-laptop asks for production",
            detail: "Read STRIPE_SECRET_KEY for 30 minutes, asked 4m ago",
            action: "Review",
          },
          {
            id: "b",
            kind: "failed",
            title: "Sync to Kubernetes failed",
            detail: "DATABASE_URL is two versions behind in staging",
            action: "See why",
          },
          {
            id: "c",
            kind: "expiring",
            title: "api.acme.example ends in 6 days",
            detail: "Automatic renewal is off for this certificate",
            action: "Renew",
          },
        ]}
      />
    ),
  },
  {
    id: "section-nav",
    name: "SectionNav",
    where: "Settings and long detail pages",
    why: "Settings is one long scroll. A side list shows every section, marks the one you are reading, and flags the ones that need work. It is links, not a second row of tabs.",
    demo: () => <SectionDemo />,
  },
  {
    id: "shortcut-sheet",
    name: "ShortcutSheet",
    where: "Anywhere, by pressing ?",
    why: "⌘K is the only shortcut people find. This lists them by task, with a search, so the rest are worth having.",
    demo: () => (
      <div className={cn(plate, "max-w-2xl p-4")}>
        <ShortcutSheet
          groups={[
            {
              name: "Go to",
              keys: [
                { does: "Search everything", press: ["⌘", "K"] },
                { does: "Secrets", press: ["G", "S"] },
                { does: "Activity", press: ["G", "A"] },
              ],
            },
            {
              name: "In a list",
              keys: [
                { does: "Next row", press: ["J"] },
                { does: "Previous row", press: ["K"] },
                { does: "Select row", press: ["X"] },
              ],
            },
            {
              name: "Approvals",
              keys: [
                { does: "Approve", press: ["⇧", "A"] },
                { does: "Refuse", press: ["⇧", "R"] },
              ],
            },
            { name: "Agents", keys: [{ does: "Pause all agents", press: ["⇧", "P"] }] },
          ]}
        />
      </div>
    ),
  },
  {
    id: "environment-switcher",
    name: "EnvironmentSwitcher",
    where: "Project pages, top",
    why: "Production looks the same as development until something breaks. The bar turns amber in production and says that changes reach live systems.",
    demo: () => (
      <EnvironmentSwitcher
        project="billing"
        defaultEnvironment="production"
        environments={[
          { name: "development", secrets: 14 },
          { name: "staging", secrets: 12 },
          { name: "production", secrets: 11, production: true },
        ]}
      />
    ),
  },
  {
    id: "command-equivalent",
    name: "CommandEquivalent",
    where: "Page headers",
    why: "The console and the smith command do the same things, but neither says so. This shows the commands for the page you are on, ready to copy.",
    demo: () => (
      <CommandEquivalent
        commands={[
          { does: "List what happened", run: "smith audit ls" },
          { does: "Check the log was not changed", run: "smith audit verify" },
        ]}
      />
    ),
  },
  {
    id: "entity-peek",
    name: "EntityPeek",
    where: "Every agent, secret or host named in text",
    why: "Reading a log line means leaving it to find out who codex-billing is. Press a name for the few facts that matter, without losing your place.",
    demo: () => (
      <p className={cn("leading-7", small)}>
        <EntityPeek
          name="codex-billing"
          icon={<AgentLogo logo="openai" size={28} />}
          state={<Pill tone="live">Active</Pill>}
          href="#/lab"
          facts={[
            { label: "Works for", value: "Dana" },
            { label: "Access ends", value: "in 3 days" },
            { label: "Refused today", value: "2 of 118 calls" },
          ]}
        />{" "}
        used{" "}
        <EntityPeek
          name="STRIPE_SECRET_KEY"
          className={mono}
          icon={<KeyRound aria-hidden className="size-5 text-muted-foreground" />}
          href="#/lab"
          facts={[
            { label: "Environment", value: "production" },
            { label: "Version", value: "4, from 12 days ago" },
            { label: "Used by", value: "2 agents" },
          ]}
        />{" "}
        to make a refund.
      </p>
    ),
  },
  {
    id: "connection-test",
    name: "ConnectionTest",
    where: "Add connection and Integrations",
    why: "“Connection failed” does not say what to fix. Each step is checked in turn, and the one that stops says what went wrong and what to do.",
    demo: () => <TestDemo />,
  },
];
