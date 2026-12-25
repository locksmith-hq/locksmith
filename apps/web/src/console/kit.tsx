// The console's page helpers. Its shared parts (page head, empty state, switch, breadcrumb, icons, marks) are
// thin adapters over the design system, so the console's pages keep their own short call shapes while
// everything on screen is a kit component. Sample data comes from ./data.
import { Children, Fragment, createContext, useContext, useLayoutEffect, useSyncExternalStore } from "react";
import { Button } from "@locksmith-hq/ui/button";
import type { ComponentType, ReactNode } from "react";
import type { Agent } from "./data";
import type { BlockEnd } from "./AgentBlock";
import { cn } from "cn";
import { useScope } from "./scope";
import { toast } from "sonner";
import {
  Activity,
  AppWindow,
  FolderKanban,
  Layers,
  ArrowRight,
  Ban,
  Bot,
  Building2,
  CircleHelp,
  Clock,
  Cloud,
  Code,
  CreditCard,
  Database,
  FileBadge,
  FileText,
  GitBranch,
  Globe,
  KeyRound,
  KeySquare,
  LayoutGrid,
  Link2,
  Lock,
  LockOpen,
  Monitor,
  Moon,
  Plus,
  Upload,
  Power,
  Repeat,
  RotateCw,
  Server,
  Search,
  Shield,
  Sparkles,
  Sun,
  Terminal,
  TriangleAlert,
  Unlink,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@locksmith-hq/ui/breadcrumb";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Mark } from "@locksmith-hq/ui/mark";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { SaveBar, type SaveBarProps } from "@locksmith-hq/ui/save-bar";
import { Switch as KitSwitch } from "@locksmith-hq/ui/switch";

export { agents, members, projects, secrets } from "./data";
export { DAY, HOUR, MIN, NOW, ago, days, inTime, localDateTime, localDay, monthlyReset, plural } from "./time";

// The console names its icons by what they stand for; each maps to one lucide icon.
const ICONS = {
  run: Terminal,
  git: GitBranch,
  http: Globe,
  db: Database,
  aws: Cloud,
  server: Server,
  lock: Lock,
  unlock: LockOpen,
  x: X,
  block: Ban,
  arrow: ArrowRight,
  key: KeyRound,
  token: KeySquare,
  shield: Shield,
  broken: Unlink,
  clock: Clock,
  card: CreditCard,
  grid: LayoutGrid,
  relay: Repeat,
  doc: FileText,
  plus: Plus,
  upload: Upload,
  rotate: RotateCw,
  power: Power,
  alert: TriangleAlert,
  search: Search,
  sun: Sun,
  moon: Moon,
  sessions: Activity,
  s_terminal: Terminal,
  s_window: AppWindow,
  s_layers: Layers,
  s_folder: FolderKanban,
  s_code: Code,
  s_spark: Sparkles,
  s_claude: Bot,
  s_unknown: CircleHelp,
  monitor: Monitor,
  share: Link2,
  certificate: FileBadge,
  building: Building2,
} satisfies Record<string, LucideIcon>;
export type IconName = keyof typeof ICONS;
export function Icon({ name, className }: { name: IconName; className?: string }) {
  const Glyph = ICONS[name];
  return (
    <Glyph
      className={cn(
        "size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round]",
        className,
      )}
      aria-hidden="true"
    />
  );
}

/** The sidebar mark; `open` turns its outer ring and withdraws the bolts when the vault unlocks. */
export const Logo = ({ size = 26, open = false }: { size?: number; open?: boolean }) => (
  <span className="inline-flex text-(--foreground)">
    <Mark small open={open} size={size} />
  </span>
);

/** Every page gets the open project (inside a Secret Management project) and a way to show a note in the top bar. */
/** `sub` is whatever follows the page in the address, e.g. the id of the item whose detail view is open. */
export interface PageProps {
  project?: string;
  sub?: string;
  say: (note: string) => void;
  /** The console's agents with its own block and unblock, for a page that offers them (Connect AI tools). */
  agents?: { list: Agent[]; block: (name: string, end: BlockEnd) => void; unblock: (name: string) => void };
  /** On a project's page, for one that makes secrets of its own. */
  secrets?: PageSecrets;
}
/** The console's list of secrets, as a project's page may use it. */
export interface PageSecrets {
  /** Puts a secret the page just made in the list, so other pages know it without a reload. */
  add: (s: { id: string; env: string; name: string; restricted?: boolean }) => void;
  /** Opens Give access with one secret chosen. It has to be in the list. */
  give: (id: string) => void;
}
export type Pages = Record<string, ComponentType<PageProps>>;

/**
 * On a page with tabs the shell draws the page's title and the tabs; this holds the page's and the open tab's names.
 * A page's Head under the tabs is then the tab's header: level 2, and without a title that only repeats one of them.
 */
export const UnderTabs = createContext<string[] | null>(null);

/**
 * Page title and the page's main action(s) on the right. An icon, such as a server's logo, sits left of the
 * title on its line. `tools` (a filter bar, an environment switch) sit right of the title, before the actions.
 */
export const Head = ({
  title,
  icon,
  tools,
  children,
}: {
  title: string;
  icon?: ReactNode;
  tools?: ReactNode;
  children?: ReactNode;
}) => {
  const tabs = useContext(UnderTabs);
  const repeats = tabs?.some((t) => t.toLowerCase() === title.toLowerCase());
  const actions = children && (
    // One box for the actions, so a setup tour can point at them.
    <span data-tour="actions" className="inline-flex flex-wrap items-center gap-3">
      {children}
    </span>
  );
  if (!icon && !tools)
    return (
      <PageHeader title={repeats ? undefined : title} level={tabs ? 2 : 1}>
        {actions}
      </PageHeader>
    );
  // The kit's header takes a plain title, so with an icon or tools the same markup is built here.
  const Heading = tabs ? "h2" : "h1";
  return (
    <div data-slot="page-header" data-level={tabs ? 2 : 1} className="ls-screen-head">
      {repeats ? null : (
        <div>
          <div className="flex items-center gap-3">
            {icon && (
              <span data-slot="page-icon" className="flex shrink-0">
                {icon}
              </span>
            )}
            <Heading>{title}</Heading>
          </div>
        </div>
      )}
      {tools && <div className="ls-head-tools flex flex-wrap items-center gap-3">{tools}</div>}
      {actions}
    </div>
  );
};

/**
 * Empty state that says what is missing and what to do about it, on the kit's EmptyState. The first sentence
 * is the title and the rest the description. A search icon means nothing matched; anything else, nothing yet.
 */
export const Empty = ({ icon, children }: { icon: IconName; children: ReactNode }) => {
  const [first, ...rest] = Children.toArray(children);
  const cut = typeof first === "string" ? first.indexOf(". ") : -1;
  return (
    <EmptyState
      size="compact"
      kind={icon === "search" ? "no-results" : "first-use"}
      icon={<Icon name={icon} />}
      title={cut < 0 ? first : (first as string).slice(0, cut + 1)}
    >
      {cut < 0 ? (rest.length ? rest : null) : [(first as string).slice(cut + 2), ...rest]}
    </EmptyState>
  );
};

/** The kit's switch has a keyhole on its bolt. Only a switch about a secret or a password keeps it (`keyed`). */
export const Switch = ({
  label,
  checked,
  disabled,
  keyed = false,
  onChange,
}: {
  label: string;
  checked: boolean;
  disabled?: boolean;
  keyed?: boolean;
  onChange: (on: boolean) => void;
}) => (
  <KitSwitch
    aria-label={label}
    checked={checked}
    disabled={disabled}
    data-plain={keyed ? undefined : ""}
    onCheckedChange={onChange}
  />
);

/**
 * Data shared by several pages. Lives outside React, so it survives moving between pages (each page
 * remounts on navigation). `const useCerts = createStore(SEED)`, then `const [certs, setCerts] = useCerts()`.
 */
/** A change that did not happen: an error toast, never the success one, so a failure cannot read as "saved". */
export const warn = (message: string) => {
  if (message) toast.error(message);
};

/** A change that was kept and waits for approval: said as what it is, neither done nor failed. */
export const sentForApproval = (what: string, project: string, id?: string | number) =>
  toast.info("Sent for approval", {
    id,
    description: `${what} once it is approved. Nothing changed yet.`,
    action: {
      label: "Approvals",
      onClick: () => (location.hash = `#/secrets/${encodeURIComponent(project)}/approvals`),
    },
  });

export function createStore<T>(initial: T) {
  let state = initial;
  const subs = new Set<() => void>();
  const set = (next: T | ((s: T) => T)) => {
    state = typeof next === "function" ? (next as (s: T) => T)(state) : next;
    subs.forEach((f) => f());
  };
  const subscribe = (f: () => void) => {
    subs.add(f);
    return () => {
      subs.delete(f);
    };
  };
  // `.set` and `.get` are for code outside React: live.ts fills a store before the first render.
  return Object.assign(() => [useSyncExternalStore(subscribe, () => state), set] as const, { set, get: () => state });
}

/** A detail page's trail: the list it came from (with its address), then the item, as `[label, href?]`. */
export type Trail = [label: string, href?: string][];

/**
 * Set by the Console: a detail page's trail goes into the top bar's breadcrumb, one layer below the page, and the
 * page's tabs give way to the detail's own (one tab area per page, never tabs under tabs: AGENTS.md, UI rules).
 */
export const DetailTrail = createContext<((t: Trail | null) => void) | null>(null);

/**
 * Trail of a detail page: `<Crumbs trail={[["Certificates", "#/app/certs/certificates"], ["api.acme.example"]]} />`.
 * Inside the console it adds a layer to the top bar's breadcrumb and draws nothing here; on its own (a test, a page
 * outside the shell) it draws the trail in place.
 */
export const Crumbs = ({ trail }: { trail: Trail }) => {
  const shell = useContext(DetailTrail);
  const key = JSON.stringify(trail);
  useLayoutEffect(() => {
    if (!shell) return;
    shell(JSON.parse(key) as Trail);
    return () => shell(null);
  }, [shell, key]);
  if (shell) return null;
  return (
    <Breadcrumb className="mb-3.5">
      <BreadcrumbList>
        {/* The separator is an item of the list of its own, beside the items (an <li> never holds another). */}
        {trail.map(([label, href], i) => (
          <Fragment key={`${i}:${label}`}>
            {i > 0 && <BreadcrumbSeparator />}
            <BreadcrumbItem>
              {href ? <BreadcrumbLink href={href}>{label}</BreadcrumbLink> : <BreadcrumbPage>{label}</BreadcrumbPage>}
            </BreadcrumbItem>
          </Fragment>
        ))}
      </BreadcrumbList>
    </Breadcrumb>
  );
};

/**
 * Says that a page shows one project only, when the header's switcher has one picked, with the way back to all of them:
 * the pick is remembered, so without it a page reads as empty when it is only narrowed.
 */
export function ScopeNote({ what }: { what: string }) {
  const { project, pick } = useScope();
  if (!project) return null;
  return (
    <p className="m-0 mb-4 flex flex-wrap items-center gap-x-2 text-[13px] text-muted-foreground" role="note">
      <span>
        Only the {what} of <b className="font-medium text-foreground">{project}</b> are shown.
      </span>
      <Button variant="link" size="sm" type="button" className="h-auto p-0" onClick={() => pick("all")}>
        Show all projects
      </Button>
    </p>
  );
}

/** A section heading with a quiet count or action beside it. `inset` lines it up with the overview's list rows. */
export function SectionHead({
  children,
  spaced,
  inset,
  top,
}: {
  children: ReactNode;
  spaced?: boolean;
  inset?: boolean;
  top?: number;
}) {
  return (
    <div
      className={cn(
        "flex items-baseline gap-2.5 mb-3 [&_h2]:m-0 [&_h2]:text-base [&_h2]:leading-[22px] [&_h2]:font-semibold [&_h2]:tracking-[-0.01em] [&_.n]:text-[13px] [&_.n]:text-muted-foreground",
        spaced && "mt-8",
        inset && "mb-1.5 px-2.5",
      )}
      style={top === undefined ? undefined : { marginTop: top }}
    >
      {children}
    </div>
  );
}

/**
 * The logo an agent shows: its profile's logo or client, else Claude's mark for an agent from before profiles. An
 * agent with a profile and no known client (an agent identity, say) gets the neutral icon of its type.
 */
export const agentLogoOf = (a?: {
  icon?: string;
  profile?: { logo?: string | null; product?: string | null } | null;
}): string | null =>
  a?.profile?.logo ?? a?.profile?.product ?? (!a?.profile && a?.icon === "s_claude" ? "claude" : null);

/** The bar under a settings form while something in it is not saved, naming what. It stays in view as the page scrolls. */
export const SettingsBar = (p: SaveBarProps) =>
  p.changed.length > 0 && (
    // The bar's own tint is see-through in the dark theme: the page scrolls under it, so it gets a solid ground.
    <div className="sticky bottom-4 z-10 rounded-xl bg-background shadow-md">
      <SaveBar className="rounded-xl border" {...p} />
    </div>
  );

/** The settings in `labels` that differ between `now` and `saved`, by name. */
export const changedIn = <T extends object>(labels: Record<keyof T, string>, now: T, saved: T) =>
  (Object.keys(labels) as (keyof T)[])
    .filter((k) => JSON.stringify(now[k]) !== JSON.stringify(saved[k]))
    .map((k) => labels[k]);

/** "3h ago" for a moment in seconds, with the exact time, in the viewer's zone and UTC, on a click. */
export const When = ({ at }: { at: number | null | undefined }) =>
  at ? <TimeStamp className="whitespace-nowrap" at={at * 1000} /> : <>never</>;
