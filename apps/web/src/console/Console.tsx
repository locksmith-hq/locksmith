import { Wordmark } from "@locksmith-hq/ui/wordmark";
import {
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
} from "@locksmith-hq/ui/sidebar";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Tabs, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { Badge } from "@locksmith-hq/ui/badge";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Label } from "@locksmith-hq/ui/label";
import { Card } from "@locksmith-hq/ui/card";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Input } from "@locksmith-hq/ui/input";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Dropdown, Option } from "../Dropdown";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Fragment, useContext, useEffect, useState } from "react";
import { Bell, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Toaster } from "@locksmith-hq/ui/sonner";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { RowMenu } from "./RowMenu";
import { Icon, Logo, SectionHead, TabBusy, TabLoader, warn, type IconName } from "./kit";
import { Loader as KitLoader } from "@locksmith-hq/ui/loader";
import * as seed from "./data";
import { signOut } from "./auth";
import { hasOlderEvents, startWorkspace, switchOrg, write } from "./live";
import { paid } from "./paid";
import { ProjectEnvironments } from "./ProjectEnvironments";
import { Environments } from "./Environments";
import { PlanAndBilling } from "./PlanAndBilling";
import { Settings } from "./Settings";
import { WorkspaceIcon } from "./WorkspaceIcon";
import { type Appearance, useAppearance } from "./appearance";
import { Upgrade } from "./Upgrade";
import { liveReady, pageFor } from "./pages";
import { useSecrets } from "./pages/gateway-data";
import { useNotices } from "./pages/platform-store";
import {
  GateBadge,
  Locked,
  PlanContext,
  gateOf,
  lacks,
  planOf as limitsOf,
  useLocked,
  bestPlan,
  workspaceCap,
  type PlanId,
} from "./plans";
import { PRODUCT_ICON } from "./pages/platformNotify";
import "./settings.css";
import { NOW } from "./kit";
import { type Agent, type Secret, type Session } from "./data";

const pad = (n: number) => String(n).padStart(2, "0");
const clock = (ts: number) => {
  const d = new Date(ts * 1000);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
const plural = (n: number, w: string) => `${n} ${n === 1 ? w : `${w}s`}`;
const ago = (ts: number | null) => {
  if (ts === null) return "never";
  const s = NOW - ts;
  return s < 60
    ? "just now"
    : s < 3600
      ? `${Math.floor(s / 60)}m ago`
      : s < 86400
        ? `${Math.floor(s / 3600)}h ago`
        : `${Math.floor(s / 86400)}d ago`;
};
const left = (s: number) => (s < 60 ? `${s}s` : `${Math.floor(s / 60)}m`);
const until = (ts: number | null) =>
  ts === null
    ? "no expiry"
    : ts - NOW < 86400
      ? `expires in ${Math.ceil((ts - NOW) / 3600)}h`
      : `expires in ${Math.ceil((ts - NOW) / 86400)}d`;
const EXPIRY: [string, number | null][] = [
  ["1 hour", 3600],
  ["8 hours", 8 * 3600],
  ["7 days", 7 * 86400],
  ["No expiry", null],
];

function useRoute() {
  const read = () => location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const [r, setR] = useState(read);
  useEffect(() => {
    const f = () => setR(read());
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  return r;
}

const APPEARANCE: [Appearance, string, IconName][] = [
  ["system", "System", "monitor"],
  ["light", "Light", "sun"],
  ["dark", "Dark", "moon"],
];
const Chevrons = () => (
  <svg
    className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round] sel"
    viewBox="0 0 16 16"
    aria-hidden="true"
  >
    <path d="M5 6.5l3-3 3 3M5 9.5l3 3 3-3" />
  </svg>
);
const Check = () => (
  <svg
    className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round] tick"
    viewBox="0 0 16 16"
    aria-hidden="true"
  >
    <path d="M3.5 8.5l3 3 6-7" />
  </svg>
);
// How a notification's level reads in the bell menu: the tint of its icon and, when it needs someone, a word.
const LEVEL = {
  urgent: {
    tile: "bg-(--destructive-weak) text-(--destructive-text)",
    word: "Urgent",
    tone: "text-(--destructive-text)",
  },
  action: { tile: "bg-(--warning-weak) text-(--warning-text)", word: "Needs action", tone: "text-(--warning-text)" },
  info: { tile: "bg-muted text-muted-foreground", word: "", tone: "" },
} as const;

/** The bell in the top bar: the newest notifications at a glance. The full text is one click away, in the center. */
function NoticeMenu() {
  const [notices, setNotices] = useNotices();
  const [open, setOpen] = useState(false);
  const unread = notices.filter((n) => !n.read).length;
  const latest = [...notices].sort((a, b) => b.at - a.at).slice(0, 5);
  // Connected, the API records the read first; on sample data only the page changes.
  const read = (id?: string) =>
    write(
      (r) => r.readNotices(id),
      () => setNotices((ns) => ns.map((n) => (!id || n.id === id ? { ...n, read: true } : n))),
      () => undefined,
    );
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="icon-sm"
          className="relative"
          aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
          title="Notifications"
        >
          <Bell />
          {unread > 0 && <span className="bell-n">{unread}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-88 gap-0 p-0">
        <div className="flex items-center gap-2 px-4 pt-3 pb-2">
          <b className="text-(length:--font-size-lg)">Notifications</b>
          {unread > 0 && <Badge>{unread} new</Badge>}
          <Button variant="link" size="sm" className="ml-auto" disabled={!unread} onClick={() => read()}>
            Mark all read
          </Button>
        </div>
        {latest.length ? (
          <ul className="flex flex-col gap-0.5 px-2 pb-2">
            {latest.map((n) => {
              const level = LEVEL[n.level];
              return (
                <li key={n.id}>
                  <a
                    href={`#/notifications/${n.id}`}
                    className="flex items-center gap-3 rounded-md px-2 py-2 hover:bg-(--state-hover)"
                    onClick={() => {
                      read(n.id);
                      setOpen(false);
                    }}
                  >
                    <span className={`grid size-8 shrink-0 place-items-center rounded-md ${level.tile}`}>
                      <Icon name={PRODUCT_ICON[n.product] ?? "alert"} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className={`block truncate ${n.read ? "text-muted-foreground" : "font-semibold"}`}>
                        {n.title}
                      </span>
                      <span className="block truncate text-(length:--font-size-xs) text-muted-foreground">
                        {level.word && <span className={`font-semibold ${level.tone}`}>{level.word} · </span>}
                        {n.product} · {ago(n.at)}
                      </span>
                    </span>
                    {!n.read && (
                      <span className="size-2 shrink-0 rounded-full bg-brand">
                        <span className="sr-only">Unread</span>
                      </span>
                    )}
                  </a>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="px-4 py-8 text-center text-muted-foreground">You are all caught up.</p>
        )}
        <div className="border-t p-2">
          <Button asChild variant="outline" size="sm" className="w-full">
            <a href="#/notifications" onClick={() => setOpen(false)}>
              View all notifications
            </a>
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** A workspace-style selector: a kit Popover on a quiet button. The menu body is given a way to shut it. */
function Selector({
  className,
  title,
  summary,
  children,
}: {
  className?: string;
  title: string;
  summary: React.ReactNode;
  children: (shut: () => void) => React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className={className ? `ws ${className}` : "ws"}>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button variant="ghost" className="org" title={title}>
            {summary}
          </Button>
        </PopoverTrigger>
        <PopoverContent align="start" className="ws-menu">
          {children(() => setOpen(false))}
        </PopoverContent>
      </Popover>
    </div>
  );
}

const me = seed.members[0]!;
const AppearanceSeg = ({ value, set }: { value: Appearance; set: (a: Appearance) => void }) => (
  <ToggleGroup type="single" value={String(value)} aria-label="Appearance" className="w-full">
    {APPEARANCE.map(([v, label, icon]) => (
      <ToggleGroupItem key={v} title={`Appearance: ${label}`} size="sm" value={String(v)} onClick={() => set(v)}>
        <Icon name={icon} />
        {label}
      </ToggleGroupItem>
    ))}
  </ToggleGroup>
);

function Account({ appearance, setAppearance }: { appearance: Appearance; setAppearance: (a: Appearance) => void }) {
  return (
    <section>
      <Head title="User settings" sub="These follow you across every workspace you belong to." />
      <Card variant="panel" className="panel form mb-4">
        <form className="contents" onSubmit={(e) => e.preventDefault()}>
          <h2>Profile</h2>
          <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4">
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              Name
              <Input defaultValue={me.name} autoComplete="name" />
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              Email
              <Input defaultValue={me.email} readOnly style={{ width: 260 }} />
            </Label>
            <Button variant="outline" type="submit">
              Save
            </Button>
            <span />
          </div>
        </form>
      </Card>
      <Card variant="panel" className="panel form mb-4">
        <h2>Appearance</h2>
        <p className="text-muted-foreground">System follows your computer's light or dark setting.</p>
        <div style={{ maxWidth: 280, marginTop: 12 }}>
          <AppearanceSeg value={appearance} set={setAppearance} />
        </div>
      </Card>
      <Card variant="panel" className="panel block">
        <h2>Sign out</h2>
        <p className="text-muted-foreground">Ends this browser's session. Agents and their grants are not affected.</p>
        <Button variant="outline" type="button" style={{ marginTop: 12 }} onClick={signOut}>
          Sign out
        </Button>
      </Card>
    </section>
  );
}

/** A product stops being "Planned" once its first page exists, either built in or in ./pages. */
const built = (p: seed.Product) => {
  if (p.href) return true;
  const first = `${p.id}/${seed.spaces[p.id]?.[0]?.[0]}`;
  return !!pageFor(first) && (!seed.live.on || liveReady(first));
};
/** The wordmark: the product's own typeface in spaced capitals. */
const Word = () => <Wordmark size={18} />;

/** Loading state: the small mark, its dial turning one notch at a time while the bolts draw in and out (all CSS). */
const Loader = () => <KitLoader className="page-loader" />;
// The pages whose tabs are part of the page: moving between them keeps the heading and the tabs in place.
const TABBED = new Set(["members", "mcp", "notifications"]);

/** Picks who the console is working for: one person, or an organization with members and teams. */
/** Said where a workspace would be added once the plan's limit is reached, with the way past it. */
function WorkspaceLimit({ limit }: { limit: { best: PlanId; cap: number } }) {
  return (
    <p className="text-muted-foreground">
      {limit.best === "Free" ? (
        <>
          The Free plan has {plural(limit.cap, "workspace")}. <a href="#/upgrade">Upgrade</a> for up to{" "}
          {workspaceCap("Team")}.
        </>
      ) : (
        <>
          The {limit.best} plan has up to {limit.cap} workspaces.{" "}
          <a href="mailto:sales@locksmith.example">Talk to us</a> for more.
        </>
      )}
    </p>
  );
}

function Workspace({ at, limit }: { at: number; limit: { best: PlanId; cap: number } | null }) {
  const w = seed.workspaces[at]!;
  return (
    <Selector
      title="Switch workspace"
      summary={
        <>
          <WorkspaceIcon w={w} />
          <span>
            {w.name}
            {/* The personal workspace is called "Personal" by the API: no need to say it twice. */}
            {w.name !== (w.org ? "Organization" : "Personal") && <small>{w.org ? "Organization" : "Personal"}</small>}
          </span>
          <Chevrons />
        </>
      }
    >
      {(shut) => (
        <>
          {seed.workspaces.map((x, i) => (
            <Button
              variant="ghost"
              key={x.name}
              type="button"
              aria-current={i === at || undefined}
              onClick={() => {
                // On sample data each workspace is its own account: switching asks to sign in to it. A real
                // person's organizations share one sign-in, so the console just opens the other one.
                if (i !== at && !switchOrg(i)) location.hash = `#/switch/${i}`;
                shut();
              }}
            >
              <WorkspaceIcon w={x} />
              <span>
                {x.name}
                <small>{x.sub}</small>
              </span>
              {i === at && <Check />}
            </Button>
          ))}
          {limit ? (
            <div className="ws-limit">
              <WorkspaceLimit limit={limit} />
            </div>
          ) : (
            <a href="#/welcome" onClick={shut}>
              <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                <Icon name="plus" />
              </span>
              New workspace
            </a>
          )}
        </>
      )}
    </Selector>
  );
}

interface Acl {
  viewer: (typeof seed.members)[number];
  isAdmin: boolean;
  pm: typeof seed.projectMembers;
  setPm: React.Dispatch<React.SetStateAction<typeof seed.projectMembers>>;
  roleIn: (projectId: string) => seed.ProjectRole | undefined;
  /** Sample data only: look at the console as another member to see what they would see. */
  preview: (memberIndex: number) => void;
}

interface Db {
  sessions: Session[];
  secrets: Secret[];
  agents: Agent[];
  paused: boolean;
  revoke: (ids: string[]) => void;
  pause: () => void;
  resume: () => void;
  setSecrets: React.Dispatch<React.SetStateAction<Secret[]>>;
  setAgents: React.Dispatch<React.SetStateAction<Agent[]>>;
  say: (note: string) => void;
}

export function Console() {
  const route = useRoute();
  const [appearance, setAppearance] = useAppearance();
  const [sessions, setSessions] = useState(seed.sessions);
  // One copy of secrets and grants for the whole console, shared with the Grants, Policies and Overview pages.
  const [secrets, setSecrets] = useSecrets();
  const [agents, setAgents] = useState(seed.agents);
  const [paused, setPaused] = useState(seed.agentPause.on);
  // A short confirmation after an action ("Saved X"): a toast in the corner, never text in the top bar.
  const say = (note: string) => {
    if (note) toast.success(note);
  };
  const [at, setAt] = useState(startWorkspace);
  const ws = seed.workspaces[at]!;
  const live = sessions.filter((s) => s.state === "active");
  const page = route[0] ?? "home";
  // Folded sidebar: an icon-only rail. Remembered per browser; the page works the same if storage is blocked.
  const [brandHover, setBrandHover] = useState(false);
  const [folded, setFolded] = useState(() => {
    try {
      return localStorage.getItem("locksmith.console.folded") === "1";
    } catch {
      return false;
    }
  });
  const fold = () =>
    setFolded((f) => {
      try {
        localStorage.setItem("locksmith.console.folded", f ? "0" : "1");
      } catch {
        /* keep it for this page only */
      }
      return !f;
    });
  // shortcut: the console has no data to wait for, so every page change waits a fixed second to show the loading state (?load=5000 tries a slow one).
  const where = route.join("/");
  // On a page with tabs of its own, a change of tab reloads only what is under the tabs (TabLoader), not the page.
  // Beyond the page itself (the toggle of environments, a filter), a change of route is not a new page either:
  // a project page is secrets/<project>/<tab>, an Agent Gateway page access/<tab>.
  const whole = TABBED.has(route[0] ?? "") ? route[0]! : route.slice(0, route[0] === "access" ? 2 : 3).join("/");
  const [loaded, setLoaded] = useState({ whole: "", where: "" });
  useEffect(() => {
    const t = setTimeout(
      () => setLoaded({ whole, where }),
      Number(new URLSearchParams(location.search).get("load")) || 1000,
    );
    return () => clearTimeout(t);
  }, [whole, where]);
  // For the phone layout (console.css), where a table's rows stack: each cell carries its column's heading.
  // shortcut: read from the rendered table, so every page's table gets it without changes; move it into the
  // kit's Table if another app needs the same.
  useEffect(() => {
    const main = document.querySelector("main");
    if (!main) return;
    const label = () => {
      for (const table of main.querySelectorAll("table")) {
        const heads = [...table.querySelectorAll("thead th")].map((th) => th.textContent?.trim() ?? "");
        for (const row of table.querySelectorAll("tbody tr"))
          [...row.children].forEach((cell, i) => {
            const text = i > 0 && row.children.length === heads.length ? heads[i] : "";
            if (text && cell.getAttribute("data-label") !== text) cell.setAttribute("data-label", text);
          });
      }
    };
    label();
    const seen = new MutationObserver(label);
    seen.observe(main, { childList: true, subtree: true });
    return () => seen.disconnect();
  }, []);
  const unread = useNotices()[0].filter((n) => !n.read).length;
  const HubPage = pageFor(`hub/${page}`);
  // One subscription per workspace. shortcut: a real organization's plan is not read yet, so each shows Free.
  const [planOf, setPlanOf] = useState<PlanId[]>(() =>
    seed.live.on ? seed.workspaces.map(() => "Free") : ["Free", "Team"],
  );
  // The account's best plan sets how many workspaces it may have (Free 1, Team 3, Enterprise by arrangement).
  const best = bestPlan(planOf);
  const wsCap = workspaceCap(best);
  const wsLimit = wsCap !== null && seed.workspaces.length >= wsCap ? { best, cap: wsCap } : null;
  const gate = gateOf(route); // the feature this address needs, when it is not in every plan
  const Billing = paid.billing ?? PlanAndBilling; // the billing module replaces the open page when a build has it
  const [viewerAt, preview] = useState(0);
  const [pm, setPm] = useState(seed.projectMembers);
  const viewer = seed.members[viewerAt]!;
  const isAdmin = viewer.role === "Owner" || viewer.role === "Admin";
  const acl: Acl = {
    viewer,
    isAdmin,
    pm,
    setPm,
    preview,
    roleIn: (pid) => (isAdmin ? "Admin" : pm[pid]?.[viewer.email]),
  };
  // A project the viewer cannot open is treated exactly like one that does not exist.
  const proj = page === "secrets" ? seed.projects.find((p) => p.id === route[1] && acl.roleIn(p.id)) : undefined;
  const own = proj ? secrets.filter((x) => x.project === proj.id) : secrets;
  // A product is its own space with its own sidebar. Secrets needs a project first; planned products only have placeholders.
  const product =
    page === "access"
      ? "access"
      : proj
        ? "secrets"
        : page === "app" && seed.spaces[route[1] ?? ""]
          ? route[1]!
          : undefined;
  // The product's own front door (no project open yet): Projects and Secret sharing.
  const lobby = !product && (page === "secrets" || page === "sharing" || page === "sm");
  const lobbyTab = page === "secrets" ? "secrets" : page === "sharing" ? "sharing" : (route[1] ?? "");
  const crumbProduct = product ?? (lobby ? "secrets" : undefined);
  // The project scope (ScopeSwitch): one project the viewer can open, or "all". Projects belong to the workspace,
  // not to a product, so the scope sits in the header and every product reads it. Secret Management carries it in
  // the address; elsewhere it is remembered per workspace. Someone in exactly one project is simply in it.
  const visible = seed.projects.filter((p) => acl.roleIn(p.id));
  const only = visible.length === 1 && !isAdmin ? visible[0]!.id : null;
  const scopeKey = `locksmith.console.scope.${ws.name}`;
  const [saved, setSaved] = useState(() => {
    try {
      return localStorage.getItem(scopeKey) ?? "all";
    } catch {
      return "all";
    }
  });
  const scope = only ?? proj?.id ?? (visible.some((p) => p.id === saved) ? saved : "all");
  const pickScope = (s: string) => {
    try {
      localStorage.setItem(scopeKey, s);
    } catch {
      // private window: the choice lasts for this page only
    }
    setSaved(s);
    if (page === "secrets" || lobby)
      location.hash = s === "all" ? "#/secrets" : `#/secrets/${s}/${proj ? tab : "secrets"}`;
  };
  // Secret Management with one project in scope opens that project.
  useEffect(() => {
    if (page === "secrets" && !route[1] && scope !== "all") location.replace(`#/secrets/${scope}`);
  }, [page, route[1], scope]);
  // Members and Settings of a project are for its admins only.
  const items = (product ? seed.spaces[product]! : []).filter(
    ([t]) =>
      !proj || !["members", "machines", "environments", "settings"].includes(t) || acl.roleIn(proj.id) === "Admin",
  );
  const base = product === "access" ? "#/access" : product === "secrets" ? `#/secrets/${route[1]}` : `#/app/${product}`;
  const tab = (product === "access" ? route[1] : route[2]) ?? items[0]?.[0] ?? "";
  const link = (id: string, label: string, icon: IconName, count?: number) => (
    <SidebarMenuItem key={id}>
      <SidebarMenuButton asChild>
        <a
          href={`#/${id}`}
          title={label}
          aria-current={route.join("/").startsWith(id) || (id === "home" && !route.length) ? "page" : undefined}
        >
          <Icon name={icon} />
          {label}
          {count !== undefined && (
            <span className="count ml-auto text-xs font-medium text-muted-foreground">{count}</span>
          )}
        </a>
      </SidebarMenuButton>
    </SidebarMenuItem>
  );

  // The page's copy marks the sessions revoked; connected, the API revokes their tokens first and the rows still live
  // are read back (with "Revoke all" it revokes every live session, also ones reported since the page loaded).
  const ended = (ids: string[]) => (s: Session) =>
    ids.includes(s.id) ? { ...s, state: "revoked" as const, endedAt: NOW } : s;
  const revoke = (ids: string[]) => {
    const all = live.length > 0 && live.every((s) => ids.includes(s.id));
    write(
      (r) => r.revokeSessions(ids, all),
      (now) => {
        setSessions((ss) => {
          const marked = ss.map(ended(ids));
          if (!now) return marked;
          const fresh = new Set(now.map((s) => s.id));
          // Keep the ended rows shown under "Recently ended", replace the live ones with what the API lists.
          return [...now, ...marked.filter((s) => s.state !== "active" && !fresh.has(s.id))];
        });
        say(`Revoked ${plural(ids.length, "session")}. Agents are refused within 10 seconds.`);
      },
      warn,
    );
  };
  const pause = () =>
    write(
      (r) => r.pauseAgents(true),
      () => {
        setSessions((ss) => ss.map(ended(live.map((s) => s.id))));
        setPaused(true);
        say("Agents paused. Every agent is refused within 10 seconds.");
      },
      warn,
    );
  const resume = () =>
    write(
      (r) => r.pauseAgents(false),
      () => {
        setPaused(false);
        say("Agents resumed");
      },
      warn,
    );
  // Connected, the Sessions page reads the live sessions again every 15 seconds while it is open.
  const onSessions = product === "access" && tab === "sessions";
  useEffect(() => {
    if (!seed.live.on || !onSessions) return;
    const t = setInterval(
      () =>
        write(
          (r) => r.sessions(),
          (now) =>
            now &&
            setSessions((ss) => {
              const fresh = new Set(now.map((s) => s.id));
              return [...now, ...ss.filter((s) => s.state !== "active" && !fresh.has(s.id))];
            }),
          () => {}, // a missed refresh keeps what is shown; the next one tries again
        ),
      15_000,
    );
    return () => clearInterval(t);
  }, [onSessions]);
  const db: Db = { sessions, secrets, agents, paused, revoke, pause, resume, setSecrets, setAgents, say };

  return (
    <PlanContext value={planOf[at]!}>
      <div className="app grid h-screen grid-cols-[220px_minmax(0,1fr)]" data-folded={folded || undefined}>
        <aside className="side flex flex-col gap-5 overflow-auto border-r border-border bg-sidebar px-3 py-3.5">
          <SidebarProvider className="contents">
            <a
              className="brand flex h-7 items-center gap-2.5 px-1.5 text-[15px] font-bold tracking-[-0.01em]"
              href="#/home"
              aria-label="Locksmith home"
              onMouseEnter={() => setBrandHover(true)}
              onMouseLeave={() => setBrandHover(false)}
            >
              <Logo size={36} open={brandHover} />
              <Word />
            </a>
            {product ? (
              <>
                <nav
                  className="nav flex flex-col gap-0.5"
                  aria-label={seed.products.find((x) => x.id === product)!.name}
                >
                  <SidebarMenu>
                    {items.map(([t, label, icon, group], i) => (
                      <Fragment key={t}>
                        {group && group !== items[i - 1]?.[3] && (
                          <SidebarGroupLabel asChild>
                            <li className="nav-h">{group}</li>
                          </SidebarGroupLabel>
                        )}
                        <SidebarMenuItem>
                          <SidebarMenuButton asChild>
                            <a href={`${base}/${t}`} title={label} aria-current={tab === t ? "page" : undefined}>
                              <Icon name={icon} />
                              {label}
                              {t === "secrets" && (
                                <span className="count ml-auto text-xs font-medium text-muted-foreground">
                                  {own.length}
                                </span>
                              )}
                              {product === "access" && t === "sessions" && (
                                <span className="count ml-auto text-xs font-medium text-muted-foreground">
                                  {live.length}
                                </span>
                              )}
                            </a>
                          </SidebarMenuButton>
                        </SidebarMenuItem>
                      </Fragment>
                    ))}
                  </SidebarMenu>
                </nav>
              </>
            ) : lobby ? (
              <nav className="nav flex flex-col gap-0.5" aria-label="Secret Management">
                <SidebarMenu>
                  {seed.spaces["secrets-lobby"]!.map(([t, label, icon]) => (
                    <SidebarMenuItem key={t}>
                      <SidebarMenuButton asChild>
                        <a
                          href={t === "secrets" ? "#/secrets" : t === "sharing" ? "#/sharing" : `#/sm/${t}`}
                          title={label}
                          aria-current={lobbyTab === t ? "page" : undefined}
                        >
                          <Icon name={icon} />
                          {label}
                          {t === "secrets" && (
                            <span className="count ml-auto text-xs font-medium text-muted-foreground">
                              {secrets.filter((x) => visible.some((p) => p.id === x.project)).length}
                            </span>
                          )}
                        </a>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  ))}
                </SidebarMenu>
              </nav>
            ) : (
              <>
                <nav className="nav flex flex-col gap-0.5" aria-label="Main">
                  <SidebarMenu>
                    {link("home", "Home", "grid")}
                    {link("notifications", "Notifications", "alert", unread || undefined)}
                    {link("integrations", "Integrations", "s_code")}
                    {link("mcp", "MCP", "s_terminal")}
                    {isAdmin && (
                      <>
                        <SidebarGroupLabel asChild>
                          <li className="nav-h">Administration</li>
                        </SidebarGroupLabel>
                        {ws.org && link("members", "User Management", "sessions", seed.members.length)}
                        {link("billing", "Plan and billing", "clock")}
                        {link("projects", "Projects", "s_folder")}
                        {link("environments", "Environments", "s_layers")}
                        {link("settings", "Settings", "s_window")}
                      </>
                    )}
                  </SidebarMenu>
                </nav>
              </>
            )}
            <div className="side-foot mt-auto flex flex-col gap-3">
              <Selector
                className="user"
                title={`${me.name}, your account`}
                summary={
                  <>
                    <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                      {me.name[0]}
                    </span>
                    <span>
                      {me.name.split(" ")[0]} <Badge className="tier">{planOf[at]}</Badge>
                      <small>{me.email}</small>
                    </span>
                    <Chevrons />
                  </>
                }
              >
                {(shut) => (
                  <>
                    <a href="#/account" onClick={shut}>
                      <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                        <Icon name="sessions" />
                      </span>
                      User settings
                    </a>
                    <AppearanceSeg value={appearance} set={setAppearance} />
                    <Button variant="ghost" type="button" onClick={signOut}>
                      <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                        <Icon name="power" />
                      </span>
                      Sign out
                    </Button>
                  </>
                )}
              </Selector>
            </div>
          </SidebarProvider>
        </aside>

        <div className="work min-w-0 overflow-auto">
          <header
            className="sticky top-0 z-[2] flex min-h-[60px] flex-wrap items-center gap-3 border-b border-border bg-[color-mix(in_srgb,var(--background)_92%,transparent)] px-7 py-2.5 backdrop-blur-[8px] min-[861px]:flex-nowrap max-[860px]:px-4"
            aria-label={proj ? "Project" : "Workspace"}
            data-paused={paused}
          >
            <Button
              variant="ghost"
              type="button"
              className="fold"
              aria-pressed={folded}
              aria-label={folded ? "Show sidebar" : "Hide sidebar"}
              title={folded ? "Show sidebar" : "Hide sidebar"}
              onClick={fold}
            >
              <svg
                className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round]"
                viewBox="0 0 16 16"
                aria-hidden="true"
              >
                <rect x="2" y="3" width="12" height="10" rx="1.75" />
                <path d="M6 3v10" />
              </svg>
            </Button>
            <nav className="crumbbar" aria-label="Breadcrumb">
              {/* Workspace / project, as in Vercel or Infisical: the project scope comes first, then the product. */}
              {(isAdmin || visible.length > 0) && (
                <ScopeSwitch scope={scope} projects={visible} all={!only} pick={pickScope} canCreate={isAdmin} />
              )}
              {crumbProduct && (isAdmin || visible.length > 0) && <i aria-hidden="true">/</i>}
              {crumbProduct && <ProductSwitch id={crumbProduct} />}
              {!proj && lobby && (
                <>
                  <i aria-hidden="true">/</i>
                  <span>{seed.spaces["secrets-lobby"]!.find(([t]) => t === lobbyTab)?.[1]}</span>
                </>
              )}
              {product && (
                <>
                  <i aria-hidden="true">/</i>
                  <span>{items.find(([t]) => t === tab)?.[1]}</span>
                </>
              )}
            </nav>
            <div
              className="m-0 flex min-w-0 flex-1 flex-wrap items-baseline justify-start gap-x-3 gap-y-1 max-[860px]:basis-full min-[861px]:justify-end"
              aria-live="polite"
              aria-atomic="true"
            >
              {paused && (
                <b className="inline-flex items-center gap-[7px] font-semibold text-[var(--destructive-text)]">
                  <span
                    className="size-2 -translate-y-px rounded-full border-[1.5px] border-[var(--destructive)] bg-[var(--destructive)]"
                    aria-hidden="true"
                  />
                  Agents paused
                </b>
              )}
              {paused && (
                <span className="text-[13px] text-muted-foreground">
                  <span>No token is issued until you resume</span>
                </span>
              )}
              {viewerAt !== 0 && (
                <span className="previewing">
                  Previewing as {viewer.name} · {viewer.role}
                </span>
              )}
            </div>
            <div className="flex flex-none items-center gap-1.5">
              {viewerAt !== 0 && (
                <Button variant="outline" size="sm" type="button" onClick={() => preview(0)}>
                  Stop preview
                </Button>
              )}
              {paused && (
                <Button type="button" onClick={resume}>
                  <Icon name="unlock" />
                  Resume agents
                </Button>
              )}
              <NoticeMenu />
              <Workspace at={at} limit={wsLimit} />
            </div>
          </header>
          <TabBusy value={loaded.where !== where}>
            <main className="max-w-[1240px] px-7 pt-7 pb-10" aria-busy={loaded.where !== where}>
              {loaded.whole !== whole ? (
                <Loader />
              ) : gate && (lacks(planOf[at]!, gate) || !pageFor(`secrets/${route[2]}`)) ? (
                <section>
                  <Locked feature={gate} />
                </section>
              ) : page === "secrets" ? (
                route[1] ? (
                  <Project db={db} acl={acl} id={route[1]} tab={proj ? tab : undefined} env={route[3]} />
                ) : (
                  <AllSecrets db={db} acl={acl} />
                )
              ) : page === "access" ? (
                tab === "agents" ? (
                  <Agents db={db} />
                ) : tab === "activity" ? (
                  <Activity />
                ) : tab === "sessions" ? (
                  <Overview db={db} />
                ) : (
                  <Soon id="access" tab={tab} sub={route[2]} say={say} />
                )
              ) : HubPage ? (
                <HubPage sub={route[1]} say={say} />
              ) : page === "upgrade" ? (
                <Upgrade
                  name={ws.name}
                  plan={planOf[at]!}
                  setPlan={(p) => {
                    setPlanOf((x) => x.map((v, i) => (i === at ? p : v)));
                    say(`${ws.name} is now on ${p}`);
                  }}
                />
              ) : page === "billing" ? (
                <Billing
                  ws={at}
                  name={ws.name}
                  plan={planOf[at]!}
                  setPlan={(p) => {
                    setPlanOf((x) => x.map((v, i) => (i === at ? p : v)));
                    say(`${ws.name} is now on ${p}`);
                  }}
                />
              ) : page === "projects" ? (
                <Projects db={db} acl={acl} all startNaming={route[1] === "new"} />
              ) : page === "environments" ? (
                <Environments env={route[1]} secrets={db.secrets} />
              ) : page === "settings" ? (
                <Settings key={ws.name} ws={ws} say={say} />
              ) : page === "integrations" ? (
                <Integrations say={say} />
              ) : page === "sharing" ? (
                <Sharing say={say} />
              ) : page === "sm" && route[1] === "activity" ? (
                <section>
                  <Head title="Activity" sub="What agents and people did across the projects you can open." />
                  <Log events={seed.events.filter((e) => visible.some((p) => e.target.startsWith(`${p.id}/`)))} />
                </section>
              ) : page === "sm" ? (
                <Soon id="secrets" tab={route[1]} space="secrets-lobby" sub={route[2]} say={say} />
              ) : page === "members" ? (
                <Members acl={acl} tab={route[1]} />
              ) : page === "account" ? (
                <Account appearance={appearance} setAppearance={setAppearance} />
              ) : page === "app" ? (
                <Soon id={route[1]} tab={product ? tab : undefined} sub={route[3]} say={say} />
              ) : page === "switch" ? (
                <SignInTo
                  at={Number(route[1])}
                  from={ws.name}
                  signIn={(i) => {
                    setAt(i);
                    location.hash = "#/home";
                  }}
                />
              ) : page === "welcome" ? (
                wsLimit ? (
                  <section>
                    <Head title="Create a workspace" />
                    <WorkspaceLimit limit={wsLimit!} />
                  </section>
                ) : (
                  <Welcome
                    create={(w) =>
                      write(
                        // A person has one personal workspace; what they can add is an organization.
                        (r) => (w.org ? r.createOrg(w.name) : r.unsupported("Creating another personal workspace")),
                        () => {
                          seed.workspaces.push(w);
                          setPlanOf((x) => [...x, "Free"]);
                          setAt(seed.workspaces.length - 1);
                        },
                        warn,
                      )
                    }
                  />
                )
              ) : (
                <Hub db={db} org={ws.org} name={ws.name} />
              )}
            </main>
          </TabBusy>
        </div>
      </div>
      <Toaster theme={appearance} position="bottom-right" />
    </PlanContext>
  );
}

const Head = ({ title, sub, children }: { title: string; sub?: React.ReactNode; children?: React.ReactNode }) => (
  <div className="screen-head">
    <div>
      <h1>{title}</h1>
      {sub && <p className="lede">{sub}</p>}
    </div>
    {children}
  </div>
);
function Hub({ db, org, name }: { db: Db; org: boolean; name: string }) {
  const live = db.sessions.filter((s) => s.state === "active").length;
  const stats: Record<string, [number | string, string][]> = {
    secrets: [
      [db.secrets.length, "secrets"],
      [new Set(db.secrets.map((s) => s.project + s.env)).size, "environments"],
      [seed.projects.length, "projects"],
    ],
    access: [
      [db.agents.length, "agents"],
      [live, "live sessions"],
      [db.secrets.reduce((n, s) => n + s.grants.length, 0), "grants"],
    ],
  };
  const groups = [...new Set(seed.products.map((p) => p.group))];
  return (
    <section className="hub">
      <Head
        title={org ? `${name} home` : "Your home"}
        sub={
          org
            ? "Every Locksmith product for your organization. Members and teams share this view."
            : "Every Locksmith product for your own work. Only you can see this workspace."
        }
      />
      {groups.map((g, i) => (
        <Fragment key={g}>
          {groups.length > 1 && (
            <SectionHead spaced={!!i}>
              <h2>{g}</h2>
            </SectionHead>
          )}
          <div className="hub-grid">
            {seed.products
              .filter((p) => p.group === g)
              .map((p) => (
                <a key={p.id} className="pcard" href={p.href ?? `#/app/${p.id}`} data-planned={!built(p) || undefined}>
                  <span className="pic" data-tint={p.tint}>
                    <Icon name={p.icon} />
                  </span>
                  <span className="pname">
                    {p.name}
                    {!built(p) && <Badge variant="secondary">Planned</Badge>}
                  </span>
                  <span className="pblurb">{p.blurb}</span>
                  {stats[p.id] && (
                    <span className="pstats">
                      {stats[p.id]!.map(([n, l]) => (
                        <span key={l}>
                          <b>{n}</b> {l}
                        </span>
                      ))}
                    </span>
                  )}
                </a>
              ))}
          </div>
        </Fragment>
      ))}
    </section>
  );
}

function Soon({
  id,
  tab,
  space,
  project,
  sub,
  say,
}: {
  id?: string;
  tab?: string;
  space?: string;
  project?: string;
  sub?: string;
  say: (note: string) => void;
}) {
  const p = [...seed.products, ...seed.extras].find((x) => x.id === id);
  if (!p)
    return (
      <EmptyState
        kind="no-results"
        title="No such product"
        action={
          <Button asChild variant="outline">
            <a href="#/home">Back to home</a>
          </Button>
        }
      />
    );
  const key = space ?? p.id;
  const Page = pageFor(`${key}/${tab}`);
  // Connected to the API, a page that still runs on example data says so instead of showing made-up rows.
  const offline = !!Page && seed.live.on && !liveReady(`${key}/${tab}`);
  if (Page && !offline) return <Page project={project} sub={sub} say={say} />;
  const item = seed.spaces[key]?.find(([t]) => t === tab);
  const what = item ? `${item[1]} in ${p.name}` : p.name;
  return (
    <section>
      <Head title={item ? item[1] : p.name} sub={seed.about[`${key}/${tab}`] ?? p.blurb} />
      <EmptyState
        title={offline ? `${what} is not connected to your workspace yet` : `${what} is planned and not available yet`}
      >
        {offline ? "It shows your own data once it is." : "There is nothing to set up today."}
      </EmptyState>
    </section>
  );
}

function Integrations({ say }: { say: (note: string) => void }) {
  const [rows, setRows] = useState(seed.connections);
  const [kind, setKind] = useState<seed.Kind | "All">("All");
  const [adding, setAdding] = useState(false);
  const [newKind, setNewKind] = useState<seed.Kind>("Source and CI");
  const [removing, setRemoving] = useState<string | null>(null);
  const shown = rows.filter((c) => kind === "All" || c.kind === kind);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setRows((r) => [
      ...r,
      {
        id: `c_new${r.length}`,
        kind: newKind,
        provider: String(f.get("provider")),
        name: String(f.get("name")),
        icon: "relay",
        uses: [],
        scope: String(f.get("scope")),
      },
    ]);
    say(`Connected ${f.get("name")}`);
    setAdding(false);
  };
  const remove = (c: seed.Connection) => {
    setRows((r) => r.filter((x) => x !== c));
    setRemoving(null);
    say(`Removed ${c.name}`);
  };
  return (
    <section>
      <Head
        title="Integrations"
        sub="Connections to the systems outside Locksmith. Set one up here once; each product then picks it from a list."
      >
        <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
          <Icon name="plus" />
          Add connection
        </Button>
      </Head>
      {adding && (
        <Card variant="panel" className="panel form mb-4">
          <form className="contents" onSubmit={add} aria-label="Add connection">
            <h2>Add a connection</h2>
            <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4 share">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Kind
                <Dropdown value={newKind} onChange={(e) => setNewKind(e as seed.Kind)}>
                  {seed.kinds.map((k) => (
                    <Option key={k}>{k}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                System
                <Dropdown name="provider" key={newKind}>
                  {seed.providers[newKind].map((p) => (
                    <Option key={p}>{p}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Name
                <Input name="name" required autoFocus placeholder="Staging account" autoComplete="off" />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Who may use it
                <Dropdown name="scope">
                  <Option>All projects</Option>
                  {seed.projects.map((p) => (
                    <Option key={p.id}>{p.id}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Button type="submit">Connect</Button>
              <Button variant="ghost" type="button" style={{ justifySelf: "start" }} onClick={() => setAdding(false)}>
                Cancel
              </Button>
            </div>
            <p className="hint">
              The next step signs you in to that system. Its credential is kept as a Locksmith secret and rotated like
              any other; nobody sees it here.
            </p>
          </form>
        </Card>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(kind)} aria-label="Kind">
          {(["All", ...seed.kinds] as const).map((k) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setKind(k)}>
              {k}
              {k !== "All" && <span className="n">{rows.filter((c) => c.kind === k).length}</span>}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <EmptyState title={`No ${kind === "All" ? "" : `${kind.toLowerCase()} `}connections yet`}>
          Add one, then pick it from inside a product.
        </EmptyState>
      ) : (
        <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs conns">
          {shown.map((c) => (
            <li
              key={c.id}
              className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
            >
              <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground">
                {c.icon === "s_claude" ? (
                  <span className="inline-flex self-center text-[#D97757]">
                    <Icon name="s_claude" />
                  </span>
                ) : (
                  <Icon name={c.icon} />
                )}
              </span>
              <div>
                <b>{c.name}</b>{" "}
                <span className="text-muted-foreground small">
                  {c.provider} · {c.kind}
                </span>
                <p>
                  {c.uses.length === 0
                    ? "Not used by any product yet."
                    : c.uses.map(([p, what]) => (
                        <span key={p} className="use">
                          <b>{p}</b> {what}
                        </span>
                      ))}
                </p>
                {c.problem && (
                  <p className="warn">
                    <Icon name="alert" />
                    {c.problem}
                  </p>
                )}
                {removing === c.id && (
                  <Alert variant="destructive" style={{ margin: "10px 0 0" }}>
                    <AlertDescription>
                      Removing this stops {c.uses.map(([p, what]) => `${what} in ${p}`).join(", ")}.
                      <Button variant="destructive" size="sm" type="button" onClick={() => remove(c)}>
                        Remove anyway
                      </Button>
                      <Button variant="ghost" size="sm" type="button" onClick={() => setRemoving(null)}>
                        Keep
                      </Button>
                    </AlertDescription>
                  </Alert>
                )}
              </div>
              <span className="meta">
                <span title="Which projects may pick this connection">{c.scope}</span>
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-(--destructive-text)"
                  type="button"
                  aria-label={`Remove ${c.name}`}
                  onClick={() => (c.uses.length ? setRemoving(c.id) : remove(c))}
                >
                  Remove
                </Button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Sharing({ say }: { say: (note: string) => void }) {
  const [rows, setRows] = useState(seed.shares);
  const [adding, setAdding] = useState(false);
  const [once, setOnce] = useState<string | null>(null);
  const create = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const id = `shr_new${rows.length}`;
    // The value field is dropped on purpose: the console never keeps what was typed.
    setRows((r) => [
      {
        id,
        label: String(f.get("label")),
        by: me.name,
        created: NOW,
        expires: NOW + Number(f.get("ttl")),
        views: 0,
        maxViews: Number(f.get("views")),
      },
      ...r,
    ]);
    setOnce(id);
    setAdding(false);
  };
  return (
    <section>
      <Head
        title="Secret sharing"
        sub="Hand one secret to a person outside this workspace through a link that expires and counts its views. Agents never get these links."
      >
        <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
          <Icon name="plus" />
          Share a secret
        </Button>
      </Head>
      {adding && (
        <Card variant="panel" className="panel form mb-4">
          <form className="contents" onSubmit={create} aria-label="Share a secret">
            <h2>Share a secret</h2>
            <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4 share">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                What it is
                <Input
                  name="label"
                  required
                  autoFocus
                  placeholder="Staging DB password for Sam"
                  autoComplete="off"
                  style={{ width: 300 }}
                />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Value
                <Input name="value" type="password" required autoComplete="off" placeholder="Paste the value" />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Expires after
                <Dropdown name="ttl" defaultValue={86400}>
                  <Option value={3600}>1 hour</Option>
                  <Option value={86400}>1 day</Option>
                  <Option value={604800}>7 days</Option>
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Can be opened
                <Dropdown name="views" defaultValue={1}>
                  <Option value={1}>Once</Option>
                  <Option value={5}>5 times</Option>
                </Dropdown>
              </Label>
              <Button type="submit">Create link</Button>
              <Button variant="ghost" type="button" onClick={() => setAdding(false)}>
                Cancel
              </Button>
            </div>
            <p className="hint">
              The value is encrypted in this browser and the key travels only inside the link, so Locksmith cannot read
              it. After the last view or the expiry, the link shows nothing.
            </p>
          </form>
        </Card>
      )}
      {once && (
        <Card variant="panel" className="panel once block" role="status">
          <h2>Copy the link now</h2>
          <p>It is shown once. Anyone with the link can open the secret until it expires or runs out of views.</p>
          <code className="block">https://share.locksmith.example/s/{once}#sample-key-not-real</code>
          <Button variant="outline" size="sm" type="button" style={{ marginTop: 12 }} onClick={() => setOnce(null)}>
            I have copied it
          </Button>
        </Card>
      )}
      {rows.length === 0 ? (
        <EmptyState title="No active links">
          Share a secret to send one to someone who is not in this workspace.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Shared secret</TableHead>
                <TableHead>Created by</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Opened</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="strong">{r.label}</TableCell>
                  <TableCell>{r.by}</TableCell>
                  <TableCell className="text-muted-foreground">{ago(r.created)}</TableCell>
                  <TableCell>{until(r.expires).replace("expires ", "")}</TableCell>
                  <TableCell className="mono">
                    {r.views} of {r.maxViews}
                  </TableCell>
                  <TableCell className="num">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      aria-label={`Revoke link: ${r.label}`}
                      onClick={() => {
                        setRows((x) => x.filter((y) => y !== r));
                        say("Link revoked");
                      }}
                    >
                      Revoke
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function Members({ acl, tab }: { acl: Acl; tab?: string }) {
  const at = tab === "groups" || tab === "roles" ? tab : "users";
  const roles = seed.roles;
  const [users, setUsers] = useState(() => seed.members.map((m, i) => ({ ...m, i, invited: m.invited ?? false })));
  const [inviting, setInviting] = useState(false);
  // A new invite's link, held only while its panel is open. On sample data there is none.
  const [link, setLink] = useState<{ email: string; url: string } | null>(null);
  const noGroups = useLocked("groups");
  const Groups = paid.pages["members/groups"];
  const plan = useContext(PlanContext);
  const cap = limitsOf(plan).users; // null on a per-seat plan: seats are bought on the billing page
  const full = cap !== null && users.length >= cap;
  const elevated = (role: string) => roles.find((r) => r.name === role)?.can.includes("sm.all");
  const projectsOf = (u: (typeof users)[number]) =>
    elevated(u.role)
      ? "All projects"
      : seed.projects
          .filter((p) => acl.pm[p.id]?.[u.email])
          .map((p) => p.id)
          .join(", ") || "None yet";
  const invite = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const email = String(f.get("email")).trim().toLowerCase(),
      role = String(f.get("role")),
      team = String(f.get("group") ?? "");
    write(
      (r) => r.invite(email, role),
      (token) => {
        setUsers((us) => [...us, { name: email.split("@")[0]!, email, role, team, seen: NOW, i: -1, invited: true }]);
        setInviting(false);
        setLink(token ? { email, url: `${location.origin}${location.pathname}#/invite/${token}` } : null);
      },
      warn,
    );
  };
  return (
    <section>
      <Head
        title="User Management"
        sub="Who is in this organization, what their role lets them do, and which projects they can open."
      >
        {at === "users" && (
          <Button
            type="button"
            onClick={() => setInviting(true)}
            disabled={inviting || full}
            title={full ? `The ${plan} plan has ${cap} users` : undefined}
          >
            <Icon name="plus" />
            Invite user
          </Button>
        )}
      </Head>
      <Tabs value={at} className="mb-5">
        <TabsList variant="line" aria-label="User Management">
          <TabsTrigger value="users" asChild>
            <a href="#/members">
              Users <span className="n">{users.length}</span>
            </a>
          </TabsTrigger>
          <TabsTrigger value="groups" asChild>
            <a href="#/members/groups">
              Groups <span className="n">{seed.groups.length}</span>
              <GateBadge feature="groups" />
            </a>
          </TabsTrigger>
          <TabsTrigger value="roles" asChild>
            <a href="#/members/roles">
              Roles
              <GateBadge feature="groups" />
            </a>
          </TabsTrigger>
        </TabsList>
      </Tabs>
      <TabLoader />

      {at === "users" && full && (
        <Alert>
          <AlertDescription>
            This workspace has {users.length} of the {cap} users in the {plan} plan. Nobody is removed; to invite more,{" "}
            <a className="ls-link" href="#/upgrade">
              see the plans
            </a>
            .
          </AlertDescription>
        </Alert>
      )}
      {at === "users" && (
        <>
          {link && (
            <Card variant="panel" className="panel once" role="status">
              <h2>Send this link to {link.email}</h2>
              <p>
                It is shown once and works for 7 days. Locksmith does not email it: whoever opens it and signs in with
                that address joins the organization.
              </p>
              <code className="block break-all">{link.url}</code>
              <Button variant="outline" size="sm" type="button" style={{ marginTop: 12 }} onClick={() => setLink(null)}>
                I have copied it
              </Button>
            </Card>
          )}
          {inviting && (
            <Card variant="panel" className="panel form mb-4">
              <form className="contents" onSubmit={invite} aria-label="Invite user">
                <h2>Invite a user</h2>
                <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4 share">
                  <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                    Email
                    <Input
                      name="email"
                      type="email"
                      required
                      autoFocus
                      placeholder="name@acme.example"
                      autoComplete="off"
                      style={{ width: 260 }}
                    />
                  </Label>
                  <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                    Role
                    <Dropdown name="role" defaultValue="Member">
                      {roles.map((r) => (
                        <Option key={r.name}>{r.name}</Option>
                      ))}
                    </Dropdown>
                  </Label>
                  <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                    Group
                    <Dropdown name="group">
                      {seed.groups.map((g) => (
                        <Option key={g.name}>{g.name}</Option>
                      ))}
                    </Dropdown>
                  </Label>
                  <span />
                  <Button type="submit">Send invite</Button>
                  <Button
                    variant="ghost"
                    type="button"
                    style={{ justifySelf: "start" }}
                    onClick={() => setInviting(false)}
                  >
                    Cancel
                  </Button>
                </div>
                <p className="hint">
                  {seed.live.on
                    ? "You get a link to send them; Locksmith does not email it."
                    : "They get an email with a link."}{" "}
                  Until they accept, they are listed as invited and can open nothing.
                </p>
              </form>
            </Card>
          )}
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>User</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Group</TableHead>
                  <TableHead>Projects</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((u) => (
                  <TableRow key={u.email}>
                    <TableCell>
                      <span className="strong">{u.name}</span>
                      <br />
                      <span className="mono text-muted-foreground">{u.email}</span>
                    </TableCell>
                    <TableCell>
                      {u.i === 0 ? (
                        "Owner"
                      ) : (
                        <Dropdown
                          aria-label={`Role of ${u.name}`}
                          value={u.role}
                          onChange={(e) =>
                            write(
                              (r) =>
                                u.invited
                                  ? r.unsupported("Changing the role of a pending invite")
                                  : r.setRole(u.email, e),
                              () => setUsers((us) => us.map((x) => (x === u ? { ...x, role: e } : x))),
                              warn,
                            )
                          }
                        >
                          {roles.map((r) => (
                            <Option key={r.name}>{r.name}</Option>
                          ))}
                        </Dropdown>
                      )}
                    </TableCell>
                    <TableCell>{u.team}</TableCell>
                    <TableCell className={elevated(u.role) ? "text-muted-foreground" : undefined}>
                      {u.invited ? <span className="text-muted-foreground">After they accept</span> : projectsOf(u)}
                    </TableCell>
                    <TableCell>
                      {u.invited ? (
                        <Badge variant="secondary" data-by="agent">
                          Invited
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground">
                          {u.joined ? `Joined ${ago(u.joined)}` : `Active ${ago(u.seen)}`}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="num nowrap">
                      {u.i > 0 && (
                        <Button
                          variant="outline"
                          size="sm"
                          type="button"
                          title="See the console as this person sees it"
                          onClick={() => {
                            acl.preview(u.i);
                            location.hash = "#/secrets";
                          }}
                        >
                          Preview as
                        </Button>
                      )}
                      {u.i !== 0 && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-(--destructive-text)"
                          type="button"
                          aria-label={`${u.invited ? "Cancel invite for" : "Remove"} ${u.name}`}
                          onClick={() =>
                            write(
                              (r) => (u.invited ? r.cancelInvite(u.email) : r.removeMember(u.email)),
                              () => setUsers((us) => us.filter((x) => x !== u)),
                              warn,
                            )
                          }
                        >
                          {u.invited ? "Cancel invite" : "Remove"}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </>
      )}

      {at !== "users" && (noGroups || !Groups) && <Locked feature="groups" />}
      {at !== "users" && !noGroups && Groups && <Groups at={at} users={users} />}
    </section>
  );
}

const ROLES: seed.ProjectRole[] = ["Admin", "Developer", "Viewer"];
function ProjectMembers({ acl, id }: { acl: Acl; id: string }) {
  const here = acl.pm[id] ?? {};
  const set = (email: string, role?: seed.ProjectRole) =>
    acl.setPm((pm) => {
      const next = { ...pm[id] };
      if (role) next[email] = role;
      else delete next[email];
      return { ...pm, [id]: next };
    });
  const admins = seed.members.filter((m) => m.role !== "Member");
  const added = seed.members.filter((m) => here[m.email]);
  const free = seed.members.filter((m) => m.role === "Member" && !here[m.email]);
  return (
    <section>
      <Head
        title="Members"
        sub={`People who can open ${id}. Admins manage members and settings, developers change secrets and grants, viewers only read names and activity.`}
      />
      <div className="table-wrap">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Email</TableHead>
              <TableHead>Role in this project</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {added.map((m) => (
              <TableRow key={m.email}>
                <TableCell className="strong">{m.name}</TableCell>
                <TableCell className="mono">{m.email}</TableCell>
                <TableCell>
                  <Dropdown
                    aria-label={`Role of ${m.name}`}
                    value={here[m.email]}
                    onChange={(e) => set(m.email, e as seed.ProjectRole)}
                  >
                    {ROLES.map((r) => (
                      <Option key={r}>{r}</Option>
                    ))}
                  </Dropdown>
                </TableCell>
                <TableCell className="num">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-(--destructive-text)"
                    type="button"
                    aria-label={`Remove ${m.name} from ${id}`}
                    onClick={() => set(m.email)}
                  >
                    Remove
                  </Button>
                </TableCell>
              </TableRow>
            ))}
            {admins.map((m) => (
              <TableRow key={m.email}>
                <TableCell className="strong">{m.name}</TableCell>
                <TableCell className="mono">{m.email}</TableCell>
                <TableCell className="text-muted-foreground">Admin, as organization {m.role.toLowerCase()}</TableCell>
                <TableCell />
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      {free.length > 0 && (
        <form
          className="flex flex-wrap items-center gap-2"
          style={{ marginTop: 16 }}
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            set(String(f.get("who")), f.get("role") as seed.ProjectRole);
          }}
        >
          <Dropdown name="who" aria-label="Member">
            {free.map((m) => (
              <Option key={m.email} value={m.email}>
                {m.name}
              </Option>
            ))}
          </Dropdown>
          <Dropdown name="role" aria-label="Role" defaultValue="Developer">
            {ROLES.map((r) => (
              <Option key={r}>{r}</Option>
            ))}
          </Dropdown>
          <Button variant="outline" size="sm" type="submit">
            Add to project
          </Button>
        </form>
      )}
    </section>
  );
}

/** Moving to another workspace: it is a different account, so it asks to sign in (sample: one button). */
function SignInTo({ at, from, signIn }: { at: number; from: string; signIn: (i: number) => void }) {
  const w = seed.workspaces[at];
  if (!w)
    return (
      <EmptyState
        kind="no-results"
        title="There is no such workspace"
        action={
          <Button asChild variant="outline">
            <a href="#/home">Back to {from}</a>
          </Button>
        }
      />
    );
  return (
    <section>
      <Head
        title={`Sign in to ${w.name}`}
        sub={`${w.name} is ${w.org ? "an organization" : "a personal workspace"} with its own account. You are signed out of ${from} and sign in again to continue.`}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" onClick={() => signIn(at)}>
          Sign in to {w.name}
        </Button>
        <Button asChild variant="ghost">
          <a href="#/home">Stay in {from}</a>
        </Button>
      </div>
    </section>
  );
}

const WHO = ["Personal", "Organization"];
function Welcome({ create }: { create: (w: (typeof seed.workspaces)[number]) => void }) {
  const [name, setName] = useState("");
  const [who, setWho] = useState(0);
  return (
    <form
      className="welcome"
      onSubmit={(e) => {
        e.preventDefault();
        create({ name: name.trim(), org: who === 1, sub: who === 1 ? "1 member · 0 teams" : "Personal" });
        location.hash = "#/home";
      }}
    >
      <Head
        title="Create a workspace"
        sub="A workspace holds your projects, agents and people. You can add people later, so start with whichever fits today."
      />
      <ToggleGroup type="single" value={String(who)} aria-label="Who is this workspace for">
        {WHO.map((w, i) => (
          <ToggleGroupItem key={w} size="sm" value={String(i)} onClick={() => setWho(i)}>
            {w}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      <div
        className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4"
        style={{ margin: "16px 0 20px", gridTemplateColumns: "auto 1fr" }}
      >
        <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
          {who === 0 ? "Workspace name" : "Organization name"}
          <Input
            required
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={who === 0 ? "Tomer" : "Acme"}
            autoComplete="off"
          />
        </Label>
      </div>
      <Button type="submit">Create workspace</Button>
    </form>
  );
}

const TL_ROW =
  "grid grid-cols-(--tl-cols) items-center gap-x-4 min-h-[52px] border-t border-border pr-1 pl-2.5 [transition:background-color_120ms_var(--ease-out),opacity_480ms_var(--ease-out)] last:border-b";
const TL_LIVE = `${TL_ROW} group/row hover:bg-accent focus-within:bg-accent data-[striking]:opacity-50`;
const TL_TRACK =
  "relative min-w-0 self-stretch before:absolute before:left-0 before:w-[1.5px] before:bg-(--brand) before:opacity-70 before:content-['']";
const SCOPES_T =
  "m-0 flex list-none flex-nowrap overflow-hidden p-0 text-xs whitespace-nowrap text-(--chip-text) [&_li+li]:before:mx-[5px] [&_li+li]:before:text-muted-foreground [&_li+li]:before:content-['·']";
const AgentIcon = ({ a }: { a?: Agent }) =>
  a?.icon === "s_claude" ? (
    <span className="inline-flex self-center text-[#D97757] [&_svg]:size-3.5 [&_svg]:stroke-[1.8]">
      <Icon name="s_claude" />
    </span>
  ) : (
    <Icon name={a?.icon ?? "s_unknown"} />
  );

/** What a session reported by the gateway is for, when it names no secret the console can place. */
const KIND: Record<string, string> = {
  http: "HTTP relay",
  git: "Git",
  aws: "AWS credentials",
  pg: "Postgres relay",
  mcp: "Agent MCP",
};

function Overview({ db }: { db: Db }) {
  const [striking, setStriking] = useState<string | null>(null);
  const [asking, setAsking] = useState<"revoke" | "pause" | null>(null);
  const live = db.sessions.filter((s) => s.state === "active").sort((a, b) => a.expires - b.expires);
  const ended = db.sessions.filter((s) => s.state !== "active");
  const span = 900 * 1.06;
  const ticks = [300, 600, 900]
    .map((t) => Math.floor(NOW / 300) * 300 + t)
    .filter((t) => (t - NOW) / span > 0.12 && (t - NOW) / span < 0.95);
  const x = (t: number) => `${(Math.max(0, t - NOW) / span) * 100}%`;
  const grid = (axis: boolean) =>
    ticks.map((t) => (
      <i
        key={t}
        className={`absolute -bottom-px w-px bg-border ${axis ? "top-[22px]" : "top-0"}`}
        style={{ left: x(t) }}
      />
    ));
  const agentOf = (name: string) => db.agents.find((a) => a.name === name);
  const who = (s: Session) => (
    <span className="flex min-w-0 flex-col gap-px">
      <span className="flex min-w-0 items-baseline gap-2 text-foreground [&>svg]:size-3.5 [&>svg]:self-center">
        <AgentIcon a={agentOf(s.agent)} />
        <span className="text-[14px] font-semibold group-data-[ended]/row:font-medium group-data-[ended]/row:text-muted-foreground group-data-[striking]/row:animate-[strike_480ms_var(--ease-out)_forwards] group-data-[striking]/row:[background:linear-gradient(var(--destructive),var(--destructive))_no-repeat_0_55%/0_1.5px]">
          {s.agent}
        </span>
        <span className="mono min-w-0 truncate text-[11px] text-muted-foreground">{s.id}</span>
      </span>
      <span className="truncate text-[12.5px] leading-[17px] text-muted-foreground">
        {s.project ? (
          <>
            {s.project} /{" "}
            <span className={seed.isProd(s.project, s.env) ? "text-(--warning-text)" : undefined}>{s.env}</span>
          </>
        ) : (
          (KIND[s.kind ?? ""] ?? s.kind ?? "")
        )}
        {agentOf(s.agent)?.machine ? ` · ${agentOf(s.agent)!.machine}` : agentOf(s.agent) ? "" : " · removed agent"}
      </span>
    </span>
  );
  const names = (s: Session) => (
    <ul className={`${SCOPES_T} mono group-data-[ended]/row:text-muted-foreground`} aria-label="Secrets in use">
      {s.secrets.map((n) => (
        <li key={n}>{n}</li>
      ))}
    </ul>
  );
  const revokeOne = (id: string) => {
    setStriking(id);
    setTimeout(() => {
      db.revoke([id]);
      setStriking(null);
    }, 480);
  };
  return (
    <section className="max-w-[1120px]">
      <Head
        title="Sessions"
        sub="What agents hold right now, and until when. A session is a 15-minute token; revoking it stops the agent within 10 seconds."
      >
        <Button
          variant="ghost"
          className="text-(--destructive-text)"
          type="button"
          disabled={!live.length}
          onClick={() => setAsking("revoke")}
        >
          Revoke all
        </Button>
        {db.paused ? (
          <Button type="button" onClick={db.resume}>
            <Icon name="unlock" />
            Resume agents
          </Button>
        ) : (
          <Button
            variant="destructive"
            type="button"
            title="Refuses every agent, live sessions included, until you resume"
            onClick={() => setAsking("pause")}
          >
            <Icon name="lock" />
            Pause agents
          </Button>
        )}
      </Head>
      <ConfirmDialog
        danger
        open={asking === "revoke"}
        onClose={() => setAsking(null)}
        onConfirm={() => db.revoke(live.map((s) => s.id))}
        title={`Revoke ${plural(live.length, "live session")}?`}
        confirmLabel="Revoke all"
      >
        Each agent loses its current token within 10 seconds. Agents keep their grants, so one that signs in again opens
        a new session.
      </ConfirmDialog>
      <ConfirmDialog
        danger
        open={asking === "pause"}
        onClose={() => setAsking(null)}
        onConfirm={db.pause}
        title="Pause every agent?"
        confirmLabel="Pause agents"
      >
        Within 10 seconds every agent in this workspace is refused, including new ones and live database sessions, until
        you resume. Unlocking and exporting your own secrets is not affected.
      </ConfirmDialog>
      <SectionHead inset>
        <h2>Sessions</h2>
        <span className="n">
          {live.length} live{ended.length > 0 && ` · ${ended.length} ended`}
        </span>
      </SectionHead>
      <div
        className="[--tl-cols:minmax(200px,260px)_156px_minmax(140px,1fr)_72px_76px] max-[1100px]:[--tl-cols:minmax(160px,200px)_152px_minmax(120px,1fr)_64px_70px]"
        role="list"
        aria-label="Sessions"
      >
        {live.length > 0 && (
          <div className={`${TL_ROW} min-h-[30px] border-t-0 text-xs text-muted-foreground`} aria-hidden="true">
            <span>Agent</span>
            <span>Secrets in use</span>
            <span className={`${TL_TRACK} h-[30px] before:top-[18px] before:-bottom-px`}>
              <b
                className="absolute top-[5px] pl-1.5 font-sans text-[11.5px] font-semibold whitespace-nowrap text-(--brand-text)"
                style={{ left: 0 }}
              >
                now
              </b>
              {grid(true)}
              {ticks.map((t) => (
                <b
                  key={t}
                  className="absolute top-[5px] -translate-x-1/2 text-[11.5px] font-medium whitespace-nowrap mono"
                  style={{ left: x(t) }}
                >
                  {clock(t)}
                </b>
              ))}
            </span>
            <span className="text-right">Left</span>
            <span />
          </div>
        )}
        {live.length === 0 && (
          <div className="block border-t border-border px-2.5 py-3.5 text-muted-foreground" role="listitem">
            {db.paused ? (
              <p>
                <b className="font-semibold text-(--foreground)">Agents are paused.</b> Every agent is refused until you
                resume.
              </p>
            ) : (
              <p>
                <b className="font-semibold text-(--foreground)">No live sessions.</b> An enrolled agent opens one when
                it next asks for a secret it has access to.
              </p>
            )}
          </div>
        )}
        {live.map((s) => (
          <div
            key={s.id}
            role="listitem"
            className={TL_LIVE}
            data-soon={s.expires - NOW < 180 || undefined}
            data-striking={striking === s.id || undefined}
          >
            {who(s)}
            {names(s)}
            <span className={`${TL_TRACK} before:top-0 before:-bottom-px`} aria-hidden="true">
              {grid(false)}
              <span
                className="absolute top-1/2 left-0 -mt-[3px] h-1.5 rounded-r-[3px] bg-(--brand) opacity-85 group-data-[soon]/row:bg-(--warning) group-data-[soon]/row:opacity-100 group-data-[striking]/row:bg-(--destructive) after:absolute after:-top-1 after:-right-px after:h-3.5 after:w-0.5 after:rounded-[1px] after:bg-inherit after:content-['']"
                style={{ width: x(s.expires) }}
              />
            </span>
            <span
              className="text-right mono text-[12.5px] font-medium whitespace-nowrap group-data-[soon]/row:text-(--warning-text)"
              title={`Token expires ${clock(s.expires)}`}
            >
              {left(s.expires - NOW)}
            </span>
            <Button
              variant="ghost"
              size="sm"
              className="justify-self-end text-(--destructive-text) opacity-0 group-hover/row:opacity-100"
              type="button"
              aria-label={`Revoke ${s.agent} session ${s.id}`}
              disabled={striking !== null}
              onClick={() => revokeOne(s.id)}
            >
              Revoke
            </Button>
          </div>
        ))}
        {ended.length > 0 && (
          <div
            className="flex items-center gap-2.5 border-t border-(--input) px-2.5 pt-3.5 pb-1 text-xs text-(--muted-foreground)"
            role="presentation"
          >
            <span>Recently ended</span>
          </div>
        )}
        {ended.map((s) => (
          <div
            key={s.id}
            role="listitem"
            className={`${TL_LIVE} min-h-11 text-muted-foreground`}
            data-ended
            data-state={s.state}
          >
            {who(s)}
            {names(s)}
            <span
              className={`relative mono min-w-0 self-center text-xs ${s.state === "revoked" ? "text-(--destructive-text)" : ""}`}
            >
              {s.state} {s.endedAt === NOW ? "just now" : clock(s.endedAt ?? s.expires)}
            </span>
            <span />
            <span />
          </div>
        ))}
      </div>

      <SectionHead spaced inset>
        <h2 id="h-events">Activity</h2>
        <a
          className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
          href="#/access/activity"
        >
          All activity
        </a>
      </SectionHead>
      <Log events={seed.events.slice(0, 10)} />
      <p className="mx-0 mb-0 mt-2.5 flex items-center gap-2 px-2.5 text-xs text-muted-foreground [&>svg]:size-3.5 [&>svg]:text-(--live-text)">
        <Icon name="shield" />
        Ledger chain verified {ago(NOW - 240)} · 18,420 entries
      </p>
    </section>
  );
}

const LOG_KIND = {
  allowed: { mk: "size-[7px] rounded-full bg-(--live) opacity-80", what: "font-medium", tgt: "text-muted-foreground" },
  blocked: {
    mk: "size-2 rotate-45 rounded-[1px] border-[1.5px] border-(--warning)",
    what: "font-semibold text-(--warning-text)",
    tgt: "text-(--warning-text)",
  },
  revoked: {
    mk: "h-0.5 w-2 rounded-[1px] bg-(--destructive)",
    what: "font-medium text-(--destructive-text)",
    tgt: "text-muted-foreground",
  },
} as const;

/** The gateway's activity, newest first. With a control plane, older pages load on request. */
function Activity() {
  const [, redraw] = useState(0);
  return (
    <section>
      <Head
        title="Activity"
        sub="What agents and people did in this workspace: gateway requests, sign-ins and changes."
      />
      <Log events={seed.events} />
      {hasOlderEvents() && (
        <Button
          variant="outline"
          size="sm"
          type="button"
          className="mt-3"
          onClick={() =>
            write(
              (r) => r.olderEvents(),
              () => redraw((n) => n + 1),
              warn,
            )
          }
        >
          Load older
        </Button>
      )}
    </section>
  );
}

const Log = ({ events }: { events: seed.Event[] }) =>
  events.length === 0 ? (
    <p className="m-0 border-t border-border px-2.5 py-3 text-muted-foreground">Nothing in the ledger yet.</p>
  ) : (
    <ol className="m-0 list-none p-0" aria-label="Activity">
      {events.map((e) => {
        const kind = e.outcome === "ok" ? (e.label.includes("revoked") ? "revoked" : "allowed") : "blocked";
        const k = LOG_KIND[kind];
        return (
          <li
            key={e.seq}
            data-kind={kind}
            className="grid min-h-[34px] grid-cols-[64px_8px_160px_minmax(0,1fr)_minmax(0,190px)] items-center gap-x-3 border-t border-border px-2.5 text-[13px] last:border-b hover:bg-accent max-[1100px]:grid-cols-[64px_8px_150px_minmax(0,1fr)_minmax(0,150px)] max-[860px]:grid-cols-[64px_8px_minmax(0,1fr)]"
          >
            <time className="mono text-muted-foreground">{clock(e.at)}</time>
            <span className={`${k.mk}`} aria-hidden="true" />
            <span className={`truncate ${k.what}`}>{e.label}</span>
            <span className={`mono min-w-0 truncate max-[860px]:hidden ${k.tgt}`} title={e.target}>
              {e.target}
            </span>
            <span className="min-w-0 truncate text-right text-[12.5px] text-muted-foreground max-[860px]:hidden">
              {e.actor}
            </span>
          </li>
        );
      })}
    </ol>
  );

/** Inside a project the sidebar belongs to that project; this switches to a sibling or back to the list. */
/** Inside a product space: jump to another product without going back to Home. */
function ProductSwitch({ id }: { id: string }) {
  const at = seed.products.find((x) => x.id === id)!;
  return (
    <Selector
      title="Switch product"
      summary={
        <>
          <span className="pic" data-tint={at.tint}>
            <Icon name={at.icon} />
          </span>
          <span>
            {at.name}
            <small>Product</small>
          </span>
          <Chevrons />
        </>
      }
    >
      {(shut) => (
        <>
          {seed.products.map((x) => (
            <a key={x.id} href={x.href ?? `#/app/${x.id}`} aria-current={x.id === id || undefined} onClick={shut}>
              <span className="pic" data-tint={x.tint}>
                <Icon name={x.icon} />
              </span>
              {x.name}
              {x.id === id ? <Check /> : !built(x) && <Badge variant="secondary">Planned</Badge>}
            </a>
          ))}
        </>
      )}
    </Selector>
  );
}

/**
 * The project scope, next to the workspace switcher: "All projects" or one project the viewer can open. Someone in
 * exactly one project gets no choice (`all` false and one project): the switcher just names it.
 */
function ScopeSwitch({
  scope,
  projects,
  all,
  pick,
  canCreate,
}: {
  scope: string;
  projects: seed.Project[];
  all: boolean;
  pick: (scope: string) => void;
  /** Workspace admins create projects; the switcher offers it like the workspace menu offers a new workspace. */
  canCreate: boolean;
}) {
  const [q, setQ] = useState("");
  const found = projects.filter((x) => x.id.includes(q.trim().toLowerCase()));
  const label = scope === "all" ? "All projects" : scope;
  const face = (
    <>
      <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
        {scope === "all" ? <Icon name="grid" /> : scope[0]!.toUpperCase()}
      </span>
      <span>
        {label}
        <small>{scope === "all" ? `${plural(projects.length, "project")}` : "Project"}</small>
      </span>
    </>
  );
  if (!all && projects.length <= 1 && !canCreate)
    return (
      <span className="scope inline-flex items-center gap-2" title="Your project">
        {face}
      </span>
    );
  return (
    <Selector
      title="Switch project"
      summary={
        <>
          {face}
          <Chevrons />
        </>
      }
    >
      {(shut) => {
        const choose = (s: string) => {
          shut();
          setQ("");
          pick(s);
        };
        return (
          <>
            {all && (
              <Button
                variant="ghost"
                type="button"
                aria-current={scope === "all" || undefined}
                onClick={() => choose("all")}
              >
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="grid" />
                </span>
                All projects
                {scope === "all" && <Check />}
              </Button>
            )}
            {projects.length > 6 && (
              <Input
                type="search"
                aria-label="Find a project"
                placeholder="Find a project"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            )}
            {found.map((x) => (
              <Button
                variant="ghost"
                type="button"
                key={x.id}
                aria-current={x.id === scope || undefined}
                onClick={() => choose(x.id)}
              >
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  {x.id[0]!.toUpperCase()}
                </span>
                {x.id}
                {x.id === scope && <Check />}
              </Button>
            ))}
            {found.length === 0 && q && <p className="text-muted-foreground small">No project matches “{q}”.</p>}
            {projects.length === 0 && <p className="text-muted-foreground small">No projects yet.</p>}
            {canCreate && (
              <a href="#/projects/new" onClick={shut}>
                <span className="av scope grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="plus" />
                </span>
                New project
              </a>
            )}
          </>
        );
      }}
    </Selector>
  );
}

/** Secret Management with "All projects" in scope: every secret the viewer can see, with its project. */
function AllSecrets({ db, acl }: { db: Db; acl: Acl }) {
  const [q, setQ] = useState("");
  const mine = seed.projects.filter((p) => acl.roleIn(p.id));
  const rows = db.secrets.filter(
    (s) =>
      mine.some((p) => p.id === s.project) && `${s.project}/${s.env}/${s.name}`.toLowerCase().includes(q.toLowerCase()),
  );
  return (
    <section>
      <Head
        title="Secrets"
        sub="Every secret in the projects you can open. Pick a project in the switcher at the top to work in one."
      />
      {mine.length === 0 ? (
        acl.isAdmin ? (
          <EmptyState
            title="No projects yet"
            action={
              <Button asChild>
                <a href="#/projects">
                  <Icon name="plus" />
                  New project
                </a>
              </Button>
            }
          >
            A project holds the secrets of one codebase. Create one to start adding secrets.
          </EmptyState>
        ) : (
          <EmptyState kind="no-access" title="You are not in any project yet">
            Ask an organization admin to add you to one.
          </EmptyState>
        )
      ) : (
        <>
          <label className="relative mb-4 flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find a secret</span>
            <Icon name="search" />
            <Input type="search" placeholder="Find a secret" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          {rows.length === 0 ? (
            q ? (
              <EmptyState kind="no-results" title={`No secret matches “${q}”`} />
            ) : (
              <EmptyState title="No secrets yet in these projects">Open a project and add one.</EmptyState>
            )
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Project</TableHead>
                  <TableHead>Environment</TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Updated</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      <a className="ls-link" href={`#/secrets/${s.project}/secrets/${s.env}`}>
                        {s.project}
                      </a>
                    </TableCell>
                    <TableCell>{s.env}</TableCell>
                    <TableCell className="font-mono">{s.name}</TableCell>
                    <TableCell>v{s.version}</TableCell>
                    <TableCell>{ago(s.updated)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </>
      )}
    </section>
  );
}

function ProjectAccess({ db, id }: { db: Db; id: string }) {
  const rows = db.secrets.filter((s) => s.project === id).flatMap((s) => s.grants.map((g) => ({ s, g })));
  return (
    <section>
      <Head title="Access" sub={`Every agent that can use a secret in ${id}, across its environments.`} />
      {rows.length === 0 ? (
        <EmptyState title="No agent has access yet">Grant an agent access to a secret in this project.</EmptyState>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Agent</TableHead>
                <TableHead>Secret</TableHead>
                <TableHead>Environment</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ s, g }) => (
                <TableRow key={s.id + g.agent}>
                  <TableCell className="strong">{g.agent}</TableCell>
                  <TableCell className="mono">{s.name}</TableCell>
                  <TableCell className={seed.isProd(s.project, s.env) ? "text-(--warning-text)" : undefined}>
                    {s.env}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{until(g.expires)}</TableCell>
                  <TableCell className="num">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      aria-label={`Revoke ${g.agent} from ${s.name} in ${s.env}`}
                      onClick={() =>
                        write(
                          (r) => r.revoke(s.id, g.agent),
                          () =>
                            db.setSecrets((ss) =>
                              ss.map((x) => (x.id === s.id ? { ...x, grants: x.grants.filter((y) => y !== g) } : x)),
                            ),
                          warn,
                        )
                      }
                    >
                      Revoke
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function ProjectSettings({ p, db }: { p: seed.Project; db: Db }) {
  const [confirm, setConfirm] = useState("");
  const save = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const description = String(new FormData(e.currentTarget).get("description")).trim();
    write(
      (r) => r.saveDescription(p.id, description),
      () => {
        p.description = description;
        db.say(`Saved the description of ${p.id}`);
      },
      warn,
    );
  };
  const remove = () =>
    write(
      (r) => r.deleteProject(p.id),
      () => {
        seed.projects.splice(seed.projects.indexOf(p), 1);
        db.setSecrets((ss) => ss.filter((s) => s.project !== p.id));
        db.say(`Deleted ${p.id}`);
        location.hash = "#/secrets";
      },
      warn,
    );
  return (
    <section>
      <Head title="Settings" sub={`The description of ${p.id}, and deleting it.`} />
      <Card variant="panel" className="panel form mb-4">
        <form className="contents" onSubmit={save}>
          <h2>Description</h2>
          <div
            className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4"
            style={{ gridTemplateColumns: "minmax(0, 1fr) auto" }}
          >
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              What this project is
              <Input name="description" defaultValue={p.description} style={{ width: "100%" }} />
            </Label>
            <Button variant="outline" type="submit">
              Save
            </Button>
          </div>
        </form>
      </Card>
      <Card variant="panel" className="panel block">
        <h2>Delete project</h2>
        <p className="text-muted-foreground">
          Deletes every secret and grant in {p.id}. Agents lose access at once. This cannot be undone.
        </p>
        <div className="flex flex-wrap items-center gap-2" style={{ marginTop: 12 }}>
          <Input
            aria-label={`Type ${p.id} to confirm`}
            placeholder={`Type ${p.id} to confirm`}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="off"
          />
          <Button variant="destructive" type="button" disabled={confirm !== p.id} onClick={remove}>
            Delete project
          </Button>
        </div>
      </Card>
    </section>
  );
}

/** The projects list: in Secret Management, and as the organization's own Projects page (`all`). */
function Projects({
  db,
  acl,
  all = false,
  startNaming = false,
}: {
  db: Db;
  acl: Acl;
  all?: boolean;
  /** Opened from "New project" in the project switcher (#/projects/new): the name field is already open. */
  startNaming?: boolean;
}) {
  const mine = seed.projects.filter((p) => acl.roleIn(p.id));
  const plan = useContext(PlanContext);
  const projectCap = limitsOf(plan).projects;
  const projectsFull = projectCap !== null && seed.projects.length >= projectCap;
  const [naming, setNaming] = useState(false);
  useEffect(() => {
    if (startNaming && acl.isAdmin && !projectsFull) setNaming(true);
  }, [startNaming]); // eslint-disable-line react-hooks/exhaustive-deps
  // A new project starts out inheriting the organization's environments (`seed.defaults`).
  const create = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const id = String(new FormData(e.currentTarget).get("name"))
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, "-");
    if (!id || seed.projects.some((p) => p.id === id)) return;
    write(
      (r) => r.createProject(id),
      (envs) => {
        seed.projects.push(seed.newProject(id, envs ?? seed.defaults.envs));
        setNaming(false);
      },
      warn,
    );
  };
  return (
    <section>
      <Head
        title={all ? "Projects" : "Secret Management"}
        sub={
          acl.isAdmin
            ? "A project groups the secrets of one codebase, split by environment. As an organization admin you see every project."
            : `A project groups the secrets of one codebase, split by environment. You see the ${plural(mine.length, "project")} you were added to.`
        }
      >
        {acl.isAdmin && (
          <Button
            type="button"
            onClick={() => setNaming(true)}
            disabled={projectsFull || naming}
            title={projectsFull ? `The ${plan} plan has ${projectCap} projects` : undefined}
          >
            <Icon name="plus" />
            New project
          </Button>
        )}
      </Head>
      {naming && (
        <form className="flex flex-wrap items-center gap-2" onSubmit={create}>
          <Input name="name" required autoFocus aria-label="Project name" placeholder="my-project" autoComplete="off" />
          <Button type="submit">Create project</Button>
          <Button type="button" variant="ghost" onClick={() => setNaming(false)}>
            Cancel
          </Button>
        </form>
      )}
      {projectsFull && acl.isAdmin && (
        <Alert>
          <AlertDescription>
            This workspace has {seed.projects.length} of the {projectCap} projects in the {plan} plan. To add another,{" "}
            <a className="ls-link" href="#/upgrade">
              see the plans
            </a>
            .
          </AlertDescription>
        </Alert>
      )}
      {mine.length === 0 &&
        (acl.isAdmin ? (
          <EmptyState
            title="No projects yet"
            action={
              naming ? undefined : (
                <Button type="button" onClick={() => setNaming(true)}>
                  <Icon name="plus" />
                  New project
                </Button>
              )
            }
          >
            A project holds the secrets of one codebase, split by environment.
          </EmptyState>
        ) : (
          <EmptyState kind="no-access" title="You are not in any project yet">
            Ask an organization admin to add you to one.
          </EmptyState>
        ))}
      {mine.length > 0 && (
        <div className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {mine.map((p) => {
            const own = db.secrets.filter((s) => s.project === p.id);
            const withAccess = new Set(own.flatMap((s) => s.grants.map((g) => g.agent))).size;
            return (
              <a
                key={p.id}
                className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
                href={`#/secrets/${p.id}`}
              >
                <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground">
                  <Icon name="key" />
                </span>
                <span>
                  <b>{p.id}</b>
                  <p>{p.description}</p>
                </span>
                <span className="meta">
                  <span>{plural(p.envs.length, "environment")}</span>
                  <span>{plural(own.length, "secret")}</span>
                  <span>{plural(withAccess, "agent")}</span>
                  <Icon name="arrow" />
                </span>
              </a>
            );
          })}
        </div>
      )}
    </section>
  );
}

function Project({ db, acl, id, tab, env: envParam }: { db: Db; acl: Acl; id: string; tab?: string; env?: string }) {
  const p = seed.projects.find((x) => x.id === id);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  // What the row's menu asked the open detail to start with; `n` remounts it when the same row is picked again.
  const [start, setStart] = useState<{ step?: DetailStep; n: number }>({ n: 0 });
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const role = acl.roleIn(id);
  if (!p || !role)
    return (
      <EmptyState
        kind="no-access"
        title={`There is no project named ${id}, or you were not added to it`}
        action={
          <Button asChild variant="outline">
            <a href="#/secrets">Back to projects</a>
          </Button>
        }
      />
    );
  if (tab === "members") return <ProjectMembers acl={acl} id={id} />;
  if (tab === "environments") return <ProjectEnvironments p={p} />;
  if (tab && !["secrets", "access", "activity", "settings"].includes(tab))
    return <Soon id="secrets" tab={tab} project={id} sub={envParam} say={db.say} />;
  if (tab === "access") return <ProjectAccess db={db} id={id} />;
  if (tab === "activity")
    return (
      <section>
        <Head title="Activity" sub={`What agents and people did in ${id}.`} />
        <Log events={seed.events.filter((e) => e.target.startsWith(`${id}/`))} />
      </section>
    );
  if (tab === "settings") return <ProjectSettings p={p} db={db} />;
  // A secret lives in an environment: a project with none has nowhere to put one yet.
  if (p.envs.length === 0)
    return (
      <EmptyState
        title={`${id} has no environments yet`}
        action={
          <Button asChild>
            <a href={`#/secrets/${id}/environments`}>Add an environment</a>
          </Button>
        }
      >
        A secret lives in an environment, such as development or production. Add one to start.
      </EmptyState>
    );
  // With none named, the first environment (as Doppler opens a project on its first one).
  const env = envParam && p.envs.includes(envParam) ? envParam : p.envs[0]!;
  const rows = db.secrets.filter(
    (s) => s.project === id && s.env === env && s.name.toLowerCase().includes(q.toLowerCase()),
  );
  const patch = (sid: string, f: (s: Secret) => Secret) =>
    db.setSecrets((ss) => ss.map((s) => (s.id === sid ? f(s) : s)));
  // Opens a row on a step its menu picked; with no step, a click toggles the row.
  const show = (sid: string, step?: DetailStep) => {
    setStart((x) => ({ step, n: x.n + 1 }));
    setOpen(step || open !== sid ? sid : null);
  };

  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (saving) return;
    const form = e.currentTarget;
    const data = new FormData(form);
    const name = String(data.get("name"))
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9_]/g, "_");
    // The value is read once, sent once, and the field is cleared now: the console never keeps what was typed.
    // The name stays, so a failed save only needs the value pasted again.
    const field = form.elements.namedItem("value") as HTMLInputElement;
    const value = field.value;
    field.value = "";
    if (!name || !value) return;
    if (db.secrets.some((s) => s.project === id && s.env === env && s.name === name)) {
      toast.error(`${name} already exists in ${env}`, {
        description: "Open it and add a new version to change its value.",
      });
      return;
    }
    // Sealing loads WebAssembly and the API may be waking up: say so at once, then turn the same toast into the result.
    setSaving(true);
    const busy = toast.loading(`Encrypting and saving ${name}…`);
    write(
      (r) => r.addSecret(id, env, name, value),
      (newId) => {
        db.setSecrets((ss) => [
          {
            id: newId ?? `sec_new_${ss.length}`,
            project: id,
            env,
            name,
            version: 1,
            updated: NOW,
            lastUsed: null,
            grants: [],
          },
          ...ss,
        ]);
        toast.success(`Saved ${name}`, {
          id: busy,
          description: `Encrypted in ${env}. Grant an agent access from its row.`,
        });
        setSaving(false);
        setAdding(false);
      },
      (m) => {
        toast.error(`${name} was not saved`, { id: busy, description: m });
        setSaving(false);
        field.focus();
      },
    );
  };

  return (
    <section>
      <Head title="Secrets" sub={p.description} />
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={env ?? ""} aria-label="Environment">
          {p.envs.map((v) => (
            <ToggleGroupItem
              key={v}
              size="sm"
              value={v}
              onClick={() => {
                location.hash = `#/secrets/${id}/secrets/${v}`;
                setOpen(null);
              }}
            >
              <span className={p.prod.includes(v) ? "text-(--warning-text)" : undefined}>{v}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full max-[860px]:flex-1 max-[860px]:basis-full">
          <span className="sr-only">Find a secret</span>
          <Icon name="search" />
          <Input type="search" placeholder="Find a secret" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <Button
          type="button"
          onClick={() => setAdding(true)}
          disabled={adding || role === "Viewer"}
          title={role === "Viewer" ? "Viewers cannot add secrets" : undefined}
        >
          <Icon name="plus" />
          Add secret
        </Button>
      </div>

      {adding && (
        <Card variant="panel" className="panel form mb-4">
          <form className="contents" onSubmit={add} aria-label="Add secret" aria-busy={saving}>
            <h2>Add a secret to {env}</h2>
            <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Name
                <Input
                  name="name"
                  required
                  readOnly={saving}
                  autoFocus
                  placeholder="STRIPE_SECRET_KEY"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Value
                <Input
                  name="value"
                  type="password"
                  required
                  readOnly={saving}
                  autoComplete="off"
                  placeholder="Paste the value"
                />
              </Label>
              <Button type="submit" disabled={saving}>
                {saving && <Spinner />}
                {saving ? "Saving…" : "Save secret"}
              </Button>
              <Button
                variant="ghost"
                type="button"
                style={{ justifySelf: "start" }}
                disabled={saving}
                onClick={() => setAdding(false)}
              >
                Cancel
              </Button>
            </div>
            <p className="hint">
              The value is encrypted in this browser before it is sent. After you save it, nobody can read it back here:
              not you, not an agent. It can only be replaced by a new version.
            </p>
          </form>
        </Card>
      )}

      {rows.length === 0 ? (
        q ? (
          <EmptyState kind="no-results" title={`No secret matches “${q}”`}>
            Nothing in {env} has that name.
          </EmptyState>
        ) : (
          <EmptyState title={`No secrets in ${env} yet`}>Add one, then grant an agent access to it.</EmptyState>
        )
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead>Agents with access</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((s) => (
                <Fragment key={s.id}>
                  <TableRow>
                    <TableCell>
                      <Button
                        variant="ghost"
                        type="button"
                        className="cell-btn"
                        aria-expanded={open === s.id}
                        onClick={() => show(s.id)}
                      >
                        <Icon name="arrow" />
                        {s.name}
                      </Button>
                    </TableCell>
                    <TableCell className="mono">v{s.version}</TableCell>
                    <TableCell>{ago(s.updated)}</TableCell>
                    <TableCell>
                      {s.grants.length ? (
                        s.grants.map((g) => g.agent).join(", ")
                      ) : (
                        <span className="text-muted-foreground">No agent</span>
                      )}
                    </TableCell>
                    <TableCell className={s.lastUsed === null ? "text-muted-foreground" : undefined}>
                      {ago(s.lastUsed)}
                    </TableCell>
                    <TableCell className="text-right">
                      <RowMenu
                        name={s.name}
                        actions={[
                          { label: open === s.id ? "Hide details" : "Details", run: () => show(s.id) },
                          ...(role === "Viewer"
                            ? []
                            : [
                                { label: "Grant access", run: () => show(s.id, "grant") },
                                { label: "New version", run: () => show(s.id, "rotate") },
                                { label: "Delete", run: () => show(s.id, "delete"), danger: true },
                              ]),
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                  {open === s.id && (
                    <TableRow className="detail">
                      <TableCell colSpan={6}>
                        <SecretDetail key={start.n} s={s} db={db} start={start.step} patch={(f) => patch(s.id, f)} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

type DetailStep = "grant" | "rotate" | "delete";

function SecretDetail({
  s,
  db,
  start,
  patch,
}: {
  s: Secret;
  db: Db;
  start?: DetailStep;
  patch: (f: (s: Secret) => Secret) => void;
}) {
  const [rotating, setRotating] = useState(start === "rotate");
  const [deleting, setDeleting] = useState(start === "delete");
  const [confirmName, setConfirmName] = useState("");
  const free = db.agents.filter((a) => !s.grants.some((g) => g.agent === a.name));
  const grant = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const secs = EXPIRY[Number(f.get("expiry"))]![1];
    const agent = String(f.get("agent")),
      expires = secs === null ? null : NOW + secs;
    write(
      (r) => r.grant(s.id, agent, expires),
      () => {
        patch((x) => ({ ...x, grants: [...x.grants, { agent, expires }] }));
        db.say(`Granted ${agent} access to ${s.name}`);
      },
      warn,
    );
  };
  return (
    <div className="detail-cols">
      <div>
        <h3>Agents with access</h3>
        {s.grants.length === 0 && (
          <p className="text-muted-foreground small" style={{ margin: "0 0 10px" }}>
            No agent can use this secret.
          </p>
        )}
        <ul className="m-0 mb-2.5 p-0 list-none">
          {s.grants.map((g) => (
            <li
              key={g.agent}
              className="flex min-h-[34px] items-center gap-2.5 border-t border-border first:border-t-0"
            >
              <span className="strong">{g.agent}</span>
              <span className="text-muted-foreground small">relay · {until(g.expires)}</span>
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto text-(--destructive-text)"
                type="button"
                onClick={() =>
                  write(
                    (r) => r.revoke(s.id, g.agent),
                    () => {
                      patch((x) => ({ ...x, grants: x.grants.filter((y) => y !== g) }));
                      db.say(`Revoked ${g.agent} from ${s.name}`);
                    },
                    warn,
                  )
                }
              >
                Revoke
              </Button>
            </li>
          ))}
        </ul>
        {free.length > 0 && (
          <form className="flex flex-wrap items-center gap-2" onSubmit={grant}>
            <Dropdown name="agent" aria-label="Agent" autoFocus={start === "grant"}>
              {free.map((a) => (
                <Option key={a.name}>{a.name}</Option>
              ))}
            </Dropdown>
            <Dropdown name="expiry" aria-label="Expiry" defaultValue={1}>
              {EXPIRY.map(([l], i) => (
                <Option key={l} value={i}>
                  {l}
                </Option>
              ))}
            </Dropdown>
            <Button variant="outline" size="sm" type="submit">
              Grant access
            </Button>
          </form>
        )}
      </div>
      <div>
        <h3>Versions</h3>
        <ul className="m-0 mb-2.5 p-0 list-none">
          {Array.from({ length: Math.min(3, s.version) }, (_, i) => (
            <li key={i} className="flex min-h-[34px] items-center gap-2.5 border-t border-border first:border-t-0">
              <span className="mono">v{s.version - i}</span>
              <span className="text-muted-foreground small">
                {i === 0 ? `current · ${ago(s.updated)}` : ago(s.updated - i * 30 * 86400)}
              </span>
            </li>
          ))}
        </ul>
        {rotating ? (
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              // Read once, sent once, and the field is cleared now: the console never keeps what was typed.
              const value = String(new FormData(e.currentTarget).get("value") ?? "");
              e.currentTarget.reset();
              if (!value) return;
              write(
                (r) => r.newVersion(s.project, s.env, s.id, s.version, value),
                (version) => {
                  const next = version ?? s.version + 1;
                  patch((x) => ({ ...x, version: next, updated: NOW }));
                  db.say(`${s.name} is now v${next}`);
                  setRotating(false);
                },
                warn,
              );
            }}
          >
            <Input
              name="value"
              type="password"
              required
              autoFocus
              autoComplete="off"
              aria-label="New value"
              placeholder="Paste the new value"
            />
            <Button variant="outline" size="sm" type="submit">
              Save v{s.version + 1}
            </Button>
            <Button variant="ghost" size="sm" type="button" onClick={() => setRotating(false)}>
              Cancel
            </Button>
          </form>
        ) : (
          <Button variant="outline" size="sm" type="button" onClick={() => setRotating(true)}>
            <Icon name="rotate" />
            New version
          </Button>
        )}
        <h3 className="mt-6">Delete</h3>
        {deleting ? (
          <form
            className="flex flex-col items-start gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (confirmName !== s.name) return;
              write(
                (r) => r.deleteSecret(s.project, s.env, s.id),
                () => {
                  db.setSecrets((ss) => ss.filter((x) => x.id !== s.id));
                  db.say(`Deleted ${s.name}`);
                },
                (m) => {
                  setDeleting(false);
                  warn(m);
                },
              );
            }}
          >
            <span className="small">
              {s.grants.length === 0
                ? "No agent uses it. "
                : `${plural(s.grants.length, "agent")} ${s.grants.length === 1 ? "loses" : "lose"} access right away. `}
              Type <b className="mono">{s.name}</b> to delete it from {s.env}.
            </span>
            <Input
              aria-label="Secret name to confirm"
              autoFocus
              autoComplete="off"
              spellCheck={false}
              value={confirmName}
              onChange={(e) => setConfirmName(e.target.value)}
            />
            <div className="flex gap-2">
              <Button variant="destructive" size="sm" type="submit" disabled={confirmName !== s.name}>
                Delete secret
              </Button>
              <Button
                variant="ghost"
                size="sm"
                type="button"
                onClick={() => {
                  setDeleting(false);
                  setConfirmName("");
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
        ) : (
          <Button
            variant="ghost"
            size="sm"
            className="text-(--destructive-text)"
            type="button"
            onClick={() => setDeleting(true)}
          >
            <Trash2 />
            Delete secret
          </Button>
        )}
      </div>
    </div>
  );
}

function Agents({ db }: { db: Db }) {
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [once, setOnce] = useState<string | null>(null);
  // The real enrollment secret, held only while its panel is open. On sample data there is none.
  const [enroll, setEnroll] = useState<string | null>(null);
  const create = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const name = String(f.get("name"))
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, "-");
    const description = String(f.get("description"));
    write(
      (r) => r.createAgent(name, description),
      (secret) => {
        db.setAgents((as) => [
          { name, description, icon: "s_terminal", machine: "not enrolled yet", enrolled: NOW, lastSeen: NOW },
          ...as,
        ]);
        setEnroll(secret ?? null);
        setOnce(name);
        setAdding(false);
      },
      warn,
    );
  };
  const grantsOf = (name: string) => db.secrets.filter((s) => s.grants.some((g) => g.agent === name));
  return (
    <section>
      <Head
        title="Agents"
        sub="An agent is an identity you enroll on one machine. It uses secrets through the gateway and never receives a value."
      >
        <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
          <Icon name="plus" />
          New agent
        </Button>
      </Head>
      {adding && (
        <Card variant="panel" className="panel form mb-4">
          <form className="contents" onSubmit={create} aria-label="New agent">
            <h2>New agent</h2>
            <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Name
                <Input
                  name="name"
                  required
                  autoFocus
                  placeholder="claude-laptop"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                What it is for
                <Input name="description" placeholder="Claude Code on my laptop" autoComplete="off" />
              </Label>
              <Button type="submit">Create agent</Button>
              <Button variant="ghost" type="button" style={{ justifySelf: "start" }} onClick={() => setAdding(false)}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}
      {once && (
        <Card variant="panel" className="panel once block" role="status">
          <h2>Enroll {once} now</h2>
          <p>Run this on the agent's machine. The enrollment secret is shown once and cannot be retrieved again.</p>
          <code className="block">
            smith agent enroll --name {once} --secret {enroll ?? "lse_sample_not_a_real_secret"}
          </code>
          <Button
            variant="outline"
            size="sm"
            type="button"
            style={{ marginTop: 12 }}
            onClick={() => {
              setOnce(null);
              setEnroll(null);
            }}
          >
            I have copied it
          </Button>
        </Card>
      )}
      <ul className="m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
        {db.agents.map((a) => {
          const gs = grantsOf(a.name);
          const live = db.sessions.some((s) => s.agent === a.name && s.state === "active");
          return (
            <li key={a.name} className="[&+&]:border-t [&+&]:border-border">
              <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3.5 py-2.5 pr-4 pl-2 min-[761px]:grid-cols-[minmax(0,1fr)_auto_72px_76px]">
                <Button
                  variant="ghost"
                  type="button"
                  className="flex h-auto min-w-0 items-center justify-start gap-3 rounded-[10px] px-2 py-1 text-left text-[length:inherit] leading-[inherit] font-[inherit] font-normal hover:bg-accent"
                  aria-expanded={open === a.name}
                  onClick={() => setOpen(open === a.name ? null : a.name)}
                >
                  <span className="av grid size-8 flex-none place-items-center rounded-[9px] bg-muted text-[15px] font-bold text-(--chip-text) [&_svg]:size-[18px]">
                    <AgentIcon a={a} />
                  </span>
                  <span className="grid min-w-0 gap-0.5">
                    <span className="mt-0.5 block truncate text-[13px] leading-[18px] text-muted-foreground">
                      <span className="text-[14px] font-semibold">{a.name}</span>
                      {live && <span className="live-dot" title="Has a live session" />}
                    </span>
                    <span className="mt-0.5 block truncate text-[13px] leading-[18px] text-muted-foreground">
                      {a.description} · {a.machine}
                    </span>
                  </span>
                </Button>
                <span className="text-muted-foreground small">{plural(gs.length, "secret")}</span>
                <span className="text-right text-muted-foreground small nowrap">{ago(a.lastSeen)}</span>
                <span />
              </div>
              {open === a.name && (
                <dl className="m-0 grid grid-cols-[110px_minmax(0,1fr)] gap-x-3.5 gap-y-1 pt-1 pr-4 pb-3.5 pl-15 text-[13px] [&>dd]:m-0 [&>dd]:wrap-anywhere [&>dt]:text-muted-foreground">
                  <dt>Enrolled</dt>
                  <dd>
                    {ago(a.enrolled)} on {a.machine}
                  </dd>
                  <dt>Can use</dt>
                  <dd>
                    {gs.length === 0 ? (
                      <span className="text-muted-foreground">
                        Nothing yet. Open a secret in Secrets and grant this agent access.
                      </span>
                    ) : (
                      <ul className="m-0 mb-2.5 p-0 list-none">
                        {gs.map((s) => (
                          <li
                            key={s.id}
                            className="flex min-h-[34px] items-center gap-2.5 border-t border-border first:border-t-0"
                          >
                            <span className="mono">{s.name}</span>
                            <span className="text-muted-foreground small">
                              {s.project} / {s.env} · {until(s.grants.find((g) => g.agent === a.name)!.expires)}
                            </span>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="ml-auto text-(--destructive-text)"
                              type="button"
                              onClick={() =>
                                write(
                                  (r) => r.revoke(s.id, a.name),
                                  () =>
                                    db.setSecrets((ss) =>
                                      ss.map((x) =>
                                        x.id === s.id
                                          ? { ...x, grants: x.grants.filter((g) => g.agent !== a.name) }
                                          : x,
                                      ),
                                    ),
                                  warn,
                                )
                              }
                            >
                              Revoke
                            </Button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </dd>
                  <dt>Enrollment</dt>
                  <dd className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      type="button"
                      onClick={() =>
                        write(
                          (r) => r.rotateEnrollment(a.name),
                          (secret) => {
                            setEnroll(secret ?? null);
                            setOnce(a.name);
                          },
                          warn,
                        )
                      }
                    >
                      <Icon name="rotate" />
                      Rotate enrollment secret
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      onClick={() =>
                        write(
                          (r) => r.deleteAgent(a.name),
                          () => {
                            db.setAgents((as) => as.filter((x) => x !== a));
                            db.say(`Removed ${a.name}`);
                          },
                          warn,
                        )
                      }
                    >
                      Remove agent
                    </Button>
                  </dd>
                </dl>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
