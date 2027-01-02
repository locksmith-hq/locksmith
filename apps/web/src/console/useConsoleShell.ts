// What the console's shell knows and does, for the sidebar, the top bar and the open page.
import { useEffect, useMemo, useRef, useState } from "react";
import * as seed from "./data";
import type { Session } from "./data";
import { liveReady, pageFor, withoutSampleOnly } from "./pages";
import { gateOf, livePlan, type PlanId } from "./plans";
import { loadWhenIdle } from "./lazy";
import { pageKey, part, projectRoute } from "./page-key";
import { learnNew, onLearned, ownAccessChanged, pollingAllowed, projectNameOf, startWorkspace, write } from "./live";
import { useAppearance } from "@locksmith-hq/ui/appearance";
import { plural, useTimeZonePref } from "./time";
import { useSecrets } from "./pages/gateway-data";
import type { WorkspaceHold } from "@locksmith/control-plane-client";
import { agentStopper } from "./holds";
import { toast } from "sonner";
import { useNotices } from "./pages/platform-store";
import { paid } from "./paid";
import { can, opensByGrantOnly, opensPaid, type PermissionKey } from "./permissions";
import type { Acl, Db } from "./state";
import { current, movedProjectPage, movedSetting, navModel, pageRedirect, scopeHref } from "./nav";
import { settingPage } from "./setting-page";
import { selfHosted } from "./runtimeSettings";
import type { Scope } from "./scope";
import { NOW, type Trail, warn } from "./kit";
import { inProjectScope } from "./Sessions";
import { blockedUntil, endOf, type Block, type BlockEnd } from "./AgentBlock";
import { agentLabel } from "@locksmith-hq/ui/agent-logo";
import { changed, liveOffered, onLive, useLive } from "./live-updates";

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

/** A product stops being "Planned" once its first page exists, either built in or in ./pages. */
const built = (p: seed.Product) => {
  if (p.href) return true;
  return !!seed.spaces[p.id]?.some(([t]) => {
    const key = `${p.id}/${t}`;
    return !!pageFor(key) && (!seed.live.on || liveReady(key));
  });
};

/** Whether a reload would throw away what the user is doing: a dialog is open, or a field has the cursor. */
const writing = () =>
  !!document.querySelector('[role="dialog"], [role="alertdialog"]') ||
  !!document.activeElement?.matches("input, textarea, [contenteditable='true']");

/** The sample workspace's plan; `scripts/shots.mjs --plan` shows its pages on another one. */
const samplePlan = () =>
  ((import.meta.env.DEV && localStorage.getItem("locksmith.console.sample-plan")) || "Team") as PlanId;

/** What the console is showing: the open page and workspace, and the lists every page reads and changes. */
export function useConsoleShell() {
  useEffect(loadWhenIdle, []);
  // A project page's address names its project by its public id or its name, encoded or not ("Web%20App").
  const address = useRoute();
  const route = useMemo(() => projectRoute(address, projectNameOf), [address]);
  const [appearance, setAppearance] = useAppearance();
  // Every page formats times in the zone the viewer chose: re-render the console when they switch it.
  useTimeZonePref();
  const [sessions, setSessions] = useState(seed.sessions);
  // One copy of secrets and grants for the whole console, shared with the Grants, Policies and Overview pages.
  const [secrets, setSecrets] = useSecrets();
  const [agents, setAgents] = useState(seed.agents);
  // Pages that read the shared list (Smith MCP's rule and check forms) see an agent created or removed here.
  useEffect(() => void seed.agents.splice(0, seed.agents.length, ...agents), [agents]);
  const [paused, setPaused] = useState(seed.agentPause.on);
  // The workspace's live holds: the notice under the top bar, the agents pill and Settings > Workspace controls read them.
  const [holds, setHolds] = useState(seed.holds.items);
  const heldAgents = (items: WorkspaceHold[]) => items.some((h) => h.stops.includes("agents"));
  const changeHolds = (items: WorkspaceHold[]) => {
    setHolds(items);
    setPaused(heldAgents(items));
  };
  // Resume lifts the agents stop of every admin hold (the pause, a freeze). A hold that is not the admins' (billing, a
  // licence) keeps agents stopped until its owner lifts it, so the pill names it and offers no Resume. An API that
  // names no hold (an older one, or sample data) is taken to be the admin's pause.
  const otherStop = paused ? agentStopper(holds) : undefined;
  // A short confirmation after an action ("Saved X"): a toast in the corner, never text in the top bar.
  const say = (note: string) => {
    if (note) toast.success(note);
  };
  const [at, setAt] = useState(startWorkspace);
  const ws = seed.workspaces[at]!;
  const live = sessions.filter((s) => s.state === "active");
  const page = route[0] ?? "home";
  // Folded sidebar: an icon-only rail. Remembered per browser; the page works the same if storage is blocked.
  // Phone: the sidebar is a sheet behind the menu button; opening a page closes it.
  const [menu, setMenu] = useState(false);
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
  useEffect(() => setMenu(false), [where]);
  // For the phone layout (console.css), where a table's rows stack: each cell carries its column's heading.
  // shortcut: read from the rendered table, so every page's table gets it without changes; move it into the
  // kit's Table if another app needs the same.
  useEffect(() => {
    const main = document.querySelector("main");
    if (!main) return;
    const label = () => {
      for (const table of main.querySelectorAll("table")) {
        const heads = [...table.querySelectorAll("thead th")].map(
          // A heading that holds more than its name (a menu, a count) says its name itself.
          (th) => th.getAttribute("data-label") ?? th.textContent?.trim() ?? "",
        );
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
  // One subscription per workspace. With a control plane the workspace on screen shows the plan the API reports
  // (`GET /v1/entitlements`); the others show Free until they are opened.
  const [planOf, setPlanOf] = useState<PlanId[]>(() =>
    seed.live.on
      ? seed.workspaces.map((_, i) => (i === at ? (livePlan.id ?? "Free") : "Free"))
      : ["Free", samplePlan()],
  );
  // A user creates at most a few workspaces on any plan (decision WA-3, `GET /v1/me`); invites never count. With no
  // limit (self-hosted, or a server that sets none) nothing stops a new one.
  const created = seed.account.workspaces;
  const wsLimit = created && created.max !== null && created.created >= created.max ? created.max : null;
  const gate = gateOf(route); // the feature this address needs, when it is not in every plan
  const Billing = paid.billing; // only a build with the billing module has the page; the open console has none
  const [viewerAt, preview] = useState(0);
  const [pm, setPm] = useState(seed.projectMembers);
  const viewer = seed.members[viewerAt]!;
  const isAdmin = viewer.role === "Owner" || viewer.role === "Admin";
  const seesBilling = opensPaid("billing", viewer) ?? isAdmin;
  const [onbHeight, setOnbHeight] = useState(0);
  const allowed = (p: PermissionKey) => can(p, viewer);
  const everyProject = allowed("projects.all");
  const acl: Acl = {
    viewer,
    isAdmin,
    can: allowed,
    pm,
    setPm,
    preview,
    roleIn: (pid) => (everyProject ? "Admin" : pm[pid]?.[viewer.email]),
  };
  // A project the viewer cannot open is treated exactly like one that does not exist.
  const proj = page === "secrets" ? seed.projects.find((p) => p.id === route[1] && acl.roleIn(p.id)) : undefined;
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
  // The project scope (ScopeSwitch): one project the viewer can open, or "all". Projects belong to the workspace,
  // not to a product, so the scope sits in the header and every product reads it. Secret Management carries it in
  // the address; elsewhere it is remembered per workspace. Someone in exactly one project is simply in it.
  const visible = seed.projects.filter((p) => acl.roleIn(p.id));
  const only = visible.length === 1 && !everyProject ? visible[0]!.id : null;
  const scopeKey = `locksmith.console.scope.${ws.name}`;
  const [saved, setSaved] = useState(() => {
    try {
      return localStorage.getItem(scopeKey) ?? "all";
    } catch {
      return "all";
    }
  });
  // A project's own page lives under Projects: #/projects/<project>/<integrations|settings>, for its admins.
  const pageOf =
    page === "projects" && route[1] && route[1] !== "new"
      ? seed.projects.find((p) => p.id === route[1] && acl.roleIn(p.id) === "Admin")
      : undefined;
  const scope = only ?? proj?.id ?? pageOf?.id ?? (visible.some((p) => p.id === saved) ? saved : "all");
  // Opening a project (a link, a bookmark) makes it the remembered scope, as picking it in the switcher does.
  const opened = proj?.id ?? pageOf?.id;
  useEffect(() => {
    if (!opened || opened === saved) return;
    try {
      localStorage.setItem(scopeKey, opened);
    } catch {
      // private window: remembered for this page only
    }
    setSaved(opened);
  }, [opened]);
  // What the page is drawn for: a new page or a new project scope starts it afresh, so nothing of the old one shows. A
  // change of tab, the toggle of environments or a filter is not a new page (pageKey). A page that reads its own data
  // shows its own loading state; the shell adds no wait.
  const whole = `${pageKey(route)}@${scope}`;
  // Secret Management with one project in scope opens that project.
  useEffect(() => {
    if (page === "secrets" && !route[1] && scope !== "all") location.replace(`#/secrets/${part(scope)}`);
  }, [page, route[1], scope]);
  // Old addresses of a project's settings, environments and syncs open the project's page (see movedProjectPage).
  const movedTo = movedProjectPage(route);
  useEffect(() => {
    if (movedTo) location.replace(movedTo);
  }, [movedTo]);
  // Settings that moved onto the page they act on (see movedSetting): an old address opens the new place, and the card
  // it named is brought into view there.
  const [settingsFocus, setSettingsFocus] = useState<string>();
  const SettingPage = settingPage(route, planOf[at]!, viewer);
  useEffect(() => {
    const moved = movedSetting(route, !!SettingPage);
    if (!moved) return;
    setSettingsFocus(moved.focus);
    location.replace(moved.href);
  }, [page, route[1], SettingPage]); // eslint-disable-line react-hooks/exhaustive-deps
  // Members and Settings of a project are for its admins only.
  // On a real workspace a project's menu leaves out its sample-only pages (History, Syncs).
  // A product's menu leaves out the pages that would only say they come in a later release.
  const spaces = seed.live.on
    ? {
        ...Object.fromEntries(
          Object.entries(seed.spaces).map(([id, tabs]) => [
            id,
            tabs.filter(([t]) => !pageFor(`${id}/${t}`) || liveReady(`${id}/${t}`)),
          ]),
        ),
        secrets: withoutSampleOnly("secrets", seed.spaces.secrets ?? []).filter(
          // Someone given single secrets sees part of the project: every other environment would look incomplete.
          ([t]) => t !== "compare" || !opensByGrantOnly(scope),
        ),
        access: seed.spaces.access ?? [],
      }
    : seed.spaces;
  const items = (product ? spaces[product]! : []).filter(
    ([t]) =>
      !proj ||
      !["members", "production", "machines", "environments", "settings"].includes(t) ||
      acl.roleIn(proj.id) === "Admin",
  );
  const tab = (product === "access" ? route[1] : route[2]) ?? items[0]?.[0] ?? "";
  // One sidebar for the whole console (change u1-console-navigation): products with their pages, a page's sections as tabs.
  const nav = navModel({
    spaces,
    products: seed.products.map((p) => ({ ...p, planned: !built(p) })),
    // The all-projects pages (Secrets, Overview, Activity, Secret sharing) show their own menu whatever the scope.
    project: scope === "all" || lobby ? undefined : scope,
    projectAdmin: scope !== "all" && acl.roleIn(scope) === "Admin",
    managesProjects: visible.some((p) => acl.roleIn(p.id) === "Admin"),
    can: acl.can,
    opensPaid: (key) => opensPaid(key, viewer),
    // The open console has no bill and no page for one. A self-hosted paid build's is its licence page.
    billing: seesBilling && !!paid.billing,
    selfHosted: selfHosted(),
    mcpRequests: "mcp/requests" in paid.pages,
    menu: paid.menu,
    hasPage: (key) => key in paid.pages,
  });
  const here = current(nav, route);
  // The sidebar menu that is unfolded: the open page's, until its chevron folds it or another one's opens. Going to
  // another product unfolds that one.
  const [unfolded, setUnfolded] = useState({
    at: here?.product?.id,
    open: here?.product?.id,
  });
  if (unfolded.at !== here?.product?.id) setUnfolded({ at: here?.product?.id, open: here?.product?.id });
  const openMenu = (id: string | undefined) => setUnfolded((m) => ({ ...m, open: id }));
  // A page no project scopes, so the project switcher would change nothing there: Administration, Projects (but a project's
  // own page), Integrations, the gateway's Policies, and the products that do not read the scope (Certificates, Access
  // Broker, Security), and creating or switching a workspace.
  const workspaceWide =
    here?.product?.id === "workspace" ||
    ["integrations", "projects"].includes(here?.page.id ?? "") ||
    (here?.product?.id === "access" && here.page.id === "settings") ||
    ["certs", "broker", "scan"].includes(here?.product?.id ?? "") ||
    ["welcome", "switch"].includes(route[0] ?? "");
  // A page's own address (#/secrets/<project>/lifecycle) opens its first tab.
  const toTab = pageRedirect(nav, route);
  useEffect(() => {
    if (toTab) location.replace(toTab);
  }, [toTab]);
  // The project the pages that are not addressed by project (Home, Sessions, Grants, Activity) show, if not all.
  const inScope = scope === "all" ? undefined : scope;
  // Picking a scope keeps the open page (and its tab, where the new scope has it); see scopeHref.
  const pickScope = (s: string) => {
    try {
      localStorage.setItem(scopeKey, s);
    } catch {
      // private window: the choice lasts for this page only
    }
    setSaved(s);
    const to = scopeHref(route, s, {
      admin: s !== "all" && acl.roleIn(s) === "Admin",
      tabs: (spaces.secrets ?? [])
        .map(([t]) => t)
        .filter((t) => acl.roleIn(s) === "Admin" || !["members", "production", "machines"].includes(t)),
    });
    if (to && to !== location.hash) location.hash = to;
  };
  const scoped: Scope = { scope, project: inScope, pick: pickScope };
  const tabs = here && "sections" in here.page && here.page.sections.length > 1 ? here.page.sections : [];
  // A detail page open under the page (one server, one key...): its trail from <Crumbs>. The top bar's breadcrumb gets
  // a layer per step and the page's tabs give way to the detail's own, so a page never shows tabs under tabs.
  const [trail, setTrail] = useState<Trail | null>(null);
  const detail = trail && trail.length > 0 ? trail : null;
  // On a phone the tabs scroll sideways; keep the open one in view.
  useEffect(() => {
    document
      .querySelector('.page-tabs [data-slot="tabs-trigger"][data-state="active"]')
      ?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [where]);
  // User Management's rows (users and open invites) once the page has changed them, so the sidebar count follows.
  const [memberCount, setMemberCount] = useState<number>();
  const countOf = (product: string, pg: string) =>
    product === "access" && pg === "sessions"
      ? live.filter((x) => inProjectScope(x, inScope)).length
      : product === "secrets" && pg === "secrets"
        ? seed
            .counted(secrets)
            .filter((x) => (scope === "all" ? visible.some((p) => p.id === x.project) : x.project === scope)).length
        : product === "workspace" && pg === "members"
          ? (memberCount ?? seed.members.length)
          : undefined;

  // The page's copy marks the sessions ended; connected, the API revokes their tokens first and the rows still live
  // are read back (with "End all" it ends every live session, also ones reported since the page loaded).
  const ended = (ids: string[]) => (s: Session) =>
    ids.includes(s.id) ? { ...s, state: "revoked" as const, endedAt: NOW } : s;
  const revoke = (ids: string[]) => {
    const open = sessions.filter(seed.isOpen);
    const all = open.length > 0 && open.every((s) => ids.includes(s.id));
    write(
      (r) => r.revokeSessions(ids, all),
      (now) => {
        setSessions((ss) => {
          const marked = ss.map(ended(ids));
          if (!now) return marked;
          const fresh = new Set(now.map((s) => s.id));
          // Keep the ended rows shown under "Recently ended", replace the live ones with what the API lists.
          return [...now, ...marked.filter((s) => !seed.isOpen(s) && !fresh.has(s.id))];
        });
        say(`Ended ${plural(ids.length, "session")}. Their tokens are refused within 10 seconds.`);
      },
      warn,
    );
  };
  // A block lives on the agent (its profile when connected) and holds its live sessions; the agent keeps its sign-in
  // and connection, and the gateway refuses each call it makes until the block ends.
  const holdSessions = (of: (agent: string) => boolean, held: boolean) =>
    setSessions((ss) =>
      ss.map((s) => {
        if (!seed.isOpen(s) || !of(s.agent)) return s;
        return {
          ...s,
          state: held ? "blocked" : s.lastSeen + seed.LIVE_SECS > NOW ? "active" : "ended",
        };
      }),
    );
  const holdMemberSessions = (email: string, held: boolean) =>
    holdSessions((name) => agents.find((a) => a.name === name)?.profile?.person?.email === email, held);
  const setBlock = (name: string, b: Block) =>
    setAgents((as) =>
      as.map((a) =>
        a.name !== name ? a : a.profile ? { ...a, profile: { ...a.profile, block: b ?? null } } : { ...a, block: b },
      ),
    );
  const block = (name: string, d: BlockEnd) =>
    write(
      (r) => r.blockAgent(name, d),
      (answer) => {
        const b = { until: answer ? answer.until : endOf(d) };
        setBlock(name, b);
        holdSessions((agent) => agent === name, true);
        say(`Blocked ${agentLabel(name).name} ${blockedUntil(b)}. Locksmith refuses it within 10 seconds.`);
      },
      warn,
    );
  const unblock = (name: string) =>
    write(
      (r) => r.unblockAgent(name),
      () => {
        setBlock(name, null);
        holdSessions((agent) => agent === name, false);
        say(`Unblocked ${agentLabel(name).name}`);
      },
      warn,
    );
  const pause = () =>
    write(
      (r) => r.pauseAgents(true),
      (now) => {
        setSessions((ss) => ss.map(ended(live.map((s) => s.id))));
        if (now) setHolds(now.holds);
        setPaused(true);
        say("Agents paused. Every agent is refused within 10 seconds.");
      },
      warn,
    );
  // The pill follows what the server says after the resume, never the click: another hold can still stop agents.
  const resume = () =>
    write(
      (r) => r.pauseAgents(false),
      (now) => {
        if (!now) {
          setPaused(false);
          return say("Agents resumed");
        }
        setHolds(now.holds);
        setPaused(now.paused);
        if (!now.paused) return say("Agents resumed");
        const by = now.holds.find((h) => h.stops.includes("agents"));
        warn(by ? `Agents are still paused: ${by.reason}` : "Agents are still stopped.");
      },
      (message) => {
        // pauseAgents read the holds again on a refusal, so a hold that blocks Resume shows up.
        setHolds([...seed.holds.items]);
        warn(message);
      },
    );
  // Connected, the Sessions page reads the live sessions again when the server says they changed. Where the server has no
  // live updates it reads every 15 seconds while it is open, visible and in use (pollingAllowed), so a tab left open does
  // not keep the database awake.
  const onSessions = seed.live.on && product === "access" && tab === "sessions";
  const readSessions = () =>
    write(
      (r) => r.sessions(),
      (now) =>
        now &&
        setSessions((ss) => {
          const fresh = new Set(now.map((s) => s.id));
          return [...now, ...ss.filter((s) => !seed.isOpen(s) && !fresh.has(s.id))];
        }),
      () => {}, // a missed refresh keeps what is shown; the next one tries again
    );
  useLive("sessions", readSessions, onSessions);
  useEffect(() => {
    if (!onSessions) return;
    const t = setInterval(() => pollingAllowed() && changed("sessions"), 15_000);
    return () => clearInterval(t);
  }, [onSessions]);
  // A session that ends because its agent went quiet for 15 minutes changes nothing on the server, so no message says so: read again once
  // the next one is due to end. The browser's clock may be ahead, so not sooner than in 15 seconds.
  const nextEnd = onSessions
    ? Math.min(...sessions.filter(seed.isOpen).map((s) => s.lastSeen + seed.LIVE_SECS))
    : Infinity;
  useEffect(() => {
    if (nextEnd === Infinity) return;
    const wait = Math.max(nextEnd * 1000 - Date.now() + 2_000, 15_000);
    const t = setTimeout(() => changed("sessions"), Math.min(wait, 2 ** 31 - 1));
    return () => clearTimeout(t);
  }, [nextEnd, sessions]);
  // Connected, the holds are read again when the viewer opens another page or comes back to the tab (at most every 10
  // seconds), and when the server says they changed, so a hold placed while the console was open (billing, a quarantine,
  // another admin) shows its notice, and a lifted one stops showing, without a reload.
  const holdsReadAt = useRef(Date.now());
  const readHolds = () => {
    holdsReadAt.current = Date.now();
    write(
      (r) => r.holds(),
      // Only an answer from the API replaces the holds: without one, a paused workspace stays shown as paused.
      (now) => now && changeHolds(now),
      () => {}, // a failed read keeps what is shown; the next page or focus tries again
    );
  };
  useLive("holds", readHolds, seed.live.on);
  useEffect(() => {
    if (!seed.live.on) return;
    const reread = () => {
      if (document.visibilityState === "hidden" || Date.now() - holdsReadAt.current < 10_000) return;
      readHolds();
    };
    reread();
    window.addEventListener("focus", reread);
    return () => window.removeEventListener("focus", reread);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- changeHolds only sets state
  }, [address]);
  // What a connected app, another user or another tab made shows without a reload: read on opening a page and on coming
  // back to the tab, at most every 5 seconds, and when the server says something changed. A look that comes too soon
  // waits for its turn instead of being dropped. No timer reads it again: a page left open does not poll.
  // The viewer's own access is looked at with it. When it changed, or they left the workspace, the console opens again
  // with what they may see now: at once, or by a button when that would throw away something they are writing.
  const learnedAt = useRef(0);
  const toldOfAccess = useRef(false);
  useEffect(
    () =>
      onLearned((found) => {
        setAgents((as) => [...as, ...found.agents.filter((n) => !as.some((a) => a.name === n.name))]);
        setPm((now) => ({ ...now, ...found.projectMembers }));
      }),
    [],
  );
  useEffect(() => {
    if (!seed.live.on) return;
    let later: ReturnType<typeof setTimeout> | undefined;
    const learn = (opened = false) => {
      clearTimeout(later);
      if (document.visibilityState === "hidden") return;
      const wait = learnedAt.current + 5_000 - Date.now();
      if (wait > 0) {
        later = setTimeout(() => learn(opened), wait);
        return;
      }
      learnedAt.current = Date.now();
      learnNew().catch(() => {}); // a failed read keeps what is shown; the next look tries again
      // The server says when access changed, so opening a page asks only where it cannot.
      if (opened && liveOffered()) return;
      ownAccessChanged().then(
        (changed) => {
          if (!changed || toldOfAccess.current) return;
          if (!writing()) return location.reload();
          toldOfAccess.current = true;
          toast("Your access in this workspace changed", {
            description: "Reload to see what you can open now.",
            duration: Infinity,
            action: { label: "Reload", onClick: () => location.reload() },
          });
        },
        () => {},
      );
    };
    learn(true);
    const look = () => learn();
    const unhear = onLive("access", look);
    window.addEventListener("focus", look);
    return () => {
      unhear();
      clearTimeout(later);
      window.removeEventListener("focus", look);
    };
  }, [address]);
  const db: Db = {
    sessions,
    secrets,
    agents,
    paused,
    revoke,
    block,
    unblock,
    pause,
    resume,
    setSecrets,
    setAgents,
    say,
  };
  return {
    nav,
    here,
    unread,
    unfolded,
    openMenu,
    countOf,
    route,
    planOf,
    at,
    appearance,
    setAppearance,
    proj,
    paused,
    setMenu,
    everyProject,
    visible,
    workspaceWide,
    lobby,
    only,
    scope,
    detail,
    otherStop,
    viewerAt,
    viewer,
    preview,
    acl,
    resume,
    wsLimit,
    gate,
    tabs,
    page,
    db,
    tab,
    say,
    where,
    HubPage,
    agents,
    block,
    unblock,
    Billing,
    seesBilling,
    setPlanOf,
    ws,
    pageOf,
    live,
    SettingPage,
    holds,
    changeHolds,
    settingsFocus,
    setSettingsFocus,
    setMemberCount,
    holdMemberSessions,
    product,
    setAt,
    scoped,
    folded,
    fold,
    onbHeight,
    setTrail,
    whole,
    menu,
    isAdmin,
    setOnbHeight,
  };
}

export type ConsoleShell = ReturnType<typeof useConsoleShell>;
