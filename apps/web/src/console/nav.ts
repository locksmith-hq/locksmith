// The console's navigation (change u1-console-navigation): products and their pages in one sidebar, a page's
// sections as tabs. Pure, so nav.test.ts checks the mapping; the shell in Console.tsx only draws it.
import type { PermissionKey } from "./permissions";
import type { IconName } from "./kit";
import type { MenuPage } from "./paid";
import { decodePart, part } from "./page-key";

type Spaces = Record<string, [tab: string, label: string, icon: IconName, group?: string][]>;

interface Section {
  id: string;
  label: string;
  href: string;
}
interface Page {
  id: string;
  label: string;
  icon: IconName;
  sections: Section[];
}
interface NavProduct {
  id: string;
  name: string;
  icon: IconName;
  href: string;
  pages: Page[];
}
export interface Nav {
  top: (Section & { icon: IconName })[];
  products: NavProduct[];
  planned: NavProduct[];
  workspace: NavProduct;
  /** A project's own page, for its admins: under Projects (not in the sidebar), opened from Projects. */
  projectPage?: Page;
}
export interface Here {
  product?: NavProduct;
  page: Page | (Section & { icon: IconName });
  section: Section;
}

export interface NavInput {
  spaces: Spaces;
  products: { id: string; name: string; icon: IconName; planned: boolean }[];
  /** The project in scope, or undefined for all projects. */
  project?: string;
  projectAdmin: boolean;
  /** Whether the viewer manages any project: a project's admin gets the Projects list too, to open its page. */
  managesProjects?: boolean;
  /** Whether the viewer holds a workspace permission (permissions.ts): each page shows for whoever can use it. */
  can: (permission: PermissionKey) => boolean;
  /** Whether the viewer opens a paid page, by its key; `undefined` when the build names no permission for it. */
  opensPaid?: (page: string) => boolean | undefined;
  /**
   * Whether Administration has a Plan and billing page: only in a build with the billing module, for whoever may see it.
   */
  billing?: boolean;
  /** A self-hosted install: its billing page is the licence page, so it is called Licence. */
  selfHosted?: boolean;
  /** Whether Smith MCP has a Requests tab: only in a build that has the requests inbox (see paid.ts). */
  mcpRequests?: boolean;
  /** Pages a paid build adds to a product's menu (see paid.ts). */
  menu?: MenuPage[];
  /** Whether the build has the page with this key; an added tab without its page is left out. */
  hasPage?: (page: string) => boolean;
}

/** Administration > Settings, one tab each, in order. General keeps the page's own address (#/settings). */
const SETTINGS_TABS: [id: string, label: string, needs: PermissionKey][] = [
  ["general", "General", "workspace.settings"],
  ["sign-in", "Authentication", "sign_in.rules"],
  ["github-app", "GitHub App", "github_app.manage"],
  ["controls", "Workspace controls", "holds.manage"],
];

/**
 * Settings that had an address of their own and moved onto the page they act on: where an old link (a bookmark, an
 * email, the docs) now goes, and the card there to bring into view. Single sign-on and SCIM provisioning sit on
 * Authentication, in the card with id "sso", and the IP allowlist in the one with its own name; audit export and
 * streaming sit on Activity; Workspace controls was Holds. Where the build has a page for single sign-on or SCIM
 * provisioning that this user opens (`ownPage`), its address stays.
 */
export function movedSetting(route: string[], ownPage = false): { href: string; focus?: string } | undefined {
  if (route[0] !== "settings") return undefined;
  if (route[1] === "sso" || route[1] === "scim")
    return ownPage ? undefined : { href: "#/settings/sign-in", focus: "sso" };
  if (route[1] === "ip-allowlist") return { href: "#/settings/sign-in", focus: "ip-allowlist" };
  if (route[1] === "audit") return { href: "#/activity" };
  if (route[1] === "holds") return { href: "#/settings/controls" };
  return undefined;
}

/** How a product's sections group into pages: page id, label, and its section ids in tab order. */
const groups: Record<string, [id: string, label: string, sections: string[]][]> = {
  access: [
    ["sessions", "Sessions", ["sessions", "activity"]],
    ["agents", "Agents", ["agents", "platforms", "approvals"]],
    ["grants", "Grants", ["grants"]],
    ["bindings", "Bindings", ["bindings"]],
    ["mcp-servers", "Smith MCP", ["mcp-servers", "mcp-access", "mcp-mine", "mcp-activity", "mcp-requests"]],
    ["settings", "Policies", ["settings"]],
  ],
  secrets: [
    ["secrets", "Secrets", ["secrets", "compare", "history", "activity"]],
    ["lifecycle", "Lifecycle", ["rotation", "dynamic"]],
    ["sharing", "Secret sharing", ["sharing"]],
    ["access", "Access", ["access", "mcp", "members", "production", "machines", "approvals"]],
  ],
  "secrets-lobby": [
    ["secrets", "Secrets", ["secrets", "overview", "activity"]],
    ["sharing", "Secret sharing", ["sharing"]],
  ],
};
/** Sections of a project that only its admins open. */
const adminOnly = ["members", "production", "machines", "environments", "settings"];

/** The pages of secret scanning; the rest of Security is paid pages, each with a permission of its own. */
const scanning = ["findings", "sources", "rules"];

const pagesOf = (space: string, spaces: Spaces, href: (t: string) => string, keep: (t: string) => boolean): Page[] => {
  const all = spaces[space] ?? [];
  const section = (t: string): Section | undefined => {
    const s = all.find(([id]) => id === t);
    return s && keep(t) ? { id: t, label: s[1], href: href(t) } : undefined;
  };
  // A product without a grouping gets one page per section.
  const grouping = groups[space] ?? all.map(([t, label]) => [t, label, [t]] as [string, string, string[]]);
  return grouping
    .map(([id, label, ids]) => ({
      id,
      label,
      icon: all.find(([t]) => t === ids[0])?.[2] ?? "doc",
      sections: ids.map(section).filter((s): s is Section => !!s),
    }))
    .filter((p) => p.sections.length > 0);
};

export function navModel({
  spaces,
  products,
  project,
  projectAdmin,
  managesProjects = false,
  can,
  opensPaid = () => undefined,
  selfHosted = false,
  billing = true,
  mcpRequests = false,
  menu = [],
  hasPage = () => true,
}: NavInput): Nav {
  /** Puts what a paid build adds to `product` among its pages. `space` begins the key the shell looks a page up by. */
  const addPages = (pages: Page[], product: string, base: string, space: string) => {
    for (const m of menu.filter((x) => x.product === product)) {
      const sections = m.tabs
        .filter(([t]) => hasPage(`${space}/${t}`) && opensPaid(`${space}/${t}`) !== false)
        .map(([id, label]) => ({ id, label, href: `${base}/${id}` }));
      const at = pages.findIndex((x) => x.id === m.after);
      if (sections.length)
        pages.splice(at < 0 ? pages.length : at + 1, 0, {
          id: m.id,
          label: m.label,
          icon: m.icon,
          sections,
        });
    }
  };
  const product = (p: NavInput["products"][number]): NavProduct => {
    const pages =
      p.id === "access"
        ? pagesOf(
            "access",
            spaces,
            (t) => `#/access/${t}`,
            (t) => (t !== "mcp-requests" || mcpRequests) && (t !== "mcp-access" || can("agents.view")),
          )
        : p.id === "secrets"
          ? project
            ? pagesOf(
                "secrets",
                spaces,
                (t) => `#/secrets/${part(project)}/${t}`,
                (t) => projectAdmin || !adminOnly.includes(t),
              )
            : pagesOf(
                "secrets-lobby",
                spaces,
                (t) => (t === "secrets" ? "#/secrets" : t === "sharing" ? "#/sharing" : `#/sm/${t}`),
                () => true,
              )
          : pagesOf(
              p.id,
              spaces,
              (t) => `#/app/${p.id}/${t}`,
              (t) =>
                opensPaid(`${p.id}/${t}`) !== false &&
                (p.id !== "scan" || !scanning.includes(t) || can("scanning.view")),
            );
    // A project's own menu has only its pages; the added ones are the workspace's.
    if (!(p.id === "secrets" && project)) {
      const base = p.id === "access" ? "#/access" : p.id === "secrets" ? "#/sm" : `#/app/${p.id}`;
      addPages(pages, p.id, base, p.id === "secrets" ? "secrets-lobby" : p.id);
    }
    return {
      id: p.id,
      name: p.name,
      icon: p.icon,
      href: pages[0]?.sections[0]?.href ?? `#/app/${p.id}`,
      pages,
    };
  };
  const ws = (id: string, label: string, icon: IconName): Page => ({
    id,
    label,
    icon,
    sections: [{ id, label, href: `#/${id}` }],
  });
  // The install's own GitHub App: a self-hosted install only (the hosted service sets its app).
  const opens = (id: string, needs: PermissionKey) =>
    // These sit on Authentication, so whoever opens their setup gets the tab.
    can(needs) || (id === "sign-in" && ["sso", "scim", "ip-allowlist"].some((page) => opensPaid(`settings/${page}`)));
  const settings = SETTINGS_TABS.filter(([id, , needs]) => opens(id, needs) && (selfHosted || id !== "github-app")).map(
    ([id, label]) => ({
      id,
      label,
      href: id === "general" ? "#/settings" : `#/settings/${id}`,
    }),
  );
  const wsPages: Page[] = [
    ws("mcp", "Connect AI tools", "s_terminal"),
    ...(can("members.view") || opensPaid("members/groups") ? [ws("members", "User Management", "sessions")] : []),
    ...(can("service_accounts.manage") ? [ws("service-accounts", "Service accounts", "relay")] : []),
    ...(can("workspace.settings") ? [ws("environments", "Environments", "s_layers")] : []),
    ...(billing ? [ws("billing", selfHosted ? "Licence" : "Plan and billing", "card")] : []),
    ...(can("api_keys.manage") ? [ws("api-keys", "API keys", "key")] : []),
    ...(can("audit.view") ? [ws("activity", "Activity", "doc")] : []),
    // The server's own logs: only a self-hosted install serves them (one process, one workspace).
    ...(selfHosted && can("diagnostics.export") ? [ws("diagnostics", "Diagnostics", "monitor")] : []),
    ...(settings.length
      ? [
          {
            id: "settings",
            label: "Settings",
            icon: "s_window" as IconName,
            sections: settings,
          },
        ]
      : []),
  ];
  addPages(wsPages, "workspace", "#", "hub");
  return {
    top: [
      { id: "home", label: "Home", href: "#/home", icon: "grid" },
      {
        id: "notifications",
        label: "Notifications",
        href: "#/notifications",
        icon: "alert",
      },
      // Requests for access, for everyone: to ask, and to answer (AccessRequests.tsx).
      {
        id: "approvals",
        label: "Approvals",
        href: "#/approvals",
        icon: "token",
      },
      // The list of projects, for whoever manages one or all of them, or restores deleted ones (its address is unchanged).
      ...(can("projects.all") || managesProjects || opensPaid("settings/recovery")
        ? [
            {
              id: "projects",
              label: "Projects",
              href: "#/projects",
              icon: "s_folder" as IconName,
            },
          ]
        : []),
      // Connections every product uses, so not under Administration (its address is unchanged).
      {
        id: "integrations",
        label: "Integrations",
        href: "#/integrations",
        icon: "s_code",
      },
    ],
    // A product whose every page is closed to this user is not shown at all.
    products: products
      .filter((p) => !p.planned)
      .map(product)
      .filter((p) => p.pages.length > 0),
    planned: products.filter((p) => p.planned).map(product),
    workspace: {
      id: "workspace",
      name: "Administration",
      icon: "building",
      href: "#/mcp",
      pages: wsPages,
    },
    projectPage:
      project && projectAdmin
        ? {
            id: "project",
            label: project,
            icon: "s_folder",
            sections: [
              {
                id: "overview",
                label: "Overview",
                href: `#/projects/${part(project)}`,
              },
              // What the project syncs to, and the connections it can use.
              {
                id: "integrations",
                label: "Integrations",
                href: `#/projects/${part(project)}/integrations`,
              },
              {
                id: "settings",
                label: "Settings",
                href: `#/projects/${part(project)}/settings`,
              },
            ],
          }
        : undefined,
  };
}

/** The open page: the section whose address leads the route, or a product's first section on its bare address. */
export function current(nav: Nav, route: string[]): Here | undefined {
  const path = route.length ? route : ["home"];
  // A link's parts are encoded ("Web%20App"); the route's are not.
  const parts = (href: string) => href.slice(2).split("/").map(decodePart);
  const leads = (href: string) => parts(href).every((x, i) => path[i] === x);
  let best: (Here & { len: number }) | undefined;
  for (const t of nav.top)
    if (leads(t.href) && (!best || parts(t.href).length > best.len))
      best = { page: t, section: t, len: parts(t.href).length };
  for (const product of [...nav.products, ...nav.planned, nav.workspace])
    for (const page of product.pages)
      for (const section of page.sections) {
        const len = parts(section.href).length;
        if (leads(section.href) && (!best || len > best.len)) best = { product, page, section, len };
      }
  for (const section of nav.projectPage?.sections ?? []) {
    const len = parts(section.href).length;
    if (leads(section.href) && (!best || len > best.len)) best = { page: nav.projectPage!, section, len };
  }
  if (best) return { product: best.product, page: best.page, section: best.section };
  // A page reached from another one sits in that one's tree: the plans to upgrade to, under Plan and billing,
  // or Home where the console has no such page (the open build) or the viewer may not see it.
  const home = HOMES[path[0] ?? ""];
  if (home) return current(nav, home) ?? current(nav, ["home"]);
  // A product's bare address (#/access, #/secrets/<p>, #/app/<id>) is its first page.
  for (const product of [...nav.products, ...nav.planned]) {
    const page = product.pages[0];
    const section = page?.sections[0];
    if (section && parts(section.href).slice(0, -1).join("/") === path.join("/")) return { product, page, section };
  }
  return undefined;
}

/** Pages with no sidebar link of their own, and the page whose tree they sit in. */
const HOMES: Record<string, string[]> = { upgrade: ["billing"] };

/** The two menus outside the sidebar's links: the user menu (bottom) and the workspace switcher (top). */
export type Menu = "user" | "workspace";

/**
 * The menu a page belongs to when no sidebar link leads to it: User settings is the user menu's, creating or switching
 * a workspace is the workspace switcher's. Every page has one home: a sidebar link ([`current`]) or one of these.
 */
export function menuOf(route: string[]): Menu | undefined {
  const page = route[0] ?? "";
  if (page === "account") return "user";
  if (page === "welcome" || page === "switch") return "workspace";
  return undefined;
}

/**
 * Whether a top link (Home, Projects, ...) is the current page. Projects also stands for a project's own page,
 * when there is one: with no project in scope there is none, and a page no link names (User settings) marks nothing.
 */
export function topIsCurrent(nav: Nav, here: Here | undefined, top: Nav["top"][number]): boolean {
  if (!here) return false;
  return here.section === top || (top.id === "projects" && !!nav.projectPage && here.page === nav.projectPage);
}

/**
 * Where a page's own address goes when it is not a section's (#/secrets/<project>/lifecycle): the page's first tab.
 * Undefined when the route leads nowhere of the kind.
 */
export function pageRedirect(nav: Nav, route: string[]): string | undefined {
  const last = route[route.length - 1];
  if (!last || current(nav, route)) return undefined;
  const parent = route.slice(0, -1).join("/");
  for (const product of [...nav.products, nav.workspace])
    for (const page of product.pages) {
      const first = page.sections[0];
      if (page.id === last && first && first.href.slice(2).split("/").map(decodePart).slice(0, -1).join("/") === parent)
        return first.href;
    }
  return undefined;
}

/**
 * Project addresses that moved onto the project's own page: its settings and environments, and its syncs, which sit on
 * the Integrations tab (notification emails link to the old one). Undefined when the route is not one of them.
 */
export function movedProjectPage(route: string[]): string | undefined {
  const [page, project, tab] = route;
  if (!project || !tab) return undefined;
  if (page === "secrets") {
    if (tab === "syncs") return `#/projects/${part(project)}/integrations`;
    if (tab === "environments" || tab === "settings") return `#/projects/${part(project)}/settings`;
  }
  if (page === "projects" && project !== "new" && tab === "environments") return `#/projects/${part(project)}/settings`;
  return undefined;
}

/** The Secret Management tabs that exist both for all projects and for one, at their all-projects address. */
const BOTH: Record<string, string> = {
  secrets: "#/secrets",
  activity: "#/sm/activity",
  sharing: "#/sharing",
};

/**
 * Where the console goes when the viewer picks another scope in the project switcher: the same page and tab in the
 * new scope, so its data reloads for that scope. Undefined means stay on this address: a page that is not addressed
 * by project (Home, Projects, Sessions, Grants, the Administration pages) reads the scope from ScopeContext and reloads in place.
 * - A project's own page is addressed by project: it opens the new project's page on the same tab (for its admins);
 *   All projects, or a project the viewer does not manage, goes back to Projects.
 * - Secret Management: the open tab when the new scope has it, else Secrets.
 * - One session's page belongs to one project, so it goes back to the list.
 */
export function scopeHref(route: string[], to: string, o: { admin: boolean; tabs: string[] }): string | undefined {
  const [page = "", a, b] = route;
  if (page === "projects" && a && a !== "new")
    return to !== "all" && o.admin ? `#/projects/${part(to)}${b ? `/${b}` : ""}` : "#/projects";
  const tab =
    page === "secrets"
      ? a
        ? (b ?? "secrets")
        : "secrets"
      : page === "sharing"
        ? "sharing"
        : page === "sm"
          ? a
          : undefined;
  if (tab !== undefined) {
    if (to === "all") return BOTH[tab] ?? "#/secrets";
    return `#/secrets/${part(to)}/${o.tabs.includes(tab) ? tab : "secrets"}`;
  }
  if (page === "access" && a === "sessions" && b) return "#/access/sessions";
  if (page === "access" && a === "activity" && b) return "#/access/activity";
  return undefined;
}
