import { expect, test } from "vitest";
import {
  current,
  menuOf,
  movedProjectPage,
  navModel,
  pageRedirect,
  scopeHref,
  topIsCurrent,
  type NavInput,
} from "./nav";
import { products, spaces } from "./data";

const input = (over: Partial<NavInput> = {}): NavInput => ({
  spaces,
  products: products.map((p) => ({ ...p, planned: !p.href })),
  project: "acme-api",
  projectAdmin: true,
  can: () => true,
  ...over,
});
/** A member with no role of their own: no workspace permission, and no bill to see. */
const member: Partial<NavInput> = { can: () => false, billing: false };
const at = (hash: string, over?: Partial<NavInput>) => current(navModel(input(over)), hash.split("/").filter(Boolean));
const where = (hash: string, over?: Partial<NavInput>) => {
  const h = at(hash, over);
  return h && [h.product?.name, h.page.label, h.section.label];
};
const tabs = (product: string, page: string, over?: Partial<NavInput>) => {
  const n = navModel(input(over));
  const p = [...n.products, ...n.planned, n.workspace].find((x) => x.id === product);
  return p?.pages.find((x) => x.label === page)?.sections.map((s) => s.href);
};

test("Agent Gateway: Sessions holds Sessions and Activity, Agents holds Agent platforms, the rest are one-section pages", () => {
  expect(tabs("access", "Sessions")).toEqual(["#/access/sessions", "#/access/activity"]);
  expect(tabs("access", "Agents")).toEqual(["#/access/agents", "#/access/platforms", "#/access/approvals"]);
  expect(where("access/platforms")).toEqual(["Agent Gateway", "Agents", "Agent platforms"]);
  for (const p of ["Grants", "Bindings", "Policies"]) expect(tabs("access", p)).toHaveLength(1);
  expect(where("access/mcp-servers/s1/rules")).toEqual(["Agent Gateway", "Smith MCP", "MCP servers"]);
  expect(where("access/activity")).toEqual(["Agent Gateway", "Sessions", "Activity"]);
  expect(where("access")).toEqual(["Agent Gateway", "Sessions", "Sessions"]);
  expect(where("access/sessions/s-1")).toEqual(["Agent Gateway", "Sessions", "Sessions"]);
  expect(where("access/activity/session/s-1")).toEqual(["Agent Gateway", "Sessions", "Activity"]);
  expect(where("access/agents/claude")).toEqual(["Agent Gateway", "Agents", "Agents"]);
});

test("a project in scope: its pages and their tabs keep today's addresses", () => {
  const p = (t: string) => `#/secrets/acme-api/${t}`;
  expect(tabs("secrets", "Secrets")).toEqual([p("secrets"), p("compare"), p("history"), p("activity")]);
  expect(tabs("secrets", "Lifecycle")).toEqual([p("rotation"), p("dynamic")]);
  expect(tabs("secrets", "Secret sharing")).toEqual([p("sharing")]);
  expect(tabs("secrets", "Access")).toEqual([
    p("access"),
    p("mcp"),
    p("members"),
    p("production"),
    p("machines"),
    p("approvals"),
  ]);
  // The project's own page: Overview, what it syncs to, and its settings with its environments on them.
  expect(navModel(input()).projectPage?.sections.map((s) => s.href)).toEqual([
    "#/projects/acme-api",
    "#/projects/acme-api/integrations",
    "#/projects/acme-api/settings",
  ]);
  expect(where("secrets/acme-api/rotation")).toEqual(["Secret Management", "Lifecycle", "Rotation"]);
  expect(where("projects/acme-api/settings")).toEqual([undefined, "acme-api", "Settings"]);
  expect(where("projects/acme-api")).toEqual([undefined, "acme-api", "Overview"]);
  expect(where("projects/acme-api/integrations")).toEqual([undefined, "acme-api", "Integrations"]);
  expect(where("projects")).toEqual([undefined, "Projects", "Projects"]);
  expect(where("secrets/acme-api")).toEqual(["Secret Management", "Secrets", "Secrets"]);
  expect(where("secrets/acme-api/secrets/prod")).toEqual(["Secret Management", "Secrets", "Secrets"]);
});

test("not a project admin: no project page, and Access lists only what they open", () => {
  const dev = { projectAdmin: false };
  const pages = navModel(input(dev))
    .products.find((x) => x.id === "secrets")!
    .pages.map((p) => p.label);
  expect(pages).toEqual(["Secrets", "Lifecycle", "Secret sharing", "Access"]);
  expect(navModel(input(dev)).projectPage).toBeUndefined();
  expect(tabs("secrets", "Access", dev)).toEqual([
    "#/secrets/acme-api/access",
    "#/secrets/acme-api/mcp",
    "#/secrets/acme-api/approvals",
  ]);
});

test("all projects in scope: Secret Management lists only Secrets and Secret sharing", () => {
  const all = { project: undefined };
  const sm = navModel(input(all)).products.find((x) => x.id === "secrets")!;
  expect(sm.pages.map((p) => p.label)).toEqual(["Secrets", "Secret sharing"]);
  expect(tabs("secrets", "Secrets", all)).toEqual(["#/secrets", "#/sm/overview", "#/sm/activity"]);
  expect(where("secrets", all)).toEqual(["Secret Management", "Secrets", "Secrets"]);
  expect(where("sm/activity", all)).toEqual(["Secret Management", "Secrets", "Activity"]);
  expect(where("sharing", all)).toEqual(["Secret Management", "Secret sharing", "Secret sharing"]);
  expect(sm.href).toBe("#/secrets");
});

test("planned products: one page per section, under their own list", () => {
  const n = navModel(input());
  expect(n.products.map((p) => p.id)).toEqual(["access", "secrets"]);
  expect(n.planned.map((p) => p.id)).toEqual(["certs", "keys", "broker", "scan"]);
  expect(tabs("certs", "Authorities")).toEqual(["#/app/certs/authorities"]);
  expect(where("app/certs")).toEqual(["Certificates", "Overview", "Overview"]);
  expect(where("app/keys/clients")).toEqual(["KMS", "Clients", "Clients"]);
});

test("Administration: admin pages only for admins", () => {
  const labels = (admin: boolean) => navModel(input(admin ? {} : member)).workspace.pages.map((p) => p.label);
  expect(labels(false)).toEqual(["Connect AI tools"]);
  expect(labels(true)).toEqual([
    "Connect AI tools",
    "User Management",
    "Service accounts",
    "Environments",
    "Plan and billing",
    "API keys",
    "Activity",
    "Settings",
  ]);
  // Plan and billing shows a payment card.
  expect(navModel(input()).workspace.pages.find((p) => p.id === "billing")?.icon).toBe("card");
  // A self-hosted install's billing page is its licence (UX review M2).
  expect(navModel(input({ selfHosted: true })).workspace.pages.map((p) => p.label)).toContain("Licence");
  // The server's logs are a self-hosted install's own, for its owners and admins: one page, no tabs.
  const selfHostedPages = navModel(input({ selfHosted: true })).workspace.pages;
  expect(selfHostedPages.find((p) => p.id === "diagnostics")?.sections.map((s) => s.href)).toEqual(["#/diagnostics"]);
  expect(navModel(input({ ...member, selfHosted: true })).workspace.pages.map((p) => p.id)).not.toContain(
    "diagnostics",
  );
  expect(where("members/user/bob%40example.com")).toEqual(["Administration", "User Management", "User Management"]);
  expect(where("projects/new")).toEqual([undefined, "Projects", "Projects"]);
});

test("Home and Notifications have no product; the user and workspace menus' pages have no sidebar place", () => {
  expect(at("")?.section.id).toBe("home");
  expect(at("notifications")?.product).toBeUndefined();
  for (const h of ["account", "switch/1", "welcome", "hub-extension"]) expect(at(h)).toBeUndefined();
});

test("every section belongs to exactly one page", () => {
  const count = (pages: { sections: { id: string }[] }[]) => pages.flatMap((p) => p.sections.map((s) => s.id));
  const check = (space: string, pages: { sections: { id: string }[] }[]) => {
    const ids = count(pages);
    expect(new Set(ids).size).toBe(ids.length);
    expect([...ids].sort()).toEqual(spaces[space]!.map(([t]) => t).sort());
  };
  // With every optional page there (Requests is listed only in a build with its inbox).
  const n = navModel(input({ mcpRequests: true }));
  for (const p of [...n.products, ...n.planned])
    // A project's settings, with its environments, and its syncs are on the project's own page.
    check(
      p.id,
      p.id === "secrets"
        ? [...p.pages, { sections: [{ id: "environments" }, { id: "settings" }, { id: "syncs" }] }]
        : p.pages,
    );
  check("secrets-lobby", navModel(input({ project: undefined })).products.find((x) => x.id === "secrets")!.pages);
});

test("picking a scope keeps the open page and tab, in the new scope", () => {
  const go = (hash: string, to: string, o: Partial<Parameters<typeof scopeHref>[2]> = {}) =>
    scopeHref(hash.split("/").filter(Boolean), to, {
      admin: true,
      tabs: ["secrets", "history", "activity", "rotation", "sharing", "access"],
      ...o,
    });
  // Secret Management: the same tab where the new scope has it, else Secrets.
  expect(go("secrets/acme-api/rotation", "billing")).toBe("#/secrets/billing/rotation");
  expect(go("secrets/acme-api/secrets/prod", "billing")).toBe("#/secrets/billing/secrets");
  expect(go("secrets/acme-api/members", "billing")).toBe("#/secrets/billing/secrets");
  expect(go("secrets/acme-api/activity", "all")).toBe("#/sm/activity");
  expect(go("secrets/acme-api/sharing", "all")).toBe("#/sharing");
  expect(go("secrets/acme-api/rotation", "all")).toBe("#/secrets");
  expect(go("sm/activity", "billing")).toBe("#/secrets/billing/activity");
  expect(go("sm/overview", "billing")).toBe("#/secrets/billing/secrets");
  expect(go("sharing", "billing")).toBe("#/secrets/billing/sharing");
  expect(go("secrets", "billing")).toBe("#/secrets/billing/secrets");
  // Pages that read the scope stay where they are and reload.
  for (const h of ["access/sessions", "access/grants", "access/activity", "home"])
    expect(go(h, "billing")).toBeUndefined();
  expect(go("access/sessions/s-1", "billing")).toBe("#/access/sessions");
  // Administration pages stay where they are and reload for the new scope; only a project's own page,
  // addressed by project, opens the same tab for the new project. All projects goes back to Projects.
  for (const h of ["members", "integrations", "projects", "billing", "settings"]) {
    expect(go(h, "billing")).toBeUndefined();
    expect(go(h, "all")).toBeUndefined();
  }
  expect(go("projects/acme-api/settings", "billing")).toBe("#/projects/billing/settings");
  expect(go("projects/billing/settings", "acme-api")).toBe("#/projects/acme-api/settings");
  expect(go("projects/acme-api/settings", "all")).toBe("#/projects");
  expect(go("projects/acme-api/settings", "billing", { admin: false })).toBe("#/projects");
  expect(go("projects/acme-api", "billing")).toBe("#/projects/billing");
  expect(go("projects/acme-api/integrations", "billing")).toBe("#/projects/billing/integrations");
  expect(go("projects/new", "billing")).toBeUndefined();
});

test("a page's own address opens its first tab", () => {
  const n = navModel(input());
  expect(pageRedirect(n, ["secrets", "acme-api", "lifecycle"])).toBe("#/secrets/acme-api/rotation");
  expect(pageRedirect(n, ["secrets", "acme-api", "rotation"])).toBeUndefined();
  expect(pageRedirect(n, ["secrets", "acme-api", "nothing"])).toBeUndefined();
});

test("Smith MCP has a Requests tab only in a build with the requests inbox", () => {
  const views = ["#/access/mcp-servers", "#/access/mcp-access", "#/access/mcp-mine", "#/access/mcp-activity"];
  expect(tabs("access", "Smith MCP")).toEqual(views);
  expect(where("access/mcp-requests")).toBeUndefined();
  const inbox = { mcpRequests: true };
  expect(tabs("access", "Smith MCP", inbox)).toEqual([...views, "#/access/mcp-requests"]);
  expect(where("access/mcp-requests", inbox)).toEqual(["Agent Gateway", "Smith MCP", "Requests"]);
  expect(where("access/mcp-servers/s1/rules", inbox)).toEqual(["Agent Gateway", "Smith MCP", "MCP servers"]);
});

test("the access map across every server is for owners and admins; everyone has My access and Tool calls", () => {
  expect(tabs("access", "Smith MCP", member)).toEqual([
    "#/access/mcp-servers",
    "#/access/mcp-mine",
    "#/access/mcp-activity",
  ]);
  expect(where("access/mcp-access")).toEqual(["Agent Gateway", "Smith MCP", "Access map"]);
  expect(where("access/mcp-activity/claude-laptop")).toEqual(["Agent Gateway", "Smith MCP", "Tool calls"]);
  expect(where("secrets/acme-api/mcp")).toEqual(["Secret Management", "Access", "MCP tools"]);
});

test("a project whose name has a space, a slash or a # gets links that open it", () => {
  const n = { project: "Web App/2 #a?" };
  const p = (t: string) => `#/secrets/Web%20App%2F2%20%23a%3F/${t}`;
  expect(tabs("secrets", "Lifecycle", n)).toEqual([p("rotation"), p("dynamic")]);
  expect(navModel(input(n)).projectPage?.sections[2]?.href).toBe("#/projects/Web%20App%2F2%20%23a%3F/settings");
  // The console's route holds the name decoded, so the open page is found from it.
  const here = current(navModel(input(n)), ["secrets", "Web App/2 #a?", "dynamic"]);
  expect(here && [here.page.label, here.section.label]).toEqual(["Lifecycle", "Dynamic secrets"]);
  const settings = current(navModel(input(n)), ["projects", "Web App/2 #a?", "settings"]);
  expect(settings && [settings.page.label, settings.section.label]).toEqual(["Web App/2 #a?", "Settings"]);
  expect(pageRedirect(navModel(input(n)), ["secrets", "Web App/2 #a?", "lifecycle"])).toBe(p("rotation"));
  // Picking it in the project switcher.
  const go = (hash: string[]) => scopeHref(hash, "Web App", { admin: true, tabs: ["secrets", "rotation"] });
  expect(go(["secrets", "acme-api", "rotation"])).toBe("#/secrets/Web%20App/rotation");
  expect(go(["projects", "acme-api", "settings"])).toBe("#/projects/Web%20App/settings");
});

test("Certificates and Administration have icons of their own", () => {
  const n = navModel(input());
  const icons = [...n.products, ...n.planned].map((p) => p.icon);
  expect(n.workspace.icon).toBe("building");
  expect([...n.products, ...n.planned].find((p) => p.id === "certs")?.icon).toBe("certificate");
  // No two products, nor Administration, share an icon.
  expect(new Set([...icons, n.workspace.icon]).size).toBe(icons.length + 1);
});

test("Administration > Settings: one tab each for General, Authentication (with single sign-on and SCIM) and Workspace controls", () => {
  expect(tabs("workspace", "Settings")).toEqual(["#/settings", "#/settings/sign-in", "#/settings/controls"]);
  expect(where("settings")).toEqual(["Administration", "Settings", "General"]);
  expect(where("settings/sign-in")).toEqual(["Administration", "Settings", "Authentication"]);
  expect(where("settings/nope")).toEqual(["Administration", "Settings", "General"]);
});

test("Projects and Integrations are their own sidebar items under Notifications and Approvals, at the same address", () => {
  const n = navModel(input());
  expect(n.top.map((t) => t.id)).toEqual(["home", "notifications", "approvals", "projects", "integrations"]);
  expect(navModel(input(member)).top.map((t) => t.id)).toEqual(["home", "notifications", "approvals", "integrations"]);
  // A project's admin with no workspace permission gets the list too: it opens the project's page.
  expect(navModel(input({ ...member, managesProjects: true })).top.map((t) => t.id)).toContain("projects");
  expect(n.workspace.pages.some((p) => p.id === "projects")).toBe(false);
  expect(n.workspace.pages.some((p) => p.id === "integrations")).toBe(false);
  expect(at("integrations")?.section.href).toBe("#/integrations");
  expect(at("integrations")?.product).toBeUndefined();
});

test("a page no top link names, like User settings, marks no top link, with or without a project in scope", () => {
  for (const project of ["acme-api", undefined]) {
    const n = navModel(input({ project }));
    const marked = (hash: string) =>
      n.top.filter((t) => topIsCurrent(n, current(n, hash.split("/").filter(Boolean)), t)).map((t) => t.id);
    expect(marked("account")).toEqual([]);
    expect(marked("welcome")).toEqual([]);
    expect(marked("projects")).toEqual(["projects"]);
  }
  const n = navModel(input());
  expect(
    n.top.filter((t) => topIsCurrent(n, current(n, ["projects", "acme-api", "settings"]), t)).map((t) => t.id),
  ).toEqual(["projects"]);
});

test("every page sits in exactly one tree: one sidebar item or one menu, never two and never none", () => {
  const pages = [
    "home",
    "notifications",
    "projects",
    "projects/new",
    "integrations",
    "account",
    "welcome",
    "switch/1",
    "upgrade",
    "billing",
    "activity",
    "environments",
    "service-accounts",
    "service-accounts/svc_1",
    "mcp",
    "members",
    "members/groups",
    "settings",
    "settings/sign-in",
    "access",
    "access/agents",
    "access/grants",
    "access/settings",
    "access/mcp-servers",
    "app/certs",
    "app/keys",
    "secrets",
    "sharing",
    "sm/overview",
    "sm/activity",
  ];
  for (const project of [undefined, "acme-api"])
    for (const page of pages) {
      // The Secret Management lobby (no project open) is drawn with no project in scope, as the console does.
      const lobby = ["secrets", "sharing", "sm"].includes(page.split("/")[0]!);
      const n = navModel(input({ project: lobby ? undefined : project }));
      const route = page.split("/");
      const h = current(n, route);
      const homes = [
        ...n.top.filter((t) => topIsCurrent(n, h, t)).map((t) => t.id),
        ...(h?.product ? [h.product.id] : []),
        ...(menuOf(route) ? [menuOf(route)!] : []),
      ];
      expect([project, page, homes.length]).toEqual([project, page, 1]);
    }
  expect(where("upgrade")).toEqual(["Administration", "Plan and billing", "Plan and billing"]);
  // Without the billing module there is no such page: the plans sit under Home.
  const open = current(navModel(input({ billing: false })), ["upgrade"]);
  expect([open?.product, open?.page.label]).toEqual([undefined, "Home"]);
  expect(menuOf(["account"])).toBe("user");
  expect(menuOf(["welcome"])).toBe("workspace");
});

test("old addresses of settings that moved open the page they act on, with their card in view", async () => {
  const { movedSetting } = await import("./nav");
  expect(movedSetting(["settings", "holds"])).toEqual({ href: "#/settings/controls" });
  expect(movedSetting(["settings", "sso"])).toEqual({ href: "#/settings/sign-in", focus: "sso" });
  expect(movedSetting(["settings", "scim"])).toEqual({ href: "#/settings/sign-in", focus: "sso" });
  // A build with the page keeps the address.
  expect(movedSetting(["settings", "scim"], true)).toBeUndefined();
  expect(movedSetting(["settings", "ip-allowlist"])).toEqual({ href: "#/settings/sign-in", focus: "ip-allowlist" });
  expect(movedSetting(["settings", "audit"])).toEqual({ href: "#/activity" });
  // The tabs that stay, and every other page, keep their address.
  expect(movedSetting(["settings", "sign-in"])).toBeUndefined();
  expect(movedSetting(["settings"])).toBeUndefined();
  expect(movedSetting(["activity"])).toBeUndefined();
});

test("a member with a role of their own sees the pages their permissions open, and no more", () => {
  const pages = (...held: string[]) =>
    navModel(input({ ...member, selfHosted: true, can: (p) => held.includes(p) })).workspace.pages;
  const ids = (...held: string[]) => pages(...held).map((p) => p.id);
  expect(ids()).toEqual(["mcp"]);
  expect(ids("audit.view")).toEqual(["mcp", "activity"]);
  expect(ids("members.view")).toEqual(["mcp", "members"]);
  expect(ids("diagnostics.export")).toEqual(["mcp", "diagnostics"]);
  // Settings holds only the tabs they can use, and opens on the first of them.
  const settings = pages("sign_in.rules", "holds.manage").find((p) => p.id === "settings");
  expect(settings?.sections.map((s) => s.href)).toEqual(["#/settings/sign-in", "#/settings/controls"]);
  expect(navModel(input({ ...member, can: (p) => p === "projects.all" })).top.map((t) => t.id)).toContain("projects");
});

test("a project's syncs, environments and settings open on its own page from their old addresses", () => {
  expect(movedProjectPage(["secrets", "Web App", "syncs"])).toBe("#/projects/Web%20App/integrations");
  expect(movedProjectPage(["secrets", "acme-api", "environments"])).toBe("#/projects/acme-api/settings");
  expect(movedProjectPage(["secrets", "acme-api", "settings"])).toBe("#/projects/acme-api/settings");
  expect(movedProjectPage(["projects", "acme-api", "environments"])).toBe("#/projects/acme-api/settings");
  for (const r of [
    ["projects", "acme-api"],
    ["projects", "acme-api", "integrations"],
    ["projects", "new"],
    ["secrets"],
  ])
    expect(movedProjectPage(r)).toBeUndefined();
});

test("a role that opens one paid page gets the way to it, and nothing else", () => {
  const pages = (key?: string) => {
    const n = navModel(input({ ...member, opensPaid: (k) => k === key }));
    return [...n.top, ...n.workspace.pages].map((p) => p.id);
  };
  const plain = pages();
  const added = (key: string) => pages(key).filter((id) => !plain.includes(id));
  expect(plain).not.toContain("settings");
  expect(added("members/groups")).toEqual(["members"]);
  expect(added("settings/recovery")).toEqual(["projects"]);
  expect(added("settings/sso")).toEqual(["settings"]);
  expect(added("settings/ip-allowlist")).toEqual(["settings"]);
  const settings = navModel(input({ ...member, opensPaid: (k) => k === "settings/scim" })).workspace.pages.at(-1);
  expect(settings?.sections.map((s) => s.href)).toEqual(["#/settings/sign-in"]);
});

test("a product shows only the pages a user may open, and goes when they may open none", () => {
  const scan = (closed: (page: string) => boolean, scans = true) =>
    navModel(
      input({
        ...member,
        products: products.map((p) => ({ ...p, planned: false })),
        opensPaid: (k) => (closed(k) ? false : undefined),
        can: (k) => scans && k === "scanning.view",
      }),
    )
      .products.find((p) => p.id === "scan")
      ?.pages.flatMap((p) => p.sections.map((s) => s.href));
  const every = scan(() => false)!;
  expect(every).toContain("#/app/scan/decoys");
  expect(scan((k) => k === "scan/decoys")).toEqual(every.filter((h) => h !== "#/app/scan/decoys"));
  expect(scan(() => false, false)).toEqual(every.filter((h) => !/(findings|sources|rules)$/.test(h)));
  expect(scan((k) => k.startsWith("scan/"))).toBeUndefined();
});

test("a page a paid build adds sits after the page it names, for whoever opens one of its tabs", () => {
  const extra = {
    id: "reports",
    label: "Reports",
    icon: "doc" as const,
    tabs: [["reports", "All reports"]] as [string, string][],
  };
  const menu = [
    { ...extra, product: "access", after: "sessions", tabs: [...extra.tabs, ["plans", "Plans"]] as [string, string][] },
    { ...extra, product: "scan" },
    { ...extra, product: "secrets" },
  ];
  const labels = (product: string, over?: Partial<NavInput>) =>
    navModel(input({ menu, ...over }))
      .products.find((p) => p.id === product)
      ?.pages.map((p) => p.label);
  expect(labels("access")?.slice(0, 3)).toEqual(["Sessions", "Reports", "Agents"]);
  expect(tabs("access", "Reports", { menu })).toEqual(["#/access/reports", "#/access/plans"]);
  expect(where("access/reports/r-1", { menu })).toEqual(["Agent Gateway", "Reports", "All reports"]);
  expect(tabs("scan", "Reports", { menu })).toEqual(["#/app/scan/reports"]);
  // A project's menu has only its own pages.
  expect(labels("secrets")).not.toContain("Reports");
  expect(labels("secrets", { project: undefined })?.at(-1)).toBe("Reports");
  const closed = (page: string) => !page.startsWith("access/");
  expect(labels("access", { menu, opensPaid: closed })).not.toContain("Reports");
  // A tab without its page is left out, and Secret Management asks by the key its pages are opened with.
  const has = (...keys: string[]) => ({ menu, hasPage: (key: string) => keys.includes(key) });
  expect(tabs("access", "Reports", has("access/reports"))).toEqual(["#/access/reports"]);
  expect(labels("access", has("scan/reports"))).not.toContain("Reports");
  expect(labels("secrets", { project: undefined, ...has("secrets-lobby/reports") })).toContain("Reports");
  expect(labels("secrets", { project: undefined, ...has("secrets/reports") })).not.toContain("Reports");
});

test("a page a paid build adds to Administration has an address of its own there", () => {
  const menu = [
    {
      product: "workspace",
      after: "members",
      id: "reports",
      label: "Reports",
      icon: "doc" as const,
      tabs: [["reports", "All reports"]] as [string, string][],
    },
  ];
  const pages = (over?: Partial<NavInput>) => navModel(input({ menu, ...over })).workspace.pages.map((p) => p.label);
  const at = pages().indexOf("Reports");
  expect(pages()[at - 1]).toBe("User Management");
  expect(where("reports/r-1", { menu })).toEqual(["Administration", "Reports", "All reports"]);
  expect(pages({ hasPage: (key) => key !== "hub/reports" })).not.toContain("Reports");
  expect(pages({ opensPaid: (key) => key !== "hub/reports" })).not.toContain("Reports");
});
