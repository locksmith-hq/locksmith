// What the ⌘K search lists: every page and tab the sidebar offers this viewer, plus the settings people look for by
// name (single sign-on, SCIM, the licence...). Pure, so page-search.test.ts checks it; PageSearch.tsx draws it.
import type { Nav } from "./nav";

export interface Entry {
  /** What the row says. */
  title: string;
  /** Where it is, as the sidebar names it ("Administration / Settings"). */
  where: string;
  href: string;
  group: "Pages" | "Settings";
  /** Other words that find it. */
  keywords: string[];
}

/** Words that find a page or tab, by its address. */
const PAGE_WORDS: Record<string, string[]> = {
  "#/billing": ["licence", "license", "plan", "billing", "upgrade", "seats", "subscription"],
  "#/members": ["users", "invite", "members", "roles", "team"],
  "#/mcp": ["connect", "ai tool", "claude", "cursor", "codex", "mcp"],
  "#/access/mcp-servers": ["mcp servers", "mcp directory", "mcp registry", "add mcp server", "upstream", "tools"],
  "#/api-keys": ["api key", "developer", "script", "terraform", "token"],
  "#/activity": ["audit", "log", "events", "history"],
  "#/notifications": ["alerts", "inbox"],
  "#/approvals": ["ask for access", "access request", "approve", "deny", "request mcp server"],
  "#/account": ["profile", "my account", "password", "avatar", "picture"],
};

/** Settings found by name, with the Settings tab that holds each. */
const SETTINGS: {
  tab: string;
  title: string;
  keywords: string[];
  href?: string;
  deletes?: true;
}[] = [
  {
    tab: "general",
    title: "Workspace name and icon",
    keywords: ["rename", "logo", "region", "organization"],
  },
  {
    tab: "general",
    title: "Delete workspace",
    keywords: ["delete", "close", "remove organization"],
    deletes: true,
  },
  {
    tab: "sign-in",
    title: "Sign-in methods",
    keywords: ["authentication", "login", "password", "google", "github"],
  },
  {
    tab: "sign-in",
    title: "Require two-factor authentication (2FA)",
    keywords: ["2fa", "mfa", "two-factor", "second step", "otp", "email code"],
  },
  {
    tab: "sign-in",
    // Its old address: it opens Authentication with the single sign-on card in view (movedSetting in nav.ts).
    href: "#/settings/sso",
    title: "Single sign-on (SSO)",
    keywords: ["sso", "saml", "oidc", "okta", "entra", "identity provider", "idp", "domain"],
  },
  {
    tab: "sign-in",
    href: "#/settings/scim",
    title: "SCIM provisioning",
    keywords: ["user provisioning", "scim", "directory", "provisioning", "sync users"],
  },
  {
    tab: "sign-in",
    href: "#/settings/ip-allowlist",
    title: "IP allowlist",
    keywords: ["ip address", "cidr", "network", "vpn", "allow list", "whitelist", "firewall", "restrict access"],
  },
  {
    tab: "controls",
    title: "Workspace controls",
    keywords: ["pause", "resume", "hold", "stop", "quarantine", "freeze"],
  },
];

/** Settings that sit on a page of their own rather than on a Settings tab, by that page's address. */
const ON_PAGES: { href: string; title: string; keywords: string[] }[] = [
  {
    href: "#/activity",
    title: "Audit file export",
    keywords: ["audit", "export", "ledger", "download"],
  },
  {
    href: "#/activity",
    title: "Audit streaming",
    keywords: ["siem", "stream", "audit", "webhook"],
  },
  {
    href: "#/projects",
    title: "Deleted projects",
    keywords: ["restore", "recover", "undelete", "deleted"],
  },
  {
    href: "#/access/settings",
    title: "Agent sign-in length",
    keywords: ["agent sign-in", "refresh token", "mcp client", "stay signed in", "session"],
  },
];

/** `canDelete`: whether General shows this viewer the card that deletes the workspace. */
export function searchEntries(nav: Nav, o: { planned: boolean; canDelete?: boolean }): Entry[] {
  const out: Entry[] = [];
  const page = (title: string, where: string, href: string, extra: string[] = []) =>
    out.push({
      title,
      where,
      href,
      group: "Pages",
      keywords: [...(PAGE_WORDS[href] ?? []), ...extra],
    });
  for (const t of nav.top) page(t.label, "", t.href);
  for (const product of [...nav.products, nav.workspace, ...(o.planned ? nav.planned : [])])
    for (const pg of product.pages) {
      // A page with tabs: the page (its first tab), then each other tab under it.
      const [first, ...rest] = pg.sections;
      if (!first) continue;
      page(pg.label, product.name, first.href, [product.name]);
      if (pg.id === "settings" && product === nav.workspace) continue; // its tabs are listed as settings below
      for (const s of rest) page(s.label, `${product.name} / ${pg.label}`, s.href, [pg.label]);
    }
  // The tabs of the project in scope, on its own page. Syncs sit on Integrations.
  for (const s of nav.projectPage?.sections ?? [])
    page(s.label, `Projects / ${nav.projectPage!.label}`, s.href, s.id === "integrations" ? ["syncs", "sync"] : []);
  page("User settings", "", "#/account");
  // The settings an owner or admin looks for, on the tabs this workspace has.
  const settings = nav.workspace.pages.find((p) => p.id === "settings");
  for (const s of SETTINGS) {
    if (s.deletes && !o.canDelete) continue;
    const tab = settings?.sections.find((x) => x.id === s.tab);
    if (tab)
      out.push({
        title: s.title,
        where: `Administration / Settings / ${tab.label}`,
        href: s.href ?? tab.href,
        group: "Settings",
        keywords: s.keywords,
      });
  }
  // Those on other pages, for owners and admins (who have Settings), where they have the page.
  const where = new Map<string, string>(nav.top.map((t) => [t.href, t.label]));
  for (const product of [...nav.products, nav.workspace])
    for (const pg of product.pages)
      for (const sec of pg.sections)
        where.set(sec.href, pg.sections.length > 1 ? `${product.name} / ${pg.label}` : product.name);
  for (const s of settings ? ON_PAGES : []) {
    const at = where.get(s.href);
    if (at !== undefined)
      out.push({
        title: s.title,
        where: at,
        href: s.href,
        group: "Settings",
        keywords: s.keywords,
      });
  }
  return out;
}

/** An entry's value for the command menu: its title, then where it is. */
export const valueOf = (e: Entry) => `${e.title} · ${e.where}`;

/**
 * How well a search matches an entry, for the command menu's filter: 0 hides it. Every typed word must start a word of
 * the title, a keyword or where it is ("sso" finds Single sign-on by its keyword, never Sessions by scattered letters).
 */
export function matchScore(value: string, search: string, keywords: string[] = []): number {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return 1;
  const [title = "", where = ""] = value.toLowerCase().split(" · ");
  const starts = (text: string, w: string) => text.startsWith(w) || text.split(/[\s/-]+/).some((x) => x.startsWith(w));
  const kw = keywords.map((k) => k.toLowerCase());
  let score = 1;
  for (const w of words) {
    const s = title.startsWith(w)
      ? 1
      : starts(title, w)
        ? 0.9
        : kw.some((k) => k === w)
          ? 0.85
          : kw.some((k) => starts(k, w))
            ? 0.7
            : starts(where, w)
              ? 0.4
              : 0;
    score = Math.min(score, s);
  }
  return score;
}
