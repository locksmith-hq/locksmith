// Every page of the app, in the sidebar's order. A page owns its folder and nothing else: `Page`, `useCount` for the
// number beside its name, and its sample data (`sample.ts`, see `lib/sample.ts`). A paid build adds its own pages
// through the seam in `../paid` (git-ignored, empty here); they sit between the open pages and Settings.
import type { ComponentType } from "react";
import { Activity, Bot, KeyRound, LayoutGrid, Search, Settings, ShieldCheck, type LucideIcon } from "lucide-react";
import { paidPages } from "../paid";
import * as agents from "../pages/agents";
import * as approvals from "../pages/approvals";
import * as findings from "../pages/findings";
import * as home from "../pages/home";
import * as secrets from "../pages/secrets";
import * as sessions from "../pages/sessions";
import * as settings from "../pages/settings";

// A page id: one of the open pages below, or an id a paid page registered. A string, so a paid page needs no change
// here.
export type PageId = string;

/** What a page's folder exports from its `index.tsx`. */
interface PageModule {
  Page: ComponentType<{ go: (page: PageId) => void }>;
  /** A hook: how many things wait on this page, shown beside its name. Undefined or 0: nothing. */
  useCount: () => number | undefined;
  /** What stands beside the page's title. */
  Tools?: ComponentType;
}

export interface PageEntry extends PageModule {
  id: PageId;
  name: string;
  icon: LucideIcon;
  /** What a paid page shows across the top of the window (`../paid`). */
  Banner?: ComponentType<{ page: PageId; go: (page: PageId) => void }>;
}

// The open product's pages, in sidebar order, without Settings: it stays last so the shell draws it in the footer.
const OPEN: readonly PageEntry[] = [
  { id: "home", name: "Home", icon: LayoutGrid, Page: home.Page, Tools: home.Tools, useCount: home.useCount },
  { id: "approvals", name: "Approvals", icon: ShieldCheck, Page: approvals.Page, useCount: approvals.useCount },
  { id: "sessions", name: "Sessions", icon: Activity, Page: sessions.Page, useCount: sessions.useCount },
  { id: "agents", name: "Agents", icon: Bot, Page: agents.Page, useCount: agents.useCount },
  { id: "secrets", name: "Secrets", icon: KeyRound, Page: secrets.Page, useCount: secrets.useCount },
  { id: "findings", name: "Findings", icon: Search, Page: findings.Page, useCount: findings.useCount },
];

const SETTINGS: PageEntry = {
  id: "settings",
  name: "Settings",
  icon: Settings,
  Page: settings.Page,
  useCount: settings.useCount,
};

/** Every page in the sidebar's order: the open pages, then any a paid build added, then Settings last. */
export function pages(): readonly PageEntry[] {
  return [...OPEN, ...paidPages(), SETTINGS];
}

export const isPage = (id: string): boolean => pages().some((p) => p.id === id);
