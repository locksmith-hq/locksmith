// Every page of the app, in the sidebar's order. A page owns its folder and nothing else: `Page`, `useCount` for the
// number beside its name, and its sample data (`sample.ts`, see `lib/sample.ts`).
import type { ComponentType } from "react";
import { Activity, Bot, KeyRound, LayoutGrid, Search, Settings, ShieldCheck, type LucideIcon } from "lucide-react";
import * as agents from "../pages/agents";
import * as approvals from "../pages/approvals";
import * as findings from "../pages/findings";
import * as home from "../pages/home";
import * as secrets from "../pages/secrets";
import * as sessions from "../pages/sessions";
import * as settings from "../pages/settings";

export type PageId = "home" | "approvals" | "sessions" | "agents" | "secrets" | "findings" | "settings";

/** What a page's folder exports from its `index.tsx`. */
interface PageModule {
  Page: ComponentType<{ go: (page: PageId) => void }>;
  /** A hook: how many things wait on this page, shown beside its name. Undefined or 0: nothing. */
  useCount: () => number | undefined;
}

export interface PageEntry extends PageModule {
  id: PageId;
  name: string;
  icon: LucideIcon;
}

export const PAGES: readonly PageEntry[] = [
  { id: "home", name: "Home", icon: LayoutGrid, Page: home.Page, useCount: home.useCount },
  { id: "approvals", name: "Approvals", icon: ShieldCheck, Page: approvals.Page, useCount: approvals.useCount },
  { id: "sessions", name: "Sessions", icon: Activity, Page: sessions.Page, useCount: sessions.useCount },
  { id: "agents", name: "Agents", icon: Bot, Page: agents.Page, useCount: agents.useCount },
  { id: "secrets", name: "Secrets", icon: KeyRound, Page: secrets.Page, useCount: secrets.useCount },
  { id: "findings", name: "Findings", icon: Search, Page: findings.Page, useCount: findings.useCount },
  { id: "settings", name: "Settings", icon: Settings, Page: settings.Page, useCount: settings.useCount },
];

export const isPage = (id: string): id is PageId => PAGES.some((p) => p.id === id);
