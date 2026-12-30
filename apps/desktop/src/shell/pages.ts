// Every page of the app, in the sidebar's order. A page owns its folder and nothing else: `Page`, `useCount` for the
// number beside its name, and its sample data (`sample.ts`, see `lib/sample.ts`).
import type { ComponentType } from "react";
import {
  Activity,
  Bot,
  KeyRound,
  LayoutGrid,
  Radio,
  Search,
  Settings,
  ShieldCheck,
  type LucideIcon,
} from "lucide-react";
import * as agents from "../pages/agents";
import * as approvals from "../pages/approvals";
import * as findings from "../pages/findings";
import * as home from "../pages/home";
import * as recordings from "../pages/recordings";
import * as secrets from "../pages/secrets";
import * as sessions from "../pages/sessions";
import * as settings from "../pages/settings";

// One of the pages below, or one thing on it: `findings/12`.
export type PageId = string;

/** What a page's folder exports from its `index.tsx`. */
interface PageModule {
  Page: ComponentType<{ go: (page: PageId) => void; item?: string }>;
  /** The page of one thing, in place of the whole page and its title. Without it `Page` opens the thing itself. */
  Item?: ComponentType<{ go: (page: PageId) => void; item: string }>;
  /** A hook: how many things wait on this page, shown beside its name. Undefined or 0: nothing. */
  useCount: () => number | undefined;
  /** What stands beside the page's title. */
  Tools?: ComponentType;
}

export interface PageEntry extends PageModule {
  id: PageId;
  name: string;
  icon: LucideIcon;
  /** What the page shows across the top of the window, for something the user should finish. `page` is the open one. */
  Banner?: ComponentType<{ page: PageId; item?: string; go: (page: PageId) => void }>;
}

/** Every page in the sidebar's order. Settings stays last: the shell draws it in the footer. */
export const PAGES: readonly PageEntry[] = [
  { id: "home", name: "Home", icon: LayoutGrid, Page: home.Page, Tools: home.Tools, useCount: home.useCount },
  { id: "approvals", name: "Approvals", icon: ShieldCheck, Page: approvals.Page, useCount: approvals.useCount },
  { id: "sessions", name: "Sessions", icon: Activity, Page: sessions.Page, useCount: sessions.useCount },
  { id: "agents", name: "Agents", icon: Bot, Page: agents.Page, useCount: agents.useCount },
  { id: "secrets", name: "Secrets", icon: KeyRound, Page: secrets.Page, useCount: secrets.useCount },
  {
    id: "findings",
    name: "Findings",
    icon: Search,
    Page: findings.Page,
    Item: findings.Item,
    useCount: findings.useCount,
  },
  {
    id: "recordings",
    name: "Recordings",
    icon: Radio,
    Page: recordings.Page,
    Item: recordings.Item,
    useCount: recordings.useCount,
    Banner: recordings.Banner,
  },
  { id: "settings", name: "Settings", icon: Settings, Page: settings.Page, useCount: settings.useCount },
];

export const isPage = (id: string): boolean => PAGES.some((p) => p.id === id);
