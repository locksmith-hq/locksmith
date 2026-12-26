// The seam for pages that are not open source. The desktop app in this repository is the free product. Paid pages (the
// Agent Audit recordings pages) live in the private locksmith-cloud repository; its build copies them into ./paid
// (git-ignored here), and each file there calls `registerPaid`. Nothing in this repository may import from ./paid: the
// open build must work with that folder empty, and then the app simply has no paid page.
//
// A paid page that needs the Rust side adds its own part the same way, without touching a committed file: name the part
// in `src-tauri/src/paid/parts.txt`, give it a `src-tauri/src/paid/<name>/` folder with a `commands.txt` and a `mod.rs`,
// and allow its commands in `src-tauri/capabilities/paid.json` (all git-ignored and absent in the open build;
// `src-tauri/build.rs` wires them in through the committed `src-tauri/src/paid.rs` seam; see the README).
import type { ComponentType } from "react";
import type { LucideIcon } from "lucide-react";

/** A page a paid build adds to the sidebar, between the open pages and Settings. */
export interface PaidPage {
  /** A stable id, unique across the open pages. Used in the menu bar's `open-page` event. */
  id: string;
  /** The name beside its icon in the sidebar. */
  name: string;
  icon: LucideIcon;
  /** The page itself; `go` switches to another page by id, as for an open page. */
  Page: ComponentType<{ go: (page: string) => void }>;
  /** A hook: the number beside the name. Undefined or 0 shows nothing. */
  useCount: () => number | undefined;
  /**
   * A banner across the top of the window, for something the user should finish. `page` is the id of the open page. It
   * renders nothing when there is nothing.
   */
  Banner?: ComponentType<{ page: string; go: (page: string) => void }>;
  /** What the page adds to each agent of this computer, beside its state: a button that leads to what it has of it. */
  OfAgent?: ComponentType<{ agent: { id: string; name: string }; go: (page: string) => void }>;
}

const registered: PaidPage[] = [];

/**
 * A paid build's page file calls this as it loads, which `src/main.tsx` awaits before the first render. Registering the
 * same id twice is ignored, so a page file is safe to load more than once.
 */
export function registerPaid(page: PaidPage): void {
  if (!registered.some((p) => p.id === page.id)) registered.push(page);
}

/**
 * The paid pages this build has, by name: their files load at the same time, so the order they register in changes from
 * one start to the next. Empty in the open build.
 */
export const paidPages = (): readonly PaidPage[] => [...registered].sort((a, b) => a.name.localeCompare(b.name));
