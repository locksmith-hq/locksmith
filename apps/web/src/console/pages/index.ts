// Every console page that is not built into Console.tsx, keyed "<space>/<tab>" (see `spaces` in ../data.ts).
import { lazy } from "react";
import type { Pages } from "../kit";
import { pages as lobby } from "./lobby";
import { pages as lifecycle } from "./lifecycle";
import { pages as access } from "./access";
import { pages as bindings } from "./bindings";
import { pages as mcpServers } from "./mcp-servers";
import { pages as mcpAccess } from "./mcp-access";
import { pages as certs } from "./certs";
import { pages as kms } from "./kms";
import { pages as platform } from "./platform";
import { paid } from "../paid";
import { isLive } from "../live";

/**
 * Pages that run on sample data only and show a product of a paid plan (Access Broker, Security): loaded when one is
 * opened, so the free console's first load does not carry them. Their keys are listed here so the menu knows them
 * without loading the code; a test checks the list against the modules.
 */
export const LAZY_SAMPLE_PAGES = {
  broker: ["broker/resources", "broker/accounts", "broker/sessions", "broker/recordings", "broker/settings"],
  security: ["scan/findings", "scan/sources", "scan/rules", "scan/settings"],
} as const;
const lazyPages = (keys: readonly string[], load: () => Promise<{ pages: Pages }>): Pages =>
  Object.fromEntries(keys.map((k) => [k, lazy(() => load().then((m) => ({ default: m.pages[k]! })))]));
const broker = lazyPages(LAZY_SAMPLE_PAGES.broker, () => import("./broker"));
const security = lazyPages(LAZY_SAMPLE_PAGES.security, () => import("./security"));

const PAGES: Pages = {
  ...lobby,
  ...lifecycle,
  ...access,
  ...bindings,
  ...mcpServers,
  ...mcpAccess,
  ...certs,
  ...kms,
  ...broker,
  ...security,
  ...platform,
};

/**
 * The page for a key, open or paid. A paid page exists only in a build that has it (see ../paid.ts). On a workspace
 * connected to the API, a paid page with the key of an open page that runs on sample data only (History) takes its
 * place, since it reads the real data; on sample data the open page stays.
 */
export const pageFor = (key: string) =>
  (isLive() && !LIVE.has(key) ? paid.pages[key] : undefined) ?? PAGES[key] ?? paid.pages[key];

// The open pages that read the control plane when the console is connected to one (see ../live.ts). Every other open
// page still runs on example data, which must never appear in a real workspace, where it would read as the
// organization's own: with the API connected, those pages say they are not connected yet instead.
// History is sample-only; Syncs reads connections and syncs from the API: on a real workspace they are left out of the menu.
// The KMS pages switch to the API's keys, grants and KMS audit events (./kms-live.tsx).
const LIVE: ReadonlySet<string> = new Set([
  ...Object.keys(access),
  ...Object.keys(bindings),
  ...Object.keys(kms),
  ...Object.keys(mcpServers),
  ...Object.keys(mcpAccess),
  ...Object.keys(certs),
  ...Object.keys(lobby),
  "hub/notifications",
  "secrets/syncs",
]);

/** Whether a page may render in a workspace connected to the API. Paid pages bring their own data. */
export const liveReady = (key: string) => LIVE.has(key) || key in paid.pages;

/**
 * A space's menu without the open pages that run on sample data only, for a workspace connected to the API: they
 * would show made-up rows (or none, where the workspace has real ones). Pages that are not built at all stay, as planned.
 */
export const withoutSampleOnly = <T extends [string, ...unknown[]]>(space: string, tabs: T[]): T[] =>
  tabs.filter(([t]) => !(`${space}/${t}` in PAGES) || liveReady(`${space}/${t}`));
