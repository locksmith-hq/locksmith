// Every console page that is not built into Console.tsx, keyed "<space>/<tab>" (see `spaces` in ../data.ts).
import type { Pages } from "../kit";
import { pages as access } from "./access";
import { pages as lifecycle } from "./lifecycle";
import { whenShown } from "../lazy";
import { paid } from "../paid";
import { isLive } from "../live";

/**
 * Pages loaded when one is opened, so the console's first load does not carry them. Their keys are listed here so the
 * menu knows them without loading the code; a test checks the list against the modules.
 */
export const LAZY_PAGES = {
  lobby: ["secrets-lobby/overview"],
  bindings: ["access/bindings", "access/hosts"],
  mcpServers: ["access/mcp-servers", "access/mcp-requests"],
  mcpAccess: ["access/mcp-access", "access/mcp-mine", "access/mcp-activity", "secrets/mcp"],
  certs: ["certs/overview", "certs/certificates", "certs/authorities"],
  kms: ["keys/keys", "keys/clients", "keys/activity", "keys/settings"],
  platform: ["hub/notifications", "hub/mcp"],
  broker: ["broker/resources", "broker/accounts", "broker/sessions", "broker/recordings", "broker/settings"],
  security: ["scan/findings", "scan/sources", "scan/rules"],
} as const;
const lazyPages = (keys: readonly string[], load: () => Promise<{ pages: Pages }>): Pages =>
  Object.fromEntries(keys.map((k) => [k, whenShown(() => load().then((m) => m.pages[k]!))]));

const PAGES: Pages = {
  ...lazyPages(LAZY_PAGES.lobby, () => import("./lobby")),
  ...lifecycle,
  ...access,
  ...lazyPages(LAZY_PAGES.bindings, () => import("./bindings")),
  ...lazyPages(LAZY_PAGES.mcpServers, () => import("./mcp-servers")),
  ...lazyPages(LAZY_PAGES.mcpAccess, () => import("./mcp-access")),
  ...lazyPages(LAZY_PAGES.certs, () => import("./certs")),
  ...lazyPages(LAZY_PAGES.kms, () => import("./kms")),
  ...lazyPages(LAZY_PAGES.broker, () => import("./broker")),
  ...lazyPages(LAZY_PAGES.security, () => import("./security")),
  ...lazyPages(LAZY_PAGES.platform, () => import("./platform")),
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
  ...LAZY_PAGES.bindings,
  ...LAZY_PAGES.kms,
  ...LAZY_PAGES.mcpServers,
  ...LAZY_PAGES.mcpAccess,
  ...LAZY_PAGES.certs,
  ...LAZY_PAGES.lobby,
  ...LAZY_PAGES.security,
  "hub/notifications",
  "secrets/syncs",
  "broker/sessions",
]);

/** Whether a page may render in a workspace connected to the API. Paid pages bring their own data. */
export const liveReady = (key: string) => LIVE.has(key) || key in paid.pages;

/**
 * A space's menu without the open pages that run on sample data only, for a workspace connected to the API: they
 * would show made-up rows (or none, where the workspace has real ones). Pages that are not built at all stay, as planned.
 */
export const withoutSampleOnly = <T extends [string, ...unknown[]]>(space: string, tabs: T[]): T[] =>
  tabs.filter(([t]) => !(`${space}/${t}` in PAGES) || liveReady(`${space}/${t}`));
