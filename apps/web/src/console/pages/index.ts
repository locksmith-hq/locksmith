// Every console page that is not built into Console.tsx, keyed "<space>/<tab>" (see `spaces` in ../data.ts).
import type { Pages } from "../kit";
import { pages as lobby } from "./lobby";
import { pages as lifecycle } from "./lifecycle";
import { pages as access } from "./access";
import { pages as bindings } from "./bindings";
import { pages as mcpServers } from "./mcp-servers";
import { pages as mcpAccess } from "./mcp-access";
import { pages as certs } from "./certs";
import { pages as kms } from "./kms";
import { pages as broker } from "./broker";
import { pages as security } from "./security";
import { pages as platform } from "./platform";
import { paid } from "../paid";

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

/** The page for a key, open or paid. A paid page exists only in a build that has it (see ../paid.ts). */
export const pageFor = (key: string) => PAGES[key] ?? paid.pages[key];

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
