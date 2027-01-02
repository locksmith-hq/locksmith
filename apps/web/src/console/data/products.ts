// The products of the sidebar, and the pages of each.
import type { Product } from "./types";
import type { IconName } from "../kit";

export const products: Product[] = [
  {
    id: "access",
    name: "Agent Gateway",
    icon: "relay",
    tint: "a",
    group: "Products",
    href: "#/access",
    blurb:
      "Give AI agents working access to APIs, Git, AWS and databases. Locksmith uses the credential for them, so no agent ever holds it.",
  },
  {
    id: "secrets",
    name: "Secret Management",
    icon: "key",
    tint: "d",
    group: "Products",
    href: "#/secrets",
    blurb: "Keep secrets per project and environment, with versions, rotation and sync to where your apps run.",
  },
  {
    id: "certs",
    name: "Certificates",
    icon: "certificate",
    tint: "b",
    group: "Products",
    blurb: "Run your own certificate authorities, and issue and revoke certificates for TLS and mTLS.",
  },
  {
    id: "keys",
    name: "KMS",
    icon: "lock",
    tint: "c",
    group: "Products",
    blurb:
      "Create and hold encryption and signing keys. Apps encrypt, decrypt, sign and verify without exporting a key.",
  },
  {
    id: "broker",
    name: "Access Broker",
    icon: "db",
    tint: "b",
    group: "Products",
    blurb: "Users and agents reach databases and servers through brokered, recorded sessions. No standing passwords.",
  },
  {
    id: "scan",
    name: "Security",
    icon: "shield",
    tint: "d",
    group: "Products",
    blurb: "Find keys that leaked into your repositories, and where each one is.",
  },
];
// Organization pages that are named in the sidebar but not built in the console yet.
export const extras: Product[] = [
  {
    id: "integrations",
    name: "Integrations",
    icon: "s_code",
    tint: "a",
    group: "",
    blurb: "Connect agents (Claude Code, Cursor, Codex), CI systems and cloud accounts.",
  },
  {
    id: "billing",
    name: "Usage and billing",
    icon: "clock",
    tint: "a",
    group: "",
    blurb: "Seats, agents and their requests this month. A billing problem never blocks unlock or export.",
  },
  {
    id: "settings",
    name: "Settings",
    icon: "s_window",
    tint: "a",
    group: "",
    blurb: "Name, region, sign-in methods and data export for this workspace.",
  },
];

// Each product is its own space: these are the sidebar items you get inside it. First item is the landing page.
export const spaces: Record<string, [tab: string, label: string, icon: IconName, group?: string][]> = {
  access: [
    ["sessions", "Sessions", "clock"],
    ["agents", "Agents", "sessions"],
    ["platforms", "Agent platforms", "run"],
    // Calls an agent's limits hold for a person's yes (agent data model v2, V6).
    ["approvals", "Approvals", "token"],
    ["grants", "Grants", "key"],
    ["bindings", "Bindings", "relay"],
    ["mcp-servers", "MCP servers", "s_terminal"],
    // Owners and admins only (navModel): every agent on every server.
    ["mcp-access", "Access map", "grid"],
    ["mcp-mine", "My access", "key"],
    ["mcp-activity", "Tool calls", "doc"],
    // Listed only in a build that has the requests inbox (navModel's `mcpRequests`).
    ["mcp-requests", "Requests", "token"],
    ["activity", "Activity", "doc"],
    ["settings", "Policies", "s_window"],
  ],
  secrets: [
    ["secrets", "Secrets", "key", "Secrets"],
    ["dynamic", "Dynamic secrets", "power", "Secrets"],
    ["compare", "Compare", "s_layers", "Secrets"],
    ["history", "History", "clock", "Secrets"],
    ["sharing", "Secret sharing", "arrow", "Secrets"],
    ["rotation", "Rotation", "rotate", "Lifecycle"],
    ["syncs", "Syncs", "relay", "Lifecycle"],
    ["access", "Agent access", "s_terminal", "Access"],
    ["mcp", "MCP tools", "token", "Access"],
    ["members", "Members", "sessions", "Access"],
    ["production", "Production access", "lock", "Access"],
    ["machines", "Machine identities", "run", "Access"],
    ["approvals", "Approvals", "token", "Access"],
    ["activity", "Activity", "doc", "Observe"],
    ["environments", "Environments", "s_layers", "Project"],
    ["settings", "Settings", "s_window", "Project"],
  ],
  // Secret Management with "All projects" in scope: only the pages that make sense across projects. Everything else
  // (rotation, syncs, members, environments, settings...) belongs to one project and appears once one is picked.
  "secrets-lobby": [
    ["secrets", "Secrets", "key"],
    ["activity", "Activity", "doc"],
    ["overview", "Overview", "grid"],
    ["sharing", "Secret sharing", "arrow"],
  ],
  certs: [
    ["overview", "Overview", "grid"],
    ["certificates", "Certificates", "certificate"],
    ["authorities", "Authorities", "shield"],
    ["alerts", "Expiry alerts", "s_window"],
    ["outside-roots", "Outside roots", "arrow"],
  ],
  keys: [
    ["keys", "Keys", "lock"],
    ["clients", "Clients", "s_terminal"],
    ["activity", "Activity", "doc"],
    ["settings", "Settings", "s_window"],
  ],
  broker: [
    ["resources", "Resources", "db"],
    ["accounts", "Accounts", "sessions"],
    ["sessions", "Sessions", "clock"],
    ["recordings", "Recordings", "s_window"],
    ["settings", "Settings", "s_window"],
  ],
  scan: [
    ["overview", "Overview", "grid", "Watch"],
    ["decoys", "Decoys", "key", "Watch"],
    ["detections", "Detections", "alert", "Watch"],
    ["webhooks", "Webhooks", "relay", "Watch"],
    ["findings", "Findings", "alert", "Scanning"],
    ["sources", "Sources", "git", "Scanning"],
    ["rules", "Rules", "shield", "Scanning"],
  ],
};
