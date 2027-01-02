// The plans of Locksmith Cloud, as the pricing page shows them: the four columns, the comparison table and the
// questions under it. Words only: what a plan allows is decided in the private build, which checks that its own catalog
// says the same as this file. Nothing is sold here, and no paid plan shows a price: each says "Soon" (owner,
// 2027-01-02). Bullets are two to four words; exact
// numbers and protocols belong in the table.

export const PLAN_NAMES = ["Free", "Team", "Business", "Enterprise"] as const;
export type PlanName = (typeof PLAN_NAMES)[number];

export interface PlanColumn {
  name: PlanName;
  who: string;
  price: "$0" | "Soon";
  badge?: "Most popular" | "Best value";
  facts: [name: string, value: string][];
  includes: string;
  features: string[];
}

export const PLANS: PlanColumn[] = [
  {
    name: "Free",
    who: "For individuals and small projects",
    price: "$0",
    facts: [
      ["Users", "Up to 3"],
      ["Agents", "Unlimited"],
      ["Projects", "3"],
      ["Environments", "3 per project"],
      ["Requests / month", "10K"],
      ["Audit retention", "7 days"],
    ],
    includes: "Includes",
    features: [
      "Agent and MCP gateways",
      "Human-in-the-loop approvals",
      "On-device agent recordings",
      "Secrets, PKI and KMS",
      "Client-side encryption",
      "Post-quantum cryptography",
      "Tamper-evident audit log",
      "Two-factor authentication",
    ],
  },
  {
    name: "Team",
    who: "For teams running agents together",
    price: "Soon",
    badge: "Most popular",
    facts: [
      ["Users", "2 to 50"],
      ["Agents", "Unlimited"],
      ["Projects", "50"],
      ["Environments", "50 per project"],
      ["Requests / month", "25K per user"],
      ["Audit retention", "90 days"],
    ],
    includes: "Everything in Free, plus",
    features: [
      "SSO with OIDC and SAML",
      "Groups and project RBAC",
      "Secret change approvals",
      "Automatic secret rotation",
      "30-day point-in-time recovery",
      "Team-wide agent recordings",
      "Honeytoken alerts",
      "IP allowlist",
    ],
  },
  {
    name: "Business",
    who: "For companies with compliance needs",
    price: "Soon",
    badge: "Best value",
    facts: [
      ["Users", "5 to 100"],
      ["Agents", "Unlimited"],
      ["Projects", "Unlimited"],
      ["Environments", "Unlimited"],
      ["Requests / month", "50K per user"],
      ["Audit retention", "1 year"],
    ],
    includes: "Everything in Team, plus",
    features: [
      "SCIM provisioning",
      "Custom roles",
      "5-step approval policies",
      "Break-glass access",
      "SIEM log streaming",
      "3 SSO connections",
      "60-day point-in-time recovery",
      "Unlimited KMS keys",
      "Unlimited certificates",
      "Unlimited honeytokens",
    ],
  },
  {
    name: "Enterprise",
    who: "For custom terms or self-hosting",
    price: "Soon",
    facts: [
      ["Users", "Custom"],
      ["Agents", "Unlimited"],
      ["Projects", "Unlimited"],
      ["Environments", "Unlimited"],
      ["Requests / month", "Custom"],
      ["Audit retention", "1 year or custom"],
    ],
    includes: "Everything in Business, plus",
    features: [
      "Self-hosted deployment",
      "Linked workspaces²",
      "Automatic agent blocking",
      "Security event webhooks",
      "Dynamic secrets¹",
      "Custom root CA¹",
      "Unlimited SSO connections",
      "90-day point-in-time recovery",
      "Custom limits and terms",
    ],
  },
];

/** A cell of the comparison: included or not, or how much. */
export type Cell = boolean | string;
export interface CompareRow {
  name: string;
  about?: string;
  /** One cell for each plan, in the order of PLAN_NAMES. */
  cells: [Cell, Cell, Cell, Cell];
}
const row = (name: string, about: string, ...cells: CompareRow["cells"]): CompareRow => ({
  name,
  about: about || undefined,
  cells,
});
const U = "Unlimited";

export const COMPARE: { name: string; rows: CompareRow[] }[] = [
  {
    name: "Usage",
    rows: [
      row("Users", "Members and open invites", "Up to 3", "2 to 50", "5 to 100", "Custom"),
      row("AI agents", "Never billed", U, U, U, U),
      row("Projects", "", "3", "50", U, U),
      row("Environments per project", "", "3", "50", U, U),
      row("Secrets and versions", "", U, U, U, U),
      row(
        "Gateway requests per month",
        "Agent Gateway and MCP gateway",
        "10K",
        "25K per user",
        "50K per user",
        "Custom",
      ),
      row("Additional requests", "Off by default, with a spend cap", false, true, true, "Custom"),
      row("MCP servers", "", "10", "100", "100", "100"),
      row("Secret syncs", "GitHub Actions, Vercel, AWS and more", "5", U, U, U),
      row("Workload identities", "CI jobs and servers", "5", "50", U, U),
    ],
  },
  {
    name: "Agent security",
    rows: [
      row("Agent Gateway", "HTTP, Git, SSH, PostgreSQL, AWS, Google Cloud", true, true, true, true),
      row("MCP gateway", "Access rules for each tool", true, true, true, true),
      row("Human-in-the-loop approvals", "Approve a call before it runs", true, true, true, true),
      row(
        "Agent recordings",
        "Commands, files and connections",
        "On device",
        "5 GB per user",
        "5 GB per user",
        "5 GB per user",
      ),
      row("Honeytokens", "Alert when one is used", false, "5", U, U),
      row("Automatic agent blocking", "", false, false, false, true),
      row("Dynamic secrets", "PostgreSQL logins that expire", false, false, false, "Self-hosted"),
    ],
  },
  {
    name: "Secrets, keys and certificates",
    rows: [
      row("Client-side encryption", "Hybrid post-quantum: X25519 and ML-KEM-768", true, true, true, true),
      row("Secret rotation", "AWS IAM and PostgreSQL", false, true, true, true),
      row("Point-in-time recovery", "", false, "30 days", "60 days", "90 days"),
      row("KMS keys", "", "5", "25", U, U),
      row("KMS operations per month", "", "20K", "100K per user", U, U),
      row("Active certificates", "", "10", "500", U, U),
      row("Custom root CA", "Issue under your own root", false, false, false, "Self-hosted"),
    ],
  },
  {
    name: "Access control",
    rows: [
      row("Two-factor authentication", "Can be required for everyone", true, true, true, true),
      row("Single sign-on (SSO)", "OIDC and SAML 2.0", false, "1 connection", "3 connections", U),
      row("SCIM provisioning", "Users and groups", false, false, true, true),
      row("Groups and project RBAC", "", false, true, true, true),
      row("Custom roles", "", false, false, true, true),
      row("Secret change approvals", "", false, "1 step", "Up to 5 steps", "Up to 5 steps"),
      row("Break-glass access", "Bypass an approval, always logged", false, false, true, true),
      row("IP allowlist", "Up to 100 ranges", false, true, true, true),
      row("Linked workspaces", "Central policies for subsidiaries", false, false, false, "Cloud"),
    ],
  },
  {
    name: "Audit and support",
    rows: [
      row("Audit log retention", "", "7 days", "90 days", "1 year", "1 year or custom"),
      row("Tamper-evident log and export", "", true, true, true, true),
      row("SIEM log streaming", "Splunk, Datadog, Elastic, HTTPS", false, false, true, true),
      row("Security event webhooks", "Signed, up to 10 endpoints", false, false, false, true),
      row("Deployment", "", "Cloud or open source", "Cloud", "Cloud", "Cloud or self-hosted"),
      row("Support", "", "Community", "Email", "Email", "By contract"),
    ],
  },
];

export const PLAN_QUESTIONS = [
  {
    q: "What counts as a user?",
    a: "Everyone who can sign in to your workspace, and every open invite. Agents, CI jobs and servers are never billed.",
  },
  {
    q: "What is a gateway request?",
    a: "One call that an agent makes through the Agent Gateway or the MCP gateway. Reading, unlocking and exporting your own secrets never counts.",
  },
  {
    q: "What happens at a limit?",
    a: "You cannot add more until you upgrade. What you already have keeps working. On Free, gateway requests pause until next month. On Team and Business, you can turn on additional requests and set a spend cap.",
  },
  {
    q: "Can Locksmith read our secrets?",
    a: "Values are encrypted in your browser, so the API and the database hold only ciphertext. The gateway decrypts a value only to use it in a call you allowed.",
  },
  {
    q: "Can we self-host?",
    a: "Yes. The open source edition is free, with unlimited users, projects and agents. Enterprise adds the paid features on your own servers, with a license that works offline.",
  },
  {
    q: "What happens when we cancel?",
    a: "Your plan stays on until the end of the period you paid for, then moves to Free. You can still read and export everything.",
  },
];
