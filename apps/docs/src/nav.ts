// The site's structure: the top navigation's sections, and each section's sidebar. Items are page addresses (from
// the file under content/, see lib/core.mjs routeOf); their labels come from each page's `nav` or title. The build
// fails when a page is in no section or a section names a page that does not exist (build.mjs).

export interface NavItem {
  route: string;
  /** Pages under this one, shown when it or one of them is open. */
  children?: NavItem[];
}

interface NavGroup {
  title: string;
  items: NavItem[];
}

export interface NavSection {
  id: string;
  title: string;
  /** One line for the docs home page. */
  blurb: string;
  groups: NavGroup[];
}

export const SECTIONS: NavSection[] = [
  {
    id: "get-started",
    title: "Get started",
    blurb: "What Locksmith is, the words it uses, and your first agent working without a key.",
    groups: [
      {
        title: "Get started",
        items: [
          { route: "/get-started/introduction/" },
          { route: "/get-started/concepts/" },
          { route: "/get-started/install-the-cli/" },
          { route: "/get-started/connect-an-agent/" },
          { route: "/get-started/authorize-an-app/" },
          { route: "/get-started/cloud-and-self-hosted/" },
          { route: "/get-started/plans/" },
          { route: "/get-started/locksmith-cloud/" },
        ],
      },
    ],
  },
  {
    id: "secrets",
    title: "Secrets",
    blurb: "Keep secrets per project and environment, sealed before they leave your browser.",
    groups: [
      {
        title: "Secrets",
        items: [
          { route: "/secrets/projects-and-environments/" },
          { route: "/secrets/add-and-edit-secrets/" },
          { route: "/secrets/run-with-secrets/" },
          { route: "/secrets/share-links/" },
          { route: "/secrets/access-requests/" },
        ],
      },
      {
        title: "Sync",
        items: [{ route: "/secrets/sync-to-other-systems/" }, { route: "/secrets/kubernetes-sync/" }],
      },
      {
        title: "Protect",
        items: [
          { route: "/secrets/secret-scanning/" },
          { route: "/secrets/secret-rotation/" },
          { route: "/secrets/dynamic-secrets/" },
          { route: "/secrets/point-in-time-recovery/" },
        ],
      },
    ],
  },
  {
    id: "agent-gateway",
    title: "Agent gateway",
    blurb: "Agents call APIs, Git, databases and AWS through Locksmith and never hold the credential.",
    groups: [
      {
        title: "Agent gateway",
        items: [{ route: "/agent-gateway/how-it-works/" }, { route: "/agent-gateway/sessions/" }],
      },
      {
        title: "Relays",
        items: [
          { route: "/agent-gateway/http-relay/" },
          { route: "/agent-gateway/mcp-servers/" },
          { route: "/agent-gateway/git-databases-and-aws/" },
          { route: "/agent-gateway/ssh/" },
        ],
      },
      {
        title: "Control",
        items: [
          { route: "/agent-gateway/limits-and-approvals/" },
          { route: "/agent-gateway/agent-policy/" },
          { route: "/agent-gateway/workload-identity/" },
          { route: "/agent-gateway/audit-log/" },
        ],
      },
    ],
  },
  {
    id: "users-and-access",
    title: "Users and access",
    blurb: "Users, roles and groups, who approves a change, notifications and security monitoring.",
    groups: [
      {
        title: "Users",
        items: [
          { route: "/users-and-access/users-and-roles/" },
          { route: "/users-and-access/groups/" },
          { route: "/users-and-access/custom-roles/" },
          { route: "/users-and-access/linked-workspaces/" },
        ],
      },
      {
        title: "Oversight",
        items: [
          { route: "/users-and-access/change-approvals/" },
          { route: "/users-and-access/notifications/" },
          { route: "/users-and-access/security-monitoring/" },
        ],
      },
    ],
  },
  {
    id: "self-hosting",
    title: "Self-hosting",
    blurb: "Run Locksmith on your own server with Docker: install, configure, back up and upgrade.",
    groups: [
      {
        title: "Self-hosting",
        items: [
          { route: "/self-hosting/" },
          { route: "/self-hosting/quick-start/" },
          { route: "/self-hosting/kubernetes/" },
        ],
      },
      {
        title: "Configure",
        items: [
          { route: "/self-hosting/settings/" },
          { route: "/self-hosting/reverse-proxy/" },
          { route: "/self-hosting/internal-services/" },
          { route: "/self-hosting/enterprise/" },
          { route: "/self-hosting/audit-streaming/" },
          { route: "/self-hosting/kms/" },
          { route: "/self-hosting/certificates/" },
        ],
      },
      {
        title: "Operate",
        items: [
          { route: "/self-hosting/database-roles/" },
          { route: "/self-hosting/backup/" },
          { route: "/self-hosting/upgrade/" },
          { route: "/self-hosting/observability/" },
          { route: "/self-hosting/troubleshooting/" },
        ],
      },
    ],
  },
  {
    id: "sign-in",
    title: "Sign-in",
    blurb:
      "Ways to sign in, one account across them, single sign-on (SSO), two-factor authentication (2FA) and the IP allowlist.",
    groups: [
      {
        title: "Sign-in",
        items: [
          { route: "/sign-in/providers/" },
          { route: "/sign-in/account-linking/" },
          { route: "/sign-in/delete-your-account/" },
          { route: "/sign-in/single-sign-on/" },
          { route: "/sign-in/two-factor-authentication/" },
          { route: "/sign-in/ip-allowlist/" },
        ],
      },
    ],
  },
  {
    id: "reference",
    title: "Reference",
    blurb: "The smith command line, the HTTP API, agent integrations, releases and licences.",
    groups: [
      {
        title: "Reference",
        items: [
          { route: "/reference/cli/" },
          { route: "/reference/http-api/" },
          { route: "/reference/api-keys/" },
          { route: "/reference/integrations/" },
          { route: "/reference/docs-for-agents/" },
          { route: "/reference/releases/" },
          { route: "/reference/licensing/" },
        ],
      },
    ],
  },
  {
    id: "security",
    title: "Security",
    blurb: "How secrets stay sealed, post-quantum keys and how to report a problem.",
    groups: [
      {
        title: "Security",
        items: [
          { route: "/security/security-model/" },
          { route: "/security/post-quantum/" },
          { route: "/security/report-a-vulnerability/" },
        ],
      },
    ],
  },
];

/** Every page address in the order a reader meets them: the order of prev / next. */
export function readingOrder(sections: NavSection[] = SECTIONS): string[] {
  const out: string[] = [];
  const walk = (items: NavItem[]) => {
    for (const i of items) {
      out.push(i.route);
      if (i.children) walk(i.children);
    }
  };
  for (const s of sections) for (const g of s.groups) walk(g.items);
  return out;
}

/** The section and group a page belongs to, or null (the home page, 404). */
export function locate(route: string, sections: NavSection[] = SECTIONS) {
  const has = (items: NavItem[]): boolean => items.some((i) => i.route === route || has(i.children ?? []));
  for (const section of sections) for (const group of section.groups) if (has(group.items)) return { section, group };
  return null;
}
