// Every word on the landing page that describes the product, in one place. The page is honest about the stage:
// a line says "built" only when it is in the open-source repository today. When something ships, change its
// line; when a section is ready to grow (pricing, docs, customers), add its words here and its file to App.tsx.
//
// The names, ids and times inside the product pictures (the hero's pieces, the app window, the secrets table)
// are made up for the picture.

export const REPO = "https://github.com/locksmith-hq/locksmith";
export const DOCS = "https://docs.withlocksmith.com/";

/** The one action of the page, worded the same wherever it shows. */
export const ACTION = "Join the waiting list";

export const HERO = {
  title: "Secret management, built for AI agents",
  // The count is the agent plugins in integrations/.
  lead: "Bring AI Agent Governance and Secrets Management together. Secure credentials, enforce least-privilege access, and maintain complete control over every agent operation.",
  note: "We email you when Locksmith Cloud opens. Nothing else, and you can unsubscribe any time.",
  /** AGENTS.md: anything that touches plaintext secrets, keys or proxies is Rust, secrets in zeroizing types. */
  rust: {
    name: "Built with Rust",
    text: "for performance and security",
  },
  /** QUANTUM below: every protection pairs a post-quantum algorithm with a classical one. */
  quantum: {
    name: "Hybrid post-quantum",
    text: "encryption from day one",
  },
} as const;

/**
 * The coding agents with a plugin in integrations/, with their own marks (public/agents, from the CC0 sets listed
 * in public/agents/icons-credits.json; each mark belongs to its owner). An ink mark is one colour, so the page
 * paints it in the text colour, light or dark.
 */
export const AGENTS = [
  { name: "Claude Code", logo: "claude-icon" },
  { name: "Cursor", logo: "cursor-icon", ink: true },
  { name: "Codex", logo: "openai-icon", ink: true },
  { name: "Gemini CLI", logo: "google-gemini-icon" },
  { name: "GitHub Copilot", logo: "github-copilot", ink: true },
  { name: "Windsurf", logo: "windsurf", ink: true },
  { name: "Cline", logo: "cline-icon", ink: true },
  { name: "OpenCode", logo: "opencode", ink: true },
  { name: "Kiro", logo: "kiro" },
] as const;

/**
 * The same call twice: with the key in the agent's environment, and through Locksmith. Each terminal ends by
 * counting the live key in the agent's saved logs and transcripts. Lines in `marks` are lit: the key, and that count. The
 * count of 14 is made up for the picture, like the other names and numbers in it.
 */
/**
 * Why Locksmith exists, in three reasons. Each `answer` is what Locksmith does about it; the third is in progress
 * (workload identity, OPEN.phases "Delegation beyond HTTP"). Names and keys in the pictures are made up.
 */
export const WHY = {
  title: "Agents do more of the work every day.",
  /** The title's second line, set quieter: the stake behind the first. */
  stake: "Your data has to stay safe.",
  lead: "Locksmith gives each agent only the access you scope for it, and the key never sits on the agent's machine or the laptop that started it.",
  reasons: [
    {
      name: "No record of who read a secret",
      text: "Once a key sits in an agent's environment, it can be read, copied or sent on, and no log shows who saw it or when.",
      answer: "Every use goes into the tamper-evident audit ledger: who, which agent, which secret and when.",
    },
    {
      name: "Which people, which agents, which resources",
      text: "An organization needs to decide who may reach what through an agent, whichever agent they run.",
      answer: "Each person's agent sessions get scopes and a time limit.",
    },
    {
      name: "Agents that run part of your business",
      text: "Agents inside your product refund payments, deploy and answer customers, with real credentials, all day.",
      answer: "Short-lived credentials from workload identity.",
      planned: true,
    },
  ],
} as const;

export const LEAK = {
  title: "The same agent call, without the key",
  lead: "The real key leaves .env. The agent's machine holds only a scoped, expiring session token; the real key stays in Locksmith, where the agent can never read it.",
  without: {
    name: "Without Locksmith",
    lines: [
      "$ cat .env",
      "STRIPE_SECRET_KEY=sk_live_••••••••••••••••",
      "$ curl https://api.stripe.com/v1/charges \\",
      "    -u $STRIPE_SECRET_KEY:",
      "200 OK  3 charges",
      "",
      "$ grep -ro sk_live ~/.agent/logs | wc -l",
      "14",
    ],
    marks: [1, 7],
    facts: ["The live key sits in .env", "In the agent's context and logs", "In every transcript"],
  },
  with: {
    name: "With Locksmith",
    lines: [
      "$ cat .env",
      "LOCKSMITH_TOKEN=lsk_9c1e…",
      "$ curl $STRIPE_API/v1/charges \\",
      "    -H 'Authorization: Bearer lsk_9c1e…'",
      "200 OK  3 charges",
      "",
      "$ grep -ro sk_live ~/.agent/logs | wc -l",
      "0",
    ],
    marks: [1, 7],
    facts: ["Only a session token in .env", "The real key never reaches the machine", "Revoked in one step"],
  },
} as const;

/** The hero's pieces: one call through each relay, as the agent, the session and the ledger see it. */
export const CALLS = [
  {
    scope: "git",
    agent: "Claude Code",
    session: "ls_8f2a1c04",
    lines: ["$ git push origin main", "To github.com:acme/payments-api.git", "   4e1c2d7..9b03f1a  main -> main"],
    keyName: "github-deploy",
    reach: "github.com",
    minutes: 42,
    event: "Push signed for acme/payments-api",
    detail: "Key github-deploy used inside Locksmith. The agent got the result.",
  },
  {
    scope: "http",
    agent: "Cursor",
    session: "ls_51d9e7b2",
    lines: ["$ curl $STRIPE_API/v1/charges", "  -H 'Authorization: Bearer lsk_9c1e…'", "200 OK  3 charges"],
    keyName: "stripe-live",
    reach: "api.stripe.com",
    minutes: 27,
    event: "GET /v1/charges relayed",
    detail: "Key stripe-live added on the way out and removed from the response.",
  },
  {
    scope: "aws",
    agent: "Codex",
    session: "ls_c03e44a1",
    lines: ["$ aws s3 ls s3://acme-builds", "2026-11-30  build-418.tar.gz", "2026-12-01  build-419.tar.gz"],
    keyName: "aws-deploy-role",
    reach: "s3:ListBucket",
    minutes: 9,
    event: "Scoped AWS credential issued",
    detail: "Narrowed to one bucket. It expires in 15 minutes.",
  },
] as const;

/**
 * The product, as five things people do in it, each beside the console page where they do it (public/console, drawn by
 * console-pages/build.mjs). Each line says what that page does today; `next` marks one that is on main and not in a
 * release yet: take it off when the release is out.
 */
export const WALKTHROUGH = {
  title: "One console for agents and secrets",
  items: [
    {
      screen: "sessions",
      name: "See what every agent is doing",
      text: "Each live session, the calls it made and the secrets it used. Revoke a session and its token stops working within 10 seconds.",
      picture: "The console's Sessions page: three live agent sessions, two that ended, and the open one's details.",
    },
    {
      screen: "secrets",
      name: "Keep secrets by project and environment",
      text: "Every key with its version, when it changed and when it was last used. The list never shows a value.",
      picture:
        "The console's Secrets page: the production secrets of one project, by name, with versions and last use.",
    },
    {
      screen: "grants",
      name: "Give an agent one key, for a few hours",
      text: "Each grant names one agent and one secret, and you can set when it ends. After that, the access is gone.",
      picture:
        "The console's Grants page: which agent may use which secret, where it is sent, and when that ends if it does.",
    },
    {
      screen: "approvals",
      name: "Answer requests for access",
      text: "People and agents ask for what they need, and say for how long. You approve or decline in one place.",
      picture: "The console's Approvals page: requests from people and agents, waiting for an answer.",
      next: true,
    },
    {
      screen: "activity",
      name: "Check what happened, call by call",
      text: "Which agent used which secret, where it was sent, and what Locksmith refused.",
      picture: "The console's Activity page: each use of a secret, with its agent, its host and the refused calls.",
    },
  ],
  note: "Sample workspace. The names and calls are made up.",
} as const;

export const FRAME = {
  title: "Every agent session on one screen",
  lead: "The desktop app shows what each agent on your computer did and with which secret, and you can revoke a session there.",
} as const;

export const WAYS = {
  title: "How agents act without the key",
  items: [
    {
      name: "Relay through the gateway",
      text: "The call goes through Locksmith, which adds the key on the way out and removes it from the response.",
      scopes: ["http", "db", "mcp"],
      service: "Stripe API",
      request: "GET /charges",
      holds: "An lsk_ token, useless outside Locksmith",
      key: "Added inside the relay",
    },
    {
      name: "Delegation by Locksmith",
      text: "Locksmith signs or pushes on the agent's behalf, for a session that a person started.",
      scopes: ["git"],
      service: "GitHub",
      request: "git push",
      holds: "A session a person started",
      key: "Signs inside Locksmith",
    },
    {
      name: "Short-lived scoped credentials",
      text: "A tool that needs a credential of its own, such as the AWS CLI, gets one that is narrow and expires in minutes.",
      scopes: ["aws"],
      service: "AWS",
      request: "s3 ls",
      holds: "A credential that expires in minutes",
      key: "The long-lived key stays in Locksmith",
    },
  ],
} as const;

/**
 * The MCP server, from crates/locksmith-mcp: the same server and tools for every agent; a session is started
 * within the person's agent policy, the agent's self-reported name never changes what is granted, and an
 * out-of-policy request is refused, never narrowed. The exchange in the picture uses its real tool names.
 */
export const MCP = {
  title: "One MCP server, every agent scoped",
  lead: "Every agent connects to the same Smith MCP server. What it may reach is set once, in Locksmith, and every tool call is checked against it.",
  /** Over the steps of the picture: what is asked, and the switch that lets it. */
  /** Under the vault in the picture: the one server every agent connects to. */
  hub: "Smith MCP",
  /** The switch over the picture between Locksmith in the middle and the agent holding every key. */
  modes: { with: "With Smith MCP", without: "Without" },
  /** Under the agent when it holds every key itself. */
  keys: "6 keys in its config",
  /** In place of the policy switch when there is no Locksmith to check. */
  nopolicy: "No policy to check",
  asks: "The agent asks for",
  policy: "Emily's policy allows it",
  /** Names the list of tools in the picture for a screen reader. */
  tools: "Tools reached through Locksmith: pick one",
  items: [
    {
      name: "The same tools for every agent",
      text: "Claude Code, Cursor, Codex and the rest get one server and one set of tools, set up by the smith CLI.",
    },
    {
      name: "Scoped by your policy, not by the agent",
      text: "Projects, environments and hosts come from the person's agent policy. The name an agent gives itself never changes what it gets.",
    },
    {
      name: "Refused, never widened",
      text: "A call outside the policy is refused, and the agent can ask why. Only the person can start a wider session.",
    },
  ],
} as const;

export const SECRETS = {
  title: "Secrets that Locksmith cannot read",
  items: [
    { name: "Sealed in your browser", text: "A value is encrypted before it leaves your browser or your machine." },
    { name: "One key for each version", text: "Every version of a secret is encrypted under a key of its own." },
    { name: "Projects and environments", text: "Secrets are kept per project and environment, with their history." },
  ],
  next: "Planned: rotation, and syncing secrets to where your apps run.",
  /** Under the list: its values answer a press. */
  hint: "Press a value to try reading it. Locksmith holds only the encrypted value.",
} as const;

/** Who can read a stored secret value. */
export const READERS = {
  title: "Who can read your secrets",
  rows: [
    { who: "An agent", can: false, text: "It gets the result of using the secret, never the value." },
    {
      who: "Our API and database",
      can: false,
      text: "They hold only encrypted values and cannot decrypt the key that opens them.",
    },
    { who: "A Locksmith employee", can: false, text: "Not through the API or database, for the same reason." },
    {
      who: "The gateway",
      can: false,
      text: "It decrypts a key in memory to make one call, and never stores or logs it.",
    },
    { who: "You", can: true, text: "By running an export on your own machine." },
  ],
  /** Every protection is named for what it really does. */
  labels: [
    {
      name: "Prevention",
      when: "Before a leak",
      text: "The secret never reaches the agent: relays, signing and injection.",
    },
    { name: "Containment", when: "If a token leaks", text: "A token that leaks is scoped and short-lived." },
    { name: "Detection", when: "After", text: "Redaction, honey tokens and the audit ledger show what happened." },
  ],
} as const;

/**
 * Post-quantum: the promise, short. Behind it (PRs #928, #932, #936): secret values sealed to X-Wing (ML-KEM-768 +
 * X25519), environment keys and audit checkpoints signed Ed25519 + ML-DSA-65, agent tokens ML-DSA-44 + Ed25519,
 * the gateway's TLS X25519MLKEM768. Always hybrid, so no "quantum-proof" or "unbreakable". The two statements are
 * from 2 December 2026 (ONCD/NSA/CISA, and the industry statement); the line here paraphrases them.
 */
export const QUANTUM = {
  title: "Locked for the quantum era",
  lead: "A large quantum computer would break the encryption most of the internet runs on, and data stolen today could be opened then. Locksmith seals your secrets, agent tokens and audit ledger with post-quantum cryptography from day one.",
  points: [
    {
      name: "Sealed for the long run",
      text: "What you store today is built to stay sealed against tomorrow's computers.",
    },
    { name: "NIST post-quantum standards", text: "ML-KEM and ML-DSA, the algorithms NIST chose for the next era." },
    {
      name: "Two locks on every key",
      text: "Each post-quantum algorithm is paired with a proven classical one, so breaking one lock never opens a secret.",
    },
  ],
  algs: ["ML-KEM-768", "ML-DSA", "X-Wing"],
  why: {
    text: "On 2 December 2026, U.S. cyber agencies and leading technology companies called for the move to post-quantum cryptography.",
    links: [
      {
        name: "Government statement",
        href: "https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities",
      },
      { name: "Industry statement", href: "https://www.anthropic.com/news/joint-statement-post-quantum-cryptography" },
    ],
  },
} as const;

/**
 * The platform beyond agents, at three sizes. Every line is in the repository today (apps/web's console,
 * services/control-plane, crates/smith-cli) unless its item says `planned`. Names, emails and times in the pictures are made up.
 */
export const PLATFORM = {
  title: "One console for every secret, at every size",
  tiers: [
    {
      name: "Secrets for you",
      text: "A workspace for your own projects, and a CLI that runs your code with its secrets.",
      items: [
        { name: "smith run hands secrets to one process, never to disk" },
        { name: "smith scan finds keys in your files before a commit" },
        { name: "Import an existing .env in one step" },
      ],
    },
    {
      name: "Secrets for your team",
      text: "Invite people, give each a role, and keep every project's environments in one place.",
      items: [
        { name: "Owners, admins and members" },
        { name: "Projects with their own environments" },
        { name: "Every version of every secret, with its history" },
      ],
    },
    {
      name: "Secrets for your organization",
      text: "An organization workspace with an activity trail of who did what, with which secret.",
      items: [
        { name: "An activity trail for people and agents" },
        { name: "Single sign-on, SCIM and approvals", planned: true },
        { name: "Audit streaming to your own tools", planned: true },
      ],
    },
  ] satisfies { name: string; text: string; items: { name: string; planned?: boolean }[] }[],
} as const;

/**
 * Every product in the repository, with where it lives and how far along it is. "Built" means it is in the
 * repository and runs today (pre-release); "In progress" matches the phase of OPEN.phases it belongs to.
 */
export const PRODUCTS = {
  title: "Everything that comes with Locksmith",
  /** The last line of the menu, and the way back from a product's own page. */
  all: "All products",
  items: [
    {
      id: "console",
      name: "Web console",
      text: "Workspaces, projects, environments, members and every secret's history, in the browser.",
      state: "In progress",
    },
    {
      id: "desktop",
      name: "Desktop app",
      text: "For macOS and Linux: see what the agents on your computer do, answer their requests, and find keys left in files.",
      state: "In progress",
    },
    {
      id: "cli",
      name: "smith CLI",
      text: "Run code with its secrets, scan before a commit, import a .env file.",
      state: "Built",
    },
    {
      id: "gateway",
      name: "Gateway",
      text: "Relays an HTTP call and adds the key on the way out, so the caller never sees it.",
      state: "Built",
    },
    {
      id: "mcp",
      name: "MCP server",
      text: "Tools an agent can call that answer with names and opaque tokens, never a value.",
      state: "Built",
    },
    {
      id: "plugins",
      name: "Agent plugins",
      text: "Hooks and MCP settings for nine coding agents, set up by the smith CLI.",
      state: "Built",
    },
    {
      id: "action",
      name: "GitHub Action",
      text: "Signs a CI job in with its own GitHub identity. No stored secret.",
      state: "In progress",
    },
    {
      id: "sdk",
      name: "TypeScript SDK",
      text: "A typed client for the Locksmith API.",
      state: "In progress",
    },
  ] satisfies { id: string; name: string; text: string; state: "Built" | "In progress" }[],
} as const;

/**
 * The plans, from crates/ls-entitlements: Free is the whole open core with no caps, self-hosted, in public beta
 * (the releases on GitHub). Locksmith Cloud, the hosted service, is in development behind the waiting list; its own
 * Free plan has limits (owner, 2026-12-31: 1 project, 2 environments, 3 users). The paid
 * plans add the features in its `Feature` enum, none shipped yet and no price set. Core operations are never behind
 * a plan. `state` is the pill: Beta (can be used today), In development, Planned.
 */
export const PRICING = {
  title: "Free to run. Plans when your organization needs more.",
  plans: [
    {
      name: "Free",
      state: "Beta",
      price: "$0",
      note: "Open source, on your own servers.",
      items: [
        "Every product in the open repository",
        "Plugins for nine coding agents",
        "Relays, and revoke in one step",
        "The full activity trail",
      ],
      action: { label: "Install the beta", href: `${DOCS}self-hosting/quick-start/` },
    },
    {
      name: "Locksmith Cloud",
      state: "In development",
      price: "Not open yet",
      note: "The same product, run by us.",
      items: [
        "Nothing to install or keep up",
        "Free for one project, two environments and up to three users",
        "Values sealed in your browser, as on your servers",
        "One email when it opens",
      ],
      action: { label: ACTION, href: "#join" },
    },
    {
      name: "Team and Enterprise",
      state: "Planned",
      price: "No price yet",
      note: "Everything in Free, and more.",
      action: { label: "Hear when Cloud opens", href: "#join" },
      items: [
        "SAML single sign-on and SCIM",
        "Secret rotation and dynamic secrets",
        "Audit streaming",
        "Linked workspaces",
      ],
    },
  ],
  never: {
    name: "Never behind a plan",
    text: "No plan or failed update can stop you unlocking, exporting, reading or writing your secrets, and no bill can stop you unlocking, exporting or reading them. In Locksmith Cloud, an unpaid renewal stops writing until you pay.",
    items: ["Unlock", "Export", "Read", "Write"],
  },
} as const;

type PhaseState = "Done" | "In progress" | "Planned";

export const OPEN = {
  title: "Built with AI, for AI",
  // How the repository is built: coding agents write much of it, in the open (see its pull requests).
  lead: "Coding agents help write Locksmith every day, in its open repository, so we hit the problem it solves before you do.",
  // Three steps from the free core to the paid plans. Honest about the stage: self-hosting is the public beta,
  // Locksmith Cloud is in development behind the waiting list, Team and Enterprise are planned with no price.
  paths: [
    {
      step: "01",
      name: "Open source",
      state: "Free",
      text: "The whole core is open source: gateway, API, console and CLI. Read every line, run it at no cost and help shape it.",
      action: { label: "Read the source", href: REPO },
    },
    {
      step: "02",
      name: "Self-service, your way",
      text: "Start on your own in minutes. No sales call, no contract.",
      ways: [
        {
          name: "Your servers",
          state: "Beta",
          text: "Install it and run it yourself.",
          href: `${DOCS}self-hosting/quick-start/`,
        },
        {
          name: "Locksmith Cloud",
          state: "In development",
          text: "The same product, run by us. Nothing to install.",
          href: "#join",
        },
      ],
    },
    {
      step: "03",
      name: "Team and Enterprise",
      state: "Planned",
      text: "More for advanced users and organizations, on top of everything that is free. No price yet.",
      action: { label: "See pricing", href: "/pricing/" },
    },
  ],
  phases: [
    { name: "Foundations", text: "Locksmith API, envelope encryption, HTTP gateway, audit ledger.", state: "Done" },
    {
      name: "Self-hosting",
      text: "Free to run on your own servers today. Signed releases are in public beta, SDKs are next.",
      state: "In progress",
    },
    { name: "Team product", text: "Sign-in, web console, sessions and revoke, organizations.", state: "In progress" },
    { name: "Delegation beyond HTTP", text: "Git, AWS, Postgres and workload identity.", state: "In progress" },
    {
      name: "Locksmith Cloud",
      text: "The hosted service, run by us. In development, with a waiting list.",
      state: "In progress",
    },
    { name: "General availability", text: "Rotation, syncs, SAML and SCIM, a penetration test.", state: "Planned" },
  ] satisfies { name: string; text: string; state: PhaseState }[],
} as const;

export const QUESTIONS = {
  title: "Questions about Locksmith",
  items: [
    {
      q: "Is Locksmith only for AI agents?",
      a: "No. It is a secrets manager for one developer, a team or an organization: projects and environments, members and roles, version history, an activity trail and a CLI that runs your code with its secrets. Keeping keys away from agents is what sets it apart.",
    },
    {
      q: "When can I use Locksmith?",
      a: "Today, on your own servers: the open-source core is in public beta. Locksmith Cloud, the hosted service, is in development. The waiting list gets one email when it opens.",
    },
    {
      q: "What does the agent hold?",
      a: "A token that starts with lsk_ and means nothing outside Locksmith, a relay address, or access to Locksmith's MCP tools. Never the secret value.",
    },
    {
      q: "Which agents does it work with?",
      a: "Claude Code, Cursor, Codex, Gemini CLI, GitHub Copilot, Windsurf, Cline, OpenCode and Kiro.",
      /** The answer ends with the agents' own marks. */
      agents: true,
    },
    {
      q: "Can a billing problem lock me out of Locksmith?",
      a: "No. Unlocking, reading and exporting your secrets never depends on a bill. In Locksmith Cloud, an unpaid renewal stops changes, such as saving a secret, and your agents until you pay. On your own server, no bill can stop them.",
    },
    {
      q: "What is the price?",
      a: "The core is free and open source. Locksmith Cloud is in development, and Team and Enterprise are planned. Neither has a price yet.",
    },
  ],
} as const;

export const CLOSE = {
  title: "Let agents act. Keep the key.",
  lead: "Leave your email and get one message when Locksmith Cloud opens.",
  /** How to start: free, on your own servers or in the cloud. The track in OPEN says how far each is. */
  ways: [
    { name: "Free and open source", text: "Read the code on GitHub. The core has no caps.", href: REPO },
    {
      name: "On your own servers",
      text: "Run it yourself with Docker Compose. Self-hosting is in public beta.",
      href: `${DOCS}self-hosting/quick-start/`,
    },
    {
      name: "In the cloud",
      text: "Locksmith Cloud, the hosted service, is in development.",
    },
  ],
} as const;

/**
 * What the page of each product says beyond its tile. Every line comes from the repository: the smith commands
 * from crates/smith-cli/src/main.rs, the action from integrations/github-action/action.yml, the SDK from
 * packages/sdk/README.md, the plugins from integrations/README.md, the rest from the home page above.
 */
export const PRODUCT_PAGES = {
  more: "Other products",
  points: {
    console: SECRETS.items,
    desktop: [
      {
        name: "Agents appear by themselves",
        text: "It finds the coding agents on your computer and sets up their protection. There is nothing to register.",
      },
      {
        name: "Approve with Touch ID",
        text: "When an agent needs your approval, you see the exact call. Linux asks for your password instead.",
      },
      {
        name: "No secrets on the computer",
        text: "It shows names, never values. A key left in a file can be moved to your workspace.",
      },
    ],
    cli: [
      {
        name: "Run with secrets",
        text: "smith run puts the project's secrets in one command's environment and redacts its output.",
      },
      {
        name: "Scan before a commit",
        text: "smith scan finds your Locksmith secrets and well-known key formats. It prints names, never values.",
      },
      {
        name: "Set up a project",
        text: "smith init links the folder to a Locksmith project, imports .env, and adds the pre-commit scanner and the agent hooks.",
      },
    ],
    gateway: [
      { name: WAYS.items[0].name, text: WAYS.items[0].text },
      { name: "What it can read", text: READERS.rows[3].text },
      { name: "Opaque tokens", text: "The agent holds an lsk_ token, and Locksmith adds the real key on the way out." },
    ],
    mcp: MCP.items,
    plugins: [
      {
        name: "Nine coding agents",
        text: "Claude Code, Cursor, Codex, Gemini CLI, GitHub Copilot, Windsurf, Cline, OpenCode and Kiro.",
      },
      {
        name: "No security logic",
        text: "A plugin calls smith hook or the MCP server. Every decision about a secret stays in Rust.",
      },
      {
        name: "One source",
        text: "Every hook and MCP file is generated from one list, and a test fails if one drifts.",
      },
    ],
    action: [
      { name: "Its own identity", text: "The job signs in with its GitHub OIDC identity. There is no stored secret." },
      { name: "A 15-minute token", text: "The action keeps a short-lived agent token for the smith steps after it." },
      {
        name: "Pinned",
        text: "The smith version is an input with no default, so a workflow names the release it runs.",
      },
    ],
    sdk: [
      { name: "Generated", text: "Built from the Locksmith API's OpenAPI document, on openapi-fetch." },
      {
        name: "Fresh tokens",
        text: "Pass token as a function; it is read on every request, so a renewed token is picked up.",
      },
      { name: "Quiet", text: "It never logs or stores a token or a response body." },
    ],
  },
  cli: {
    title: "What smith does in a terminal",
    commands: [
      {
        cmd: "smith init",
        text: "Set up this project: link it to Locksmith, import .env, update .gitignore, add the pre-commit scanner and agent hooks.",
      },
      {
        cmd: "smith run -- npm start",
        text: "Run a command with project secrets injected into its environment. Output is redacted.",
      },
      {
        cmd: "smith scan --staged",
        text: "Scan files for your Locksmith secrets and well-known key formats. Names only, never values.",
      },
      { cmd: "smith git", text: "Route Git for private hosts through Locksmith, so agents never hold a Git token." },
      { cmd: "smith db", text: "Password-less local endpoints for the project's databases, inside a session." },
      { cmd: "smith aws", text: "Short-lived STS credentials for the AWS CLI, issued by the gateway." },
      { cmd: "smith audit", text: "Inspect the tamper-evident audit ledger." },
      { cmd: "smith revoke", text: "Revoke a session, or all of them. It takes effect at once." },
    ],
  },
  plugins: { title: "One setup for nine coding agents" },
  action: {
    title: "A CI job that signs in as itself",
    file: ".github/workflows/deploy.yml",
    code: [
      "permissions:",
      "  id-token: write",
      "steps:",
      "  - uses: locksmith-hq/locksmith/integrations/github-action@<sha>",
      "    with:",
      "      policy: lsw_…",
      "      control-plane-url: https://hub.example.com",
      "      gateway-url: https://gateway.example.com",
      "      smith-version: 0.1.0",
      "  - run: smith grants",
    ],
    list: [
      { name: "policy", text: "The ID of the workload identity policy. It is not a secret." },
      { name: "control-plane-url", text: "The Locksmith API the job signs in to." },
      { name: "gateway-url", text: "The gateway that relays the job's calls." },
      { name: "smith-version", text: "The release of smith to install. Pin it." },
    ],
  },
  sdk: {
    title: "The Locksmith API, typed",
    file: "agents.ts",
    code: [
      'import { createLocksmith, unwrap } from "@locksmith/sdk";',
      "",
      "const ls = createLocksmith({",
      '  baseUrl: "https://hub.example.com",',
      "  token: () => getToken(),",
      "});",
      "",
      'const agents = unwrap(await ls.GET("/v1/agents"));',
    ],
    list: [
      { name: "unwrap", text: "Returns the data, or throws a LocksmithError with the RFC 9457 problem fields." },
      { name: "paginate", text: "Walks a list page by page with its cursor." },
      { name: "Apache-2.0", text: "The licence of the SDK." },
    ],
  },
} as const;
