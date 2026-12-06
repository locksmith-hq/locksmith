// Every word on the landing page that describes the product, in one place. The page is honest about the stage:
// a line says "built" only when it is in the open-source repository today. When something ships, change its
// line; when a section is ready to grow (pricing, docs, customers), add its words here and its file to App.tsx.
//
// The names, ids and times inside the product pictures (the hero's pieces, the app window, the secrets table)
// are made up for the picture. They follow the desktop app's own demo data in apps/desktop/src/mock.ts.

export const REPO = "https://github.com/locksmith-hq/locksmith";

/** The one action of the page, worded the same wherever it shows. */
export const ACTION = "Join the waiting list";

export const HERO = {
  title: "Secret management, built for AI agents",
  // The count is the agent plugins in integrations/.
  lead: "One console for every secret, from one developer to a whole organization. Agents push to Git, call APIs and use AWS, and the key never leaves Locksmith. Open source, with plugins for 9 coding agents.",
  note: "One email when Locksmith opens. Nothing else.",
  /** AGENTS.md: anything that touches plaintext secrets, keys or proxies is Rust, secrets in zeroizing types. */
  rust: {
    name: "Built with Rust",
    text: "for performance and security",
  },
  /** QUANTUM below: every protection pairs a post-quantum algorithm with a classical one. */
  quantum: {
    name: "Post-quantum",
    text: "hybrid encryption and signatures",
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
  title: "Agents hold more of your keys every day",
  lead: "People trust agents with work that needs secrets: pushing code, calling APIs, touching production. Today nothing shows what an agent did with a key, or proves it never read it.",
  reasons: [
    {
      name: "No proof an agent left the key alone",
      text: "A key in an agent's environment can be read, logged or sent on, and nothing records whether it was.",
      answer: "The agent never holds the key, and every use is on the record.",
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
  lead: "Developers stop keeping secrets in .env. The agent's machine holds a session token; the real key stays in Locksmith, where the agent can never read it.",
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
    facts: ["Only a session token in .env", "The real key never reaches the machine", "Revoked with one press"],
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
    detail: "Key stripe-live added on the way out and removed from the answer.",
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

export const FRAME = {
  title: "Every agent session on one screen",
  lead: "Open the desktop app between agent runs. It shows what each agent did and with which key, and one press stops it.",
} as const;

export const WAYS = {
  title: "How agents act without the key",
  items: [
    {
      name: "Relay through the gateway",
      text: "The call goes through Locksmith, which adds the credential on the way out and removes it from the answer.",
      scopes: ["http", "db", "mcp"],
      service: "Stripe API",
      request: "GET /charges",
      holds: "An opaque lsk_ token",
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
      key: "The long-lived key stays in the vault",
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
  lead: "Every agent connects to the same Locksmith MCP server. What it may reach is set once, in Locksmith, and every tool call is checked against it.",
  /** Over the steps of the picture: what is asked, and the switch that lets it. */
  /** Under the vault in the picture: the one server every agent connects to. */
  hub: "Smith MCP",
  asks: "The agent asks for",
  policy: "Dana's policy allows it",
  /** Names the list of tools in the picture for a screen reader. */
  tools: "Tools reached through Locksmith: pick one",
  items: [
    {
      name: "The same tools for every agent",
      text: "Claude Code, Cursor, Codex and the rest get one server and one set of tools, set up by smith.",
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
  next: "Rotation and sync to where your apps run are planned.",
  /** Under the list: its values answer a press. */
  hint: "Press a value to try reading it. Locksmith holds only its ciphertext.",
} as const;

/** Who can read a stored secret value. */
export const READERS = {
  title: "Who can read your secrets",
  rows: [
    { who: "An agent", can: false, text: "Never. It gets the result of using the secret." },
    { who: "Our API and database", can: false, text: "Never. They hold ciphertext and cannot unwrap the key." },
    { who: "A Locksmith employee", can: false, text: "Never through the API or database, for the same reason." },
    { who: "The gateway", can: true, text: "Only in memory, while it relays one request." },
    { who: "You", can: true, text: "By running an export on your own machine." },
  ],
  /** Every protection is named for what it really does. */
  labels: [
    { name: "Prevention", text: "The secret never reaches the agent: relays, signing and injection." },
    { name: "Containment", text: "A token that leaks is scoped and short-lived." },
    { name: "Detection", text: "Redaction, honey tokens and the audit ledger show what happened." },
  ],
} as const;

/**
 * Post-quantum: what is in the repository today (PRs #928, #932, #936). Every protection is hybrid, a classical
 * algorithm and a post-quantum one together. Each claim names where it holds: TLS is the gateway's own connections
 * (crates/ls-http, services/gateway/src/pg), and checkpoints are hybrid only where an ML-DSA seed is configured.
 * The two statements are from 2 December 2026; the words here paraphrase them, never quote or add to them.
 */
export const QUANTUM = {
  title: "Post-quantum encryption, built in",
  lead: "Secrets and audit logs must stay safe for years. Data copied today can be kept until a computer can break the encryption around it, so Locksmith protects it with post-quantum algorithms now, not after a deadline.",
  hybrid:
    "Every protection is hybrid: a NIST post-quantum algorithm and a proven classical one, together. A break in one of them alone does not open a secret or forge a signature.",
  rows: [
    {
      name: "Secret values",
      text: "Sealed in your browser to the environment's X-Wing key before they leave it. Data keys sealed earlier with X25519 alone are re-sealed to X-Wing.",
      algs: ["ML-KEM-768", "X25519"],
    },
    {
      name: "Environment keys",
      text: "Every environment's public key is signed, and your browser checks both signatures before it seals a value.",
      algs: ["ML-DSA-65", "Ed25519"],
    },
    {
      name: "Agent tokens",
      text: "The token an agent holds carries a composite signature, as an IETF draft for JOSE defines it.",
      algs: ["ML-DSA-44", "Ed25519"],
    },
    {
      name: "Audit log",
      text: "Checkpoints of the tamper-evident log are signed twice. A deployment with no ML-DSA key yet signs with Ed25519 alone.",
      algs: ["ML-DSA-65", "Ed25519"],
    },
    {
      name: "Gateway connections",
      text: "Calls to your APIs and databases, and the Postgres relay, offer hybrid key exchange first, wherever the other side supports it.",
      algs: ["ML-KEM-768", "X25519"],
    },
  ],
  /** Under the rows: what the names stand for, and where the algorithms come from. */
  foot: "ML-KEM and ML-DSA are NIST standards (FIPS 203 and 204). X-Wing and the composite token signature are IETF drafts.",
  why: {
    name: "Why now",
    date: "2 December 2026",
    items: [
      {
        text: "The U.S. National Cyber Director, NSA and CISA said frontier AI models have solved hard, previously unsolved mathematical problems, with real implications for cryptography. Their assessment is no immediate, widespread threat, and a call to upgrade quickly.",
        link: "Read the joint statement",
        href: "https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities",
      },
      {
        text: "Nine leading technology companies backed the U.S. guidance to move to NIST's post-quantum standards and to speed the migration up.",
        link: "Read the industry statement",
        href: "https://www.anthropic.com/news/joint-statement-post-quantum-cryptography",
      },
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
      text: "A personal workspace for your own projects, and a CLI that runs your code with its secrets.",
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
      text: "For macOS and Linux: see what each agent did, with which key, and stop it.",
      state: "Built",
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
      text: "Hooks and MCP settings for 9 coding agents, set up by smith.",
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
 * The plans, from crates/ls-entitlements: Free is the whole open core with no caps; the paid plans add the
 * features in its `Feature` enum, none shipped yet and no price set. Core operations are never behind a plan.
 */
export const PRICING = {
  title: "Free to run. Plans when your organization needs more",
  plans: [
    {
      name: "Free",
      price: "$0",
      note: "Open source, self-hosted",
      items: ["All eight products", "Plugins for 9 coding agents", "Relay and revoke", "The full activity trail"],
    },
    {
      name: "Team and Enterprise",
      price: "No price yet",
      note: "Planned, on top of Free",
      items: [
        "SAML single sign-on and SCIM",
        "Secret rotation and dynamic secrets",
        "Audit streaming",
        "Sub-organizations",
      ],
    },
  ],
  never: {
    name: "Never behind a plan",
    text: "Unlock, export, read and write are not features, so no plan, bill or failed update can stop them. Your secrets stay yours.",
    items: ["Unlock", "Export", "Read", "Write"],
  },
} as const;

type PhaseState = "Done" | "In progress" | "Planned";

export const OPEN = {
  title: "Built with AI, for AI",
  // How the repository is built: coding agents write much of it, in the open (see its pull requests).
  lead: "Coding agents help write Locksmith every day, in this open repository, so we meet the problem it solves first.",
  items: [
    {
      name: "The core is the whole free product",
      text: "Gateway, API, console, desktop app and CLI. Services are AGPL-3.0; libraries, CLI and integrations are Apache-2.0.",
    },
    {
      // The repository is public, with issues open, CONTRIBUTING.md and CODE_OF_CONDUCT.md.
      name: "Plans add what teams need",
      text: "Team and Enterprise plans are planned, with single sign-on, rotation and audit streaming. No price yet.",
    },
    {
      name: "Open to the community",
      text: "Read the code, open an issue or send a pull request. The contributing guide and code of conduct say how.",
    },
  ],
  source: "Read the source on GitHub",
  phases: [
    { name: "Harness", text: "Local stack, leak scanning, data and cloud foundations.", state: "Done" },
    { name: "First slice", text: "Control plane, envelope encryption, HTTP gateway, audit ledger.", state: "Done" },
    { name: "Team product", text: "Sign-in, web console, sessions and revoke, organizations.", state: "In progress" },
    { name: "Delegation beyond HTTP", text: "Git, AWS, Postgres and workload identity.", state: "In progress" },
    { name: "Deployable", text: "One-command self-hosting, signed releases and SDKs.", state: "In progress" },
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
      a: "The open-source core is in the repository today and is pre-release. The hosted service is not open yet. The waiting list gets one email when it is.",
    },
    {
      q: "What does the agent hold?",
      a: "An opaque token that starts with lsk_, a relay address or an MCP tool. It never holds the secret value.",
    },
    {
      q: "Which agents does it work with?",
      a: "Claude Code, Cursor, Codex, Gemini CLI, GitHub Copilot, Windsurf, Cline, OpenCode and Kiro.",
      /** The answer ends with the agents' own marks. */
      agents: true,
    },
    {
      q: "Can a billing problem lock me out of Locksmith?",
      a: "No. Unlocking, reading, writing and exporting your secrets never depends on a subscription.",
    },
    {
      q: "What is the price?",
      a: "The core is free and open source. Team and Enterprise plans are planned and have no price yet.",
    },
  ],
} as const;

export const CLOSE = {
  title: "Let agents act. Keep the key.",
  lead: "Leave an email and get one message when the hosted service is ready to try.",
  /** How to start: free, on your own servers or in the cloud. The track in OPEN says how far each is. */
  ways: [
    { name: "Free to start", text: "The core is free and open source, with no caps." },
    {
      name: "On your own servers",
      text: "Run it yourself from the open repository. One-command self-hosting is in progress.",
    },
    {
      name: "Or in the cloud",
      text: "The hosted service is not open yet. The waiting list gets one email when it is.",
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
      { name: "What each agent did", text: "Every agent session, what it did and which key it used, on one screen." },
      { name: "One press stops it", text: "Revoking a session takes effect at once." },
      { name: "macOS and Linux", text: "A desktop app, built with Tauri." },
    ],
    cli: [
      {
        name: "Run with secrets",
        text: "smith run puts the project's secrets in one command's environment and redacts its output.",
      },
      {
        name: "Scan before a commit",
        text: "smith scan finds vault secrets and well-known key formats. It prints names, never values.",
      },
      {
        name: "Set up a project",
        text: "smith init writes the binding, imports .env, and adds the pre-commit scanner and the agent hooks.",
      },
    ],
    gateway: [
      { name: WAYS.items[0].name, text: WAYS.items[0].text },
      { name: "What it can read", text: READERS.rows[3].text },
      { name: "Opaque tokens", text: "The app holds an lsk_ token, and Locksmith attaches the real key." },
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
      { name: "Its own identity", text: "The job logs in with its GitHub OIDC identity. There is no stored secret." },
      { name: "A 15-minute token", text: "The action keeps a short-lived agent token for the smith steps after it." },
      {
        name: "Pinned",
        text: "The smith version is an input with no default, so a workflow names the release it runs.",
      },
    ],
    sdk: [
      { name: "Generated", text: "Built from the control plane's OpenAPI document, on openapi-fetch." },
      { name: "Fresh tokens", text: "token can be a function read on every request, so a renewed token is used." },
      { name: "Quiet", text: "It never logs or stores a token or a response body." },
    ],
  },
  cli: {
    title: "What smith does in a terminal",
    commands: [
      {
        cmd: "smith init",
        text: "Set up this project: binding, .env import, .gitignore, pre-commit scanner, agent hooks.",
      },
      {
        cmd: "smith run -- npm start",
        text: "Run a command with project secrets injected into its environment. Output is redacted.",
      },
      {
        cmd: "smith scan --staged",
        text: "Scan files for vault secrets and well-known key formats. Names only, never values.",
      },
      { cmd: "smith git", text: "Route Git for private hosts through Locksmith, so agents never hold a Git token." },
      { cmd: "smith db", text: "Password-less local endpoints for the project's databases, inside a session." },
      { cmd: "smith aws", text: "Short-lived STS credentials for the AWS CLI, issued by the gateway." },
      { cmd: "smith audit", text: "Inspect the tamper-evident audit ledger." },
      { cmd: "smith revoke", text: "Revoke a session, or all of them. Effective immediately." },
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
      { name: "policy", text: "The workload identity policy handle. It is not a secret." },
      { name: "control-plane-url", text: "The control plane the job logs in to." },
      { name: "gateway-url", text: "The gateway that relays the job's calls." },
      { name: "smith-version", text: "The release of smith to install. Pin it." },
    ],
  },
  sdk: {
    title: "The control plane, typed",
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
