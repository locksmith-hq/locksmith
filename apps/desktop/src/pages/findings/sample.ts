import type { Finding, Line, Report, Resolved } from "./store";

const mask = "••••••••";
let findings: Finding[] = [
  {
    id: 1,
    page: 1,
    file: "~/.aws/credentials",
    lines: [3],
    rule: "aws-secret-access-key",
    repository: null,
    sure: true,
    modified: Date.now() - 18 * 86_400_000,
    ignore: { file: "~/.locksmithignore", line: "/.aws/credentials aws-secret-access-key" },
    change: { name: "AWS_SECRET_ACCESS_KEY", edits: [{ before: `aws_secret_access_key = ${mask}`, after: null }] },
    removes: 1,
    since: Date.now() - 12 * 86_400_000,
    blocked: null,
    watched: "not_sign_in",
  },
  {
    id: 2,
    page: 2,
    file: "~/.zshrc",
    lines: [61],
    rule: "github-token",
    repository: null,
    sure: true,
    modified: Date.now() - 8 * 86_400_000,
    ignore: { file: "~/.locksmithignore", line: "/.zshrc github-token" },
    change: { name: "GITHUB_TOKEN", edits: [{ before: `export GITHUB_TOKEN=${mask}`, after: null }] },
    removes: 1,
    since: Date.now() - 12 * 86_400_000,
    blocked: null,
    watched: "no",
  },
  {
    id: 3,
    page: 3,
    file: "~/code/acme-api/.cursor/mcp.json",
    lines: [7],
    rule: "npm-token",
    repository: "acme-api",
    sure: true,
    modified: Date.now() - 32 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.cursor/mcp.json npm-token" },
    change: { name: "NPM_TOKEN", edits: [{ before: `"NPM_TOKEN": "${mask}"`, after: '"NPM_TOKEN": ""' }] },
    removes: 1,
    since: Date.now() - 3 * 86_400_000,
    blocked: null,
    watched: "no",
  },
  {
    id: 4,
    page: 4,
    file: "~/code/acme-api/.env",
    lines: [4, 9],
    rule: "stripe-live-key",
    repository: "acme-api",
    sure: true,
    modified: Date.now() - 20 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env stripe-live-key" },
    change: {
      name: "STRIPE_KEY",
      edits: [
        { before: `STRIPE_KEY=${mask}`, after: null },
        { before: `STRIPE_SECRET=${mask}`, after: null },
      ],
    },
    removes: 1,
    since: Date.now() - 1 * 86_400_000,
    blocked: { agent: "Claude Code", at: Date.now() - 19 * 60_000, times: 6 },
    watched: "yes",
  },
  {
    id: 6,
    page: 6,
    file: "~/code/acme-api/.env.local",
    lines: [16],
    rule: "mongodb-connection-string",
    repository: "acme-api",
    sure: false,
    modified: Date.now() - 26 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.local mongodb-connection-string" },
    change: { name: "MONGO_URL", edits: [{ before: `MONGO_URL=${mask}`, after: null }] },
    removes: 1,
    since: Date.now() - 12 * 86_400_000,
    blocked: null,
    watched: "yes",
  },
  {
    id: 7,
    page: 7,
    file: "~/code/acme-api/.env.local",
    lines: [20],
    rule: "hard-coded-password",
    repository: "acme-api",
    sure: false,
    modified: Date.now() - 26 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.local hard-coded-password" },
    change: { name: "SMTP_PASSWORD", edits: [{ before: `SMTP_PASSWORD=${mask}`, after: null }] },
    removes: 1,
    since: Date.now() - 12 * 86_400_000,
    blocked: null,
    watched: "yes",
  },
  {
    id: 8,
    page: 8,
    file: "~/code/acme-api/.env.local",
    lines: [24],
    rule: "hard-coded-secret",
    repository: "acme-api",
    sure: false,
    modified: Date.now() - 26 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.local hard-coded-secret" },
    change: { name: "SESSION_SECRET", edits: [{ before: `SESSION_SECRET=${mask}`, after: null }] },
    removes: 1,
    since: Date.now() - 40 * 60_000,
    blocked: null,
    watched: "yes",
  },
  {
    id: 5,
    page: 5,
    file: "~/code/acme-api/certs/dev.pem",
    lines: [1],
    rule: "private-key",
    repository: "acme-api",
    sure: true,
    modified: Date.now() - 29 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/certs/dev.pem private-key" },
    change: null,
    removes: 28,
    since: Date.now() - 12 * 86_400_000,
    blocked: null,
    watched: "yes",
  },
];
/** `<key>` and `<hidden>` stand for what is masked. */
const lines = (first: number, ...text: string[]): Line[] =>
  text.map((t, i) => ({
    number: first + i,
    parts: t
      .split(/(<key>|<hidden>)/)
      .filter(Boolean)
      .map((p) => (p === "<key>" ? "key" : p === "<hidden>" ? "hidden" : { text: p })),
  }));
const around: Record<number, Line[]> = {
  1: lines(1, "[default]", "aws_access_key_id = <hidden>", "aws_secret_access_key = <key>", "region = eu-west-1"),
  2: lines(
    58,
    "# Command line tools",
    'export PATH="$HOME/bin:$PATH"',
    "export EDITOR=vim",
    "export GITHUB_TOKEN=<key>",
    "",
    "alias gs='git status'",
    "alias gp='git pull'",
  ),
  3: lines(
    4,
    '      "command": "npx",',
    '      "args": ["-y", "@acme/mcp-server"],',
    '      "env": {',
    '        "NPM_TOKEN": "<key>"',
    "      }",
    "    }",
    "  }",
  ),
  4: lines(
    1,
    "# Local settings of the API",
    "PORT=3000",
    "DATABASE_URL=<hidden>",
    "STRIPE_KEY=<key>",
    "STRIPE_API_VERSION=2026-10-01",
    "",
    "# Checkout",
    "CURRENCY=eur",
    "STRIPE_SECRET=<key>",
    "CHECKOUT_URL=http://localhost:3000/checkout",
  ),
  5: [...lines(1, "-----BEGIN PRIVATE KEY-----", "<key>"), ...lines(28, "-----END PRIVATE KEY-----")],
  6: lines(
    13,
    "LOG_LEVEL=debug",
    "",
    "# Database",
    "MONGO_URL=<key>",
    "MONGO_POOL=10",
    "",
    "SMTP_HOST=smtp.acme.example",
  ),
  7: lines(
    17,
    "MONGO_POOL=10",
    "",
    "SMTP_HOST=smtp.acme.example",
    "SMTP_PASSWORD=<key>",
    "SMTP_PORT=587",
    "",
    "# Sign-in",
  ),
  8: lines(21, "SMTP_PORT=587", "", "# Sign-in", "SESSION_SECRET=<key>", "SESSION_DAYS=14"),
};
const added = new Set<string>();
let resolved: Resolved[] = [
  {
    page: 21,
    file: "~/code/acme-web/.env",
    rule: "openai-project-key",
    name: "OPENAI_API_KEY",
    how: "moved",
    at: Date.now() - 26 * 3_600_000,
    watched: "yes",
  },
  {
    page: 22,
    file: "~/code/acme-ml/train.pem",
    rule: "private-key",
    name: null,
    how: "removed",
    at: Date.now() - 4 * 86_400_000,
    watched: "yes",
  },
];
/** Takes findings off the list, as Rust does when their keys are gone. */
const resolve = (ids: number[], how: Resolved["how"]) => {
  const gone = findings.filter((f) => ids.includes(f.id));
  findings = findings.filter((f) => !ids.includes(f.id));
  const of = (f: Finding) => ({
    page: f.page,
    file: f.file,
    rule: f.rule,
    name: f.change?.name ?? null,
    how,
    at: Date.now(),
    watched: f.watched,
  });
  resolved = [...gone.map(of), ...resolved];
};
const report = (): Report => ({
  at: Date.now() - 4 * 60_000,
  files: 38,
  folders: ["Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures"].map((name) => ({
    name,
    added: added.has(name),
  })),
  findings,
  resolved,
});

export default {
  "plugin:findings|found": report,
  "plugin:findings|remove_keys": ({ ids }: { ids: number[] }) => {
    resolve(ids, "removed");
    return { kept: [], report: report() };
  },
  "plugin:findings|add_folder": ({ name, on }: { name: string; on: boolean }) => {
    if (on) added.add(name);
    else added.delete(name);
    return report();
  },
  "plugin:findings|lines_around": ({ id }: { id: number }) => around[id] ?? [],
  "plugin:findings|open_file": () => undefined,
  "plugin:findings|move_key": ({ id }: { id: number }) => {
    resolve([id], "moved");
    return { outcome: "moved", report: report() };
  },
};
