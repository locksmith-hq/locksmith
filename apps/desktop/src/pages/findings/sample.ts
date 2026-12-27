import type { Finding, Report } from "./store";

const mask = "••••••••";
let findings: Finding[] = [
  {
    id: 1,
    file: "~/.aws/credentials",
    lines: [3],
    rule: "aws-secret-access-key",
    repository: null,
    sure: true,
    modified: Date.now() - 18 * 86_400_000,
    ignore: { file: "~/.locksmithignore", line: "/.aws/credentials aws-secret-access-key" },
    change: { name: "AWS_SECRET_ACCESS_KEY", edits: [{ before: `aws_secret_access_key = ${mask}`, after: null }] },
    removes: 1,
    tried: null,
    kind: "key",
  },
  {
    id: 2,
    file: "~/.zshrc",
    lines: [61],
    rule: "github-token",
    repository: null,
    sure: true,
    modified: Date.now() - 8 * 86_400_000,
    ignore: { file: "~/.locksmithignore", line: "/.zshrc github-token" },
    change: { name: "GITHUB_TOKEN", edits: [{ before: `export GITHUB_TOKEN=${mask}`, after: null }] },
    removes: 1,
    tried: null,
    kind: "key",
  },
  {
    id: 3,
    file: "~/code/acme-api/.cursor/mcp.json",
    lines: [7],
    rule: "npm-token",
    repository: "acme-api",
    sure: true,
    modified: Date.now() - 32 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.cursor/mcp.json npm-token" },
    change: { name: "NPM_TOKEN", edits: [{ before: `"NPM_TOKEN": "${mask}"`, after: '"NPM_TOKEN": ""' }] },
    removes: 1,
    tried: null,
    kind: "key",
  },
  {
    id: 4,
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
    tried: { agent: "Claude Code", at: Date.now() - 2 * 60_000, times: 3 },
    kind: "key",
  },
  {
    id: 6,
    file: "~/code/acme-api/.env.local",
    lines: [16],
    rule: "mongodb-connection-string",
    repository: "acme-api",
    sure: false,
    modified: Date.now() - 26 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.local mongodb-connection-string" },
    change: { name: "MONGO_URL", edits: [{ before: `MONGO_URL=${mask}`, after: null }] },
    removes: 1,
    tried: null,
    kind: "key",
  },
  {
    id: 7,
    file: "~/code/acme-api/.env.local",
    lines: [20],
    rule: "hard-coded-password",
    repository: "acme-api",
    sure: false,
    modified: Date.now() - 26 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.local hard-coded-password" },
    change: { name: "SMTP_PASSWORD", edits: [{ before: `SMTP_PASSWORD=${mask}`, after: null }] },
    removes: 1,
    tried: null,
    kind: "key",
  },
  {
    id: 8,
    file: "~/code/acme-api/.env.local",
    lines: [24],
    rule: "hard-coded-secret",
    repository: "acme-api",
    sure: false,
    modified: Date.now() - 26 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/.env.local hard-coded-secret" },
    change: { name: "SESSION_SECRET", edits: [{ before: `SESSION_SECRET=${mask}`, after: null }] },
    removes: 1,
    tried: null,
    kind: "key",
  },
  {
    id: 5,
    file: "~/code/acme-api/certs/dev.pem",
    lines: [1],
    rule: "private-key",
    repository: "acme-api",
    sure: true,
    modified: Date.now() - 29 * 86_400_000,
    ignore: { file: "~/code/acme-api/.locksmithignore", line: "/certs/dev.pem private-key" },
    change: null,
    removes: 28,
    tried: null,
    kind: "key",
  },
  {
    id: 10,
    file: "~/Documents/billing/.env",
    lines: [],
    rule: "secret-file",
    repository: null,
    sure: false,
    modified: null,
    ignore: { file: "~/.locksmithignore", line: "/Documents/billing/.env secret-file" },
    change: null,
    removes: null,
    tried: { agent: "Claude Code", at: Date.now() - 3 * 3_600_000, times: 1 },
    kind: "unread_file",
  },
];
const report = (): Report => ({
  at: Date.now() - 4 * 60_000,
  files: 38,
  left_out: ["Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures"],
  findings,
});

export default {
  "plugin:findings|found": report,
  "plugin:findings|remove_keys": ({ ids }: { ids: number[] }) => {
    findings = findings.filter((f) => !ids.includes(f.id));
    return { kept: [], report: report() };
  },
  "plugin:findings|dismiss": ({ id }: { id: number }) => {
    findings = findings.filter((f) => f.id !== id);
    return report();
  },
  "plugin:findings|scan_file": ({ id }: { id: number }) => {
    findings = findings.map((f) => (f.id === id ? { ...f, kind: "file", modified: Date.now() - 86_400_000 } : f));
    return report();
  },
  "plugin:findings|open_file": () => undefined,
  "plugin:findings|move_key": ({ id }: { id: number }) => {
    findings = findings.filter((f) => f.id !== id);
    return { outcome: "moved", report: report() };
  },
};
