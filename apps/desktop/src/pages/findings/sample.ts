import type { Finding, Report } from "./store";

const mask = "••••••••";
let findings: Finding[] = [
  {
    id: 1,
    file: "~/.aws/credentials",
    line: 3,
    rule: "aws-secret-access-key",
    repository: null,
    change: { name: "AWS_SECRET_ACCESS_KEY", before: `aws_secret_access_key = ${mask}`, after: null },
  },
  {
    id: 2,
    file: "~/.zshrc",
    line: 61,
    rule: "github-token",
    repository: null,
    change: { name: "GITHUB_TOKEN", before: `export GITHUB_TOKEN=${mask}`, after: null },
  },
  {
    id: 3,
    file: "~/code/acme-api/.cursor/mcp.json",
    line: 7,
    rule: "npm-token",
    repository: "acme-api",
    change: { name: "NPM_TOKEN", before: `"NPM_TOKEN": "${mask}"`, after: '"NPM_TOKEN": ""' },
  },
  {
    id: 4,
    file: "~/code/acme-api/.env",
    line: 4,
    rule: "stripe-live-key",
    repository: "acme-api",
    change: { name: "STRIPE_KEY", before: `STRIPE_KEY=${mask}`, after: null },
  },
  {
    id: 6,
    file: "~/code/acme-api/.env.local",
    line: 16,
    rule: "mongodb-connection-string",
    repository: "acme-api",
    change: { name: "MONGO_URL", before: `MONGO_URL=${mask}`, after: null },
  },
  {
    id: 7,
    file: "~/code/acme-api/.env.local",
    line: 20,
    rule: "hard-coded-password",
    repository: "acme-api",
    change: { name: "SMTP_PASSWORD", before: `SMTP_PASSWORD=${mask}`, after: null },
  },
  {
    id: 8,
    file: "~/code/acme-api/.env.local",
    line: 24,
    rule: "hard-coded-secret",
    repository: "acme-api",
    change: { name: "SESSION_SECRET", before: `SESSION_SECRET=${mask}`, after: null },
  },
  { id: 5, file: "~/code/acme-api/certs/dev.pem", line: 1, rule: "private-key", repository: "acme-api", change: null },
];
const report = (): Report => ({
  at: Date.now() - 4 * 60_000,
  files: 38,
  left_out: ["Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures"],
  findings,
});

export default {
  "plugin:findings|found": report,
  "plugin:findings|move_key": ({ id }: { id: number }) => {
    findings = findings.filter((f) => f.id !== id);
    return { outcome: "moved", report: report() };
  },
};
