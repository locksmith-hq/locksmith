import type { Overview } from "./overview";

const ago = (minutes: number) => Date.now() - minutes * 60_000;
const free = location.search.includes("free");
const quiet = location.search.includes("quiet");

const BLOCKED = [2, 5, 1, 0, 4, 8, 3];
const READ = [1, 0, 2, 0, 1, 3, 2];
const SENT = [0, 0, 1, 0, 0, 0, 1];
const FOUND = [0, 1, 0, 0, 0, 1, 1];
const day = (i: number) => new Date(ago((6 - i) * 1440)).toLocaleDateString("en", { weekday: "short" });

const overview: Overview = {
  audited: !free,
  steps: BLOCKED.map((blocked, i) => ({
    label: day(i),
    blocked: quiet ? 0 : blocked,
    read: quiet || free ? 0 : READ[i]!,
    sent: quiet || free ? 0 : SENT[i]!,
    agents: [2, 3, 3, 1, 4, 4, 3][i]!,
    findings: quiet ? 0 : FOUND[i]!,
  })),
  change: { blocked: 28, sent: 0 },
  agents: quiet
    ? []
    : [
        { id: "claude-code", name: "Claude Code", blocked: 14, read: 2, sent: 0 },
        { id: "cursor", name: "Cursor", blocked: 6, read: 3, sent: 1 },
        { id: "codex", name: "Codex", blocked: 0, read: 4, sent: 1 },
        { id: "gemini-cli", name: "Gemini CLI", blocked: 3, read: 0, sent: 0 },
      ],
  latest: quiet
    ? []
    : [
        { id: 1, agent: "Codex", outcome: "sent", secret: "GITHUB_TOKEN", where: "to hooks.example.net", at: ago(6) },
        { id: 2, agent: "Codex", outcome: "read", secret: ".env", where: "in billing", at: ago(7) },
        { id: 3, agent: "Claude Code", outcome: "blocked", secret: ".env.local", where: "in acme-api", at: ago(19) },
        { id: 4, agent: "Cursor", outcome: "blocked", secret: "~/.aws/credentials", where: "", at: ago(64) },
      ],
  fresh: quiet ? [] : [4, 3, 8],
};

if (free) {
  overview.agents = overview.agents.filter((a) => a.blocked).map((a) => ({ ...a, read: 0, sent: 0 }));
  overview.latest = [
    { id: 3, agent: "Claude Code", outcome: "blocked", secret: ".env.local", where: "in acme-api", at: ago(19) },
    { id: 4, agent: "Cursor", outcome: "blocked", secret: "~/.aws/credentials", where: "", at: ago(64) },
    { id: 5, agent: "Claude Code", outcome: "blocked", secret: ".env", where: "in acme-web", at: ago(190) },
    { id: 6, agent: "Gemini CLI", outcome: "blocked", secret: "id_ed25519", where: "in acme-ml", at: ago(1100) },
  ];
}

export default { "plugin:home|overview": () => overview };
