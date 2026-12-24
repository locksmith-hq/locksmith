import { entry, oauth, sh } from "../helpers";
import type { Integration } from "../types";

export const claudeCode: Integration = {
  id: "claude-code",
  name: "Claude Code",
  kind: "ide",
  docs: "https://code.claude.com/docs/en/mcp",
  methods: [
    {
      kind: "cli",
      label: "Locksmith plugin",
      command: (s) => {
        const p = oauth(s)?.claudePlugin;
        return p ? `/plugin marketplace add ${p.marketplace}\n/plugin install ${p.plugin}` : null;
      },
      note: "Run both inside Claude Code, then run /mcp, pick locksmith and sign in. The plugin has this address built in and adds the skills that keep secrets out of the chat.",
    },
    {
      kind: "cli",
      label: "Command",
      command: (s) =>
        s.transport === "stdio"
          ? `claude mcp add ${sh(s.name)} -- ${[s.command, ...s.args].map(sh).join(" ")}`
          : s.auth === "token"
            ? `claude mcp add --transport http ${sh(s.name)} ${sh(s.url)} \\\n  --header "Authorization: Bearer \${${s.tokenEnv}}"`
            : // For every project, not only this folder; the login opens the browser without a stop inside Claude Code.
              `claude mcp add --transport http --scope user ${sh(s.name)} ${sh(s.url)}\nclaude mcp login ${sh(s.name)}`,
      note: (s) =>
        oauth(s)
          ? `Paste both lines in a terminal: your browser opens to sign in. If your Claude Code has no login command, run /mcp inside it and pick ${s.name}.`
          : "Run it in a terminal.",
    },
    {
      kind: "config",
      label: "Project file",
      file: ".mcp.json",
      format: "json",
      value: (s) => ({
        mcpServers: {
          [s.name]:
            s.transport === "http" ? { type: "http", ...entry(s, "url", (e) => `\${${e}}`) } : entry(s, "url", String),
        },
      }),
      note: (s) =>
        oauth(s)
          ? `Share it with your team in the repository. Each user signs in once: run /mcp inside Claude Code and pick ${s.name}.`
          : "Share it with your team in the repository. The file holds no token.",
    },
  ],
};
