import { entry, sh } from "../helpers";
import type { Integration } from "../types";

export const geminiCli: Integration = {
  id: "gemini-cli",
  name: "Gemini CLI",
  kind: "ide",
  docs: "https://geminicli.com/docs/tools/mcp-server/",
  methods: [
    {
      kind: "cli",
      label: "Command",
      command: (s) =>
        s.transport === "stdio"
          ? `gemini mcp add ${sh(s.name)} ${[s.command, ...s.args].map(sh).join(" ")}`
          : s.auth === "token"
            ? `gemini mcp add --transport http ${sh(s.name)} ${sh(s.url)} \\\n  --header "Authorization: Bearer \$${s.tokenEnv}"`
            : `gemini mcp add --transport http ${sh(s.name)} ${sh(s.url)}`,
      note: "Then run /mcp auth locksmith inside Gemini CLI to sign in.",
    },
    {
      kind: "config",
      label: "Settings file",
      file: "~/.gemini/settings.json",
      format: "json",
      value: (s) => ({ mcpServers: { [s.name]: entry(s, "httpUrl", (e) => `$${e}`) } }),
    },
  ],
};
