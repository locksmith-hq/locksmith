import { entry, oauth, sh } from "../helpers";
import type { Integration, Server } from "../types";

const signIn = (s: Server) =>
  oauth(s) ? `Then run /mcp auth ${s.name} inside Gemini CLI: your browser opens to sign in.` : null;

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
            : // For every project, not only this folder.
              `gemini mcp add --scope user --transport http ${sh(s.name)} ${sh(s.url)}`,
      note: signIn,
    },
    {
      kind: "config",
      label: "Settings file",
      file: "~/.gemini/settings.json",
      format: "json",
      value: (s) => ({ mcpServers: { [s.name]: entry(s, "httpUrl", (e) => `$${e}`) } }),
      note: signIn,
    },
  ],
};
