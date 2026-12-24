import { entry, sh } from "../helpers";
import type { Integration } from "../types";

export const codex: Integration = {
  id: "codex",
  name: "Codex",
  kind: "ide",
  docs: "https://developers.openai.com/codex/mcp",
  methods: [
    {
      kind: "cli",
      label: "Command",
      command: (s) =>
        s.transport === "stdio"
          ? `codex mcp add ${sh(s.name)} -- ${[s.command, ...s.args].map(sh).join(" ")}`
          : s.auth === "token"
            ? `codex mcp add ${sh(s.name)} --url ${sh(s.url)} --bearer-token-env-var ${s.tokenEnv}`
            : `codex mcp add ${sh(s.name)} --url ${sh(s.url)}\ncodex mcp login ${sh(s.name)}`,
      note: "The same server works in the Codex CLI and the Codex IDE extension.",
    },
    {
      kind: "config",
      label: "Config file",
      file: "~/.codex/config.toml",
      format: "toml",
      value: (s) => ({
        mcp_servers: {
          [s.name]:
            s.transport === "stdio"
              ? entry(s, "url", String)
              : s.auth === "token"
                ? { url: s.url, bearer_token_env_var: s.tokenEnv }
                : { url: s.url },
        },
      }),
    },
  ],
};
