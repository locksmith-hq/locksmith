import { entry } from "../helpers";
import type { Integration } from "../types";

export const windsurf: Integration = {
  id: "windsurf",
  name: "Windsurf (Devin Desktop)",
  kind: "ide",
  docs: "https://docs.devin.ai/desktop/cascade/mcp",
  methods: [
    {
      kind: "config",
      label: "Config file",
      file: "~/.config/devin/mcp_config.json",
      format: "json",
      value: (s) => ({ mcpServers: { [s.name]: entry(s, "url", (e) => `\${env:${e}}`) } }),
      note: "Devin Desktop moved MCP servers here from ~/.codeium/windsurf/mcp_config.json (Local 3.6); a repo can also use .devin/mcp_config.json.",
    },
  ],
};
