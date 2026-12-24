import { entry } from "../helpers";
import type { Integration } from "../types";

export const antigravity: Integration = {
  id: "antigravity",
  name: "Antigravity",
  kind: "ide",
  docs: "https://antigravity.google/docs/mcp",
  methods: [
    {
      kind: "config",
      label: "Config file",
      file: "mcp_config.json",
      format: "json",
      value: (s) => ({ mcpServers: { [s.name]: entry(s, "serverUrl") } }),
      note: "In the agent panel, open the MCP Store, choose Manage MCP Servers, then View raw config, and paste it there.",
    },
  ],
};
