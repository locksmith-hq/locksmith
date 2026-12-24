import { entry } from "../helpers";
import type { Integration, Server } from "../types";

const server = (s: Server) => ({ type: s.transport, ...entry(s) });

export const vscode: Integration = {
  id: "vscode",
  name: "VS Code",
  kind: "ide",
  docs: "https://code.visualstudio.com/docs/copilot/customization/mcp-servers",
  methods: [
    {
      kind: "deeplink",
      label: "Install in VS Code",
      href: (s) => `vscode:mcp/install?${encodeURIComponent(JSON.stringify({ name: s.name, ...server(s) }))}`,
      note: "Opens VS Code with Locksmith filled in. Choose Install, then sign in when it asks.",
    },
    {
      kind: "config",
      label: "Workspace file",
      file: ".vscode/mcp.json",
      format: "json",
      value: (s) => ({ servers: { [s.name]: server(s) } }),
    },
  ],
};
