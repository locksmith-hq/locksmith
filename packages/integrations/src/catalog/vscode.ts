import type { Integration, Server } from "../types";

const INPUT = "locksmith-token";

function server(s: Server): Record<string, unknown> {
  if (s.transport === "stdio") return { type: "stdio", command: s.command, args: s.args };
  return s.auth === "oauth"
    ? { type: "http", url: s.url }
    : { type: "http", url: s.url, headers: { Authorization: `Bearer \${input:${INPUT}}` } };
}

export const vscode: Integration = {
  id: "vscode",
  name: "VS Code",
  kind: "ide",
  docs: "https://code.visualstudio.com/docs/copilot/customization/mcp-servers",
  methods: [
    {
      kind: "deeplink",
      label: "Install in VS Code",
      href: (s) =>
        s.transport === "http" && s.auth === "token"
          ? null
          : `vscode:mcp/install?${encodeURIComponent(JSON.stringify({ name: s.name, ...server(s) }))}`,
      note: "Opens VS Code with Locksmith filled in. Choose Install, then sign in when it asks.",
    },
    {
      kind: "config",
      label: "Workspace file",
      file: ".vscode/mcp.json",
      format: "json",
      value: (s) => ({
        ...(s.transport === "http" && s.auth === "token"
          ? { inputs: [{ type: "promptString", id: INPUT, description: "Locksmith agent token", password: true }] }
          : {}),
        servers: { [s.name]: server(s) },
      }),
      note: (s) =>
        s.transport === "http" && s.auth === "token"
          ? "VS Code asks for the token once and keeps it in its secret storage."
          : null,
    },
  ],
};
