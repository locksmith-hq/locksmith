import type { Integration } from "../types";

export const other: Integration = {
  id: "other",
  name: "Any other MCP client",
  kind: "app",
  docs: "https://modelcontextprotocol.io/docs/learn/client-concepts",
  methods: [
    {
      kind: "steps",
      label: "Settings",
      steps: (s) =>
        s.transport === "stdio"
          ? ["Transport: stdio", `Command: ${s.command}`, `Arguments: ${s.args.join(" ")}`]
          : [
              "Transport: Streamable HTTP",
              `URL: ${s.url}`,
              "Sign-in: OAuth. The client finds the sign-in itself and opens Locksmith in the browser.",
            ],
    },
  ],
};
