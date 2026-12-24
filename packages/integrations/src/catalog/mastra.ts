import { agent } from "../helpers";
import { AGENT_ID_ENV, AGENT_SECRET_ENV, lit } from "../render";
import type { Integration } from "../types";

export const mastra: Integration = {
  id: "mastra",
  name: "Mastra",
  kind: "framework",
  docs: "https://mastra.ai/docs/tools-mcp/mcp-overview",
  methods: [
    {
      kind: "code",
      label: "MCPClient",
      language: "typescript",
      code: (s) => {
        const t = agent(s);
        return t
          ? `// npm install @mastra/mcp @modelcontextprotocol/client
import { MCPClient } from "@mastra/mcp";
import { ClientCredentialsProvider } from "@modelcontextprotocol/client";

const authProvider = new ClientCredentialsProvider({
  clientId: process.env.${AGENT_ID_ENV}!,
  clientSecret: process.env.${AGENT_SECRET_ENV}!,
  expectedIssuer: ${lit(t.issuer)},
});

const mcp = new MCPClient({
  servers: { ${lit(t.name)}: { url: new URL(${lit(t.url)}), authProvider } },
});

// new Agent({ ..., tools: await mcp.listTools() })`
          : null;
      },
    },
  ],
};
