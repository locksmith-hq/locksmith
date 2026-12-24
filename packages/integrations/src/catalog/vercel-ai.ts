import { agent } from "../helpers";
import { AGENT_ID_ENV, AGENT_SECRET_ENV, lit } from "../render";
import type { Integration } from "../types";

export const vercelAi: Integration = {
  id: "vercel-ai",
  name: "Vercel AI SDK",
  kind: "framework",
  docs: "https://ai-sdk.dev/docs/ai-sdk-core/mcp-tools",
  methods: [
    {
      kind: "code",
      label: "MCP client",
      language: "typescript",
      code: (s) => {
        const t = agent(s);
        return t
          ? `// npm install ai @ai-sdk/mcp @modelcontextprotocol/client
import { createMCPClient } from "@ai-sdk/mcp";
import { ClientCredentialsProvider, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const authProvider = new ClientCredentialsProvider({
  clientId: process.env.${AGENT_ID_ENV}!,
  clientSecret: process.env.${AGENT_SECRET_ENV}!,
  expectedIssuer: ${lit(t.issuer)},
});

const mcp = await createMCPClient({
  transport: new StreamableHTTPClientTransport(new URL(${lit(t.url)}), { authProvider }),
});

// generateText({ ..., tools: await mcp.tools() })`
          : null;
      },
    },
  ],
};
