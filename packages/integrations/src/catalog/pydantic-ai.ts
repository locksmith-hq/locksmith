import { agent, pythonSignIn } from "../helpers";
import { lit } from "../render";
import type { Integration } from "../types";

export const pydanticAi: Integration = {
  id: "pydantic-ai",
  name: "Pydantic AI",
  kind: "framework",
  docs: "https://ai.pydantic.dev/mcp/client/",
  methods: [
    {
      kind: "code",
      label: "Python",
      language: "python",
      code: (s) => {
        const t = agent(s);
        return t
          ? `# pip install "pydantic-ai-slim[mcp]" "mcp>=2.4"
import os
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPToolset
from mcp.client.oauth import ClientCredentialsAuth

${pythonSignIn(t)}

locksmith = MCPToolset(${lit(t.url)}, auth=sign_in)

# Agent("...", toolsets=[locksmith])`
          : null;
      },
    },
  ],
};
