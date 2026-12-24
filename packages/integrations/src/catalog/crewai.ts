import { agent, pythonSignInV1 } from "../helpers";
import { lit } from "../render";
import type { Integration } from "../types";

export const crewai: Integration = {
  id: "crewai",
  name: "CrewAI",
  kind: "framework",
  docs: "https://docs.crewai.com/en/mcp/overview",
  methods: [
    {
      kind: "code",
      label: "Python",
      language: "python",
      code: (s) => {
        const t = agent(s);
        return t
          ? `# pip install crewai "mcp>=1.30,<2"
import os
from crewai import Agent
from crewai.mcp import MCPServerHTTP
from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider


${pythonSignInV1(t)}

locksmith = MCPServerHTTP(url=${lit(t.url)}, auth=sign_in)

# Agent(..., mcps=[locksmith])`
          : null;
      },
    },
  ],
};
