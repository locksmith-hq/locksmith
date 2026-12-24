import { agent } from "../helpers";
import { AGENT_ID_ENV, AGENT_SECRET_ENV, lit } from "../render";
import type { Integration } from "../types";

export const openaiAgents: Integration = {
  id: "openai-agents",
  name: "OpenAI Agents SDK",
  kind: "framework",
  docs: "https://openai.github.io/openai-agents-python/mcp/",
  methods: [
    {
      kind: "code",
      label: "Python",
      language: "python",
      code: (s) => {
        const t = agent(s);
        return t
          ? `# pip install openai-agents "mcp>=2.4"
import os
from agents import Agent
from agents.mcp import MCPServerStreamableHttp
from mcp.client.oauth import ClientCredentialsAuth

sign_in = ClientCredentialsAuth(
    ${lit(t.url)},
    issuer=${lit(t.issuer)},
    client_id=os.environ["${AGENT_ID_ENV}"],
    client_secret=os.environ["${AGENT_SECRET_ENV}"],
    scopes=["agent"],
)

locksmith = MCPServerStreamableHttp(name=${lit(t.name)}, params={"url": ${lit(t.url)}, "auth": sign_in})

# async with locksmith:
#     agent = Agent(name="...", mcp_servers=[locksmith])`
          : null;
      },
    },
  ],
};
