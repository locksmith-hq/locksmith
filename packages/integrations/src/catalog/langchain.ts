import { agent } from "../helpers";
import { AGENT_ID_ENV, AGENT_SECRET_ENV, lit } from "../render";
import type { Integration } from "../types";

export const langchain: Integration = {
  id: "langchain",
  name: "LangChain",
  kind: "framework",
  docs: "https://docs.langchain.com/oss/python/langchain/mcp",
  methods: [
    {
      kind: "code",
      label: "Python",
      language: "python",
      code: (s) => {
        const t = agent(s);
        return t
          ? `# pip install langchain-mcp-adapters "mcp>=1.30,<2"
import os
from langchain_mcp_adapters.client import MultiServerMCPClient
from mcp.client.auth.extensions.client_credentials import ClientCredentialsOAuthProvider


class InMemory:
    """Keeps the 15-minute token while the program runs."""

    tokens = client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, client):
        self.client = client


sign_in = ClientCredentialsOAuthProvider(
    server_url=${lit(t.url)},
    issuer=${lit(t.issuer)},
    client_id=os.environ["${AGENT_ID_ENV}"],
    client_secret=os.environ["${AGENT_SECRET_ENV}"],
    storage=InMemory(),
)

client = MultiServerMCPClient({
    ${lit(t.name)}: {"transport": "streamable_http", "url": ${lit(t.url)}, "auth": sign_in},
})

# tools = await client.get_tools()`
          : null;
      },
    },
  ],
};
