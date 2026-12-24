import { agent, pythonSignInV1 } from "../helpers";
import { lit } from "../render";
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


${pythonSignInV1(t)}

client = MultiServerMCPClient({
    ${lit(t.name)}: {"transport": "streamable_http", "url": ${lit(t.url)}, "auth": sign_in},
})

# tools = await client.get_tools()`
          : null;
      },
    },
  ],
};
