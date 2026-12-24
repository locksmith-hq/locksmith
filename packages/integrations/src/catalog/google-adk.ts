import { agent } from "../helpers";
import { AGENT_ID_ENV, AGENT_SECRET_ENV, lit } from "../render";
import type { Integration } from "../types";

export const googleAdk: Integration = {
  id: "google-adk",
  name: "Google ADK",
  kind: "framework",
  docs: "https://google.github.io/adk-docs/tools-custom/mcp-tools/",
  methods: [
    {
      kind: "code",
      label: "Python",
      language: "python",
      code: (s) => {
        const t = agent(s);
        return t
          ? `# pip install google-adk "mcp>=2.4"
import os
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams
from google.adk.tools.mcp_tool.mcp_session_manager import create_mcp_http_client
from mcp.client.oauth import ClientCredentialsAuth

sign_in = ClientCredentialsAuth(
    ${lit(t.url)},
    issuer=${lit(t.issuer)},
    client_id=os.environ["${AGENT_ID_ENV}"],
    client_secret=os.environ["${AGENT_SECRET_ENV}"],
    scopes=["agent"],
)


def signed_in(headers=None, timeout=None, auth=None):
    return create_mcp_http_client(headers=headers, timeout=timeout, auth=sign_in)


locksmith = McpToolset(
    connection_params=StreamableHTTPConnectionParams(url=${lit(t.url)}, httpx_client_factory=signed_in),
)

# LlmAgent(..., tools=[locksmith])`
          : null;
      },
    },
  ],
};
