// An agent that runs without a user signs itself in, with the official MCP library's own code and nothing of ours: the
// library finds the sign-in from the gateway's 401, and presents the agent's id and enrollment secret there (OAuth
// client credentials). On the stack's own gateway, which names the console's origin as the issuer.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ClientCredentialsProvider } from "@modelcontextprotocol/sdk/client/auth-extensions.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { expect, test } from "../../fixtures/agents";
import type { Workspace } from "../../fixtures/workspace";
import { DEV } from "../../stacks";

const ISSUER = `${DEV.console}/v1/oauth`;

type Enrolled = { agent: { id: string }; enrollment_secret: string };

async function enroll(workspace: Workspace): Promise<Enrolled> {
  const made = await workspace.call("POST", "/v1/agents", { name: `job-${Date.now().toString(36)}` });
  expect(made.status(), "the agent is made").toBe(201);
  return made.json();
}

/** What the agent's code does: names its id and enrollment secret, connects, and lists its tools. */
async function tools(clientId: string, clientSecret: string): Promise<string[]> {
  const client = new Client({ name: "e2e-job", version: "1" });
  const authProvider = new ClientCredentialsProvider({ clientId, clientSecret, expectedIssuer: ISSUER });
  try {
    await client.connect(new StreamableHTTPClientTransport(new URL(`${DEV.gateway}/mcp`), { authProvider }));
    return (await client.listTools()).tools.map((t) => t.name);
  } finally {
    await client.close();
  }
}

test("an agent cannot sign in with another agent's id, or with a key that was reset", async ({ workspace }) => {
  const [one, two] = [await enroll(workspace), await enroll(workspace)];
  await expect(tools(two.agent.id, one.enrollment_secret)).rejects.toThrow(/not valid/);

  const reset = await workspace.call("POST", `/v1/agents/${one.agent.id}/enrollment-secret`);
  expect(reset.ok(), "the key is reset").toBe(true);
  await expect(tools(one.agent.id, one.enrollment_secret)).rejects.toThrow(/not valid/);
});

test("an agent signs in with its id and enrollment secret, and gets its tools", async ({ workspace }) => {
  const job = await enroll(workspace);
  expect(await tools(job.agent.id, job.enrollment_secret)).toEqual(
    expect.arrayContaining(["list_my_keys", "relay_http_request"]),
  );
});
