// The MCP picture: the tools an agent reaches through Locksmith, and what happens when it asks for one of them
// under one agent policy. Real tool names from crates/locksmith-mcp; the projects, hosts, grants and calls are made up.
// The marks are in public/tools (CC0 drawings, see its icons-credits.json; each belongs to its owner).
export const TOOLS = [
  {
    id: "github",
    name: "GitHub",
    host: "api.github.com",
    grant: "github-deploy",
    call: "GET api.github.com/repos/acme/payments-api/pulls",
    ok: "200 OK",
  },
  {
    id: "aws",
    name: "AWS",
    host: "s3.eu-west-1.amazonaws.com",
    grant: "aws-deploy",
    call: "GET s3.eu-west-1.amazonaws.com/acme-builds",
    ok: "200 OK",
  },
  {
    id: "slack",
    name: "Slack",
    host: "slack.com",
    grant: "slack-bot",
    call: "POST slack.com/api/chat.postMessage",
    ok: "200 OK",
  },
  {
    id: "stripe",
    name: "Stripe",
    host: "api.stripe.com",
    grant: "stripe-live",
    call: "GET api.stripe.com/v1/charges",
    ok: "200 OK",
  },
  {
    id: "postgres",
    name: "PostgreSQL",
    host: "db.acme.example:5432",
    grant: "payments-db",
    call: "db.acme.example:5432  SELECT count(*) FROM charges",
    ok: "1 row",
  },
  {
    id: "mongodb",
    name: "MongoDB",
    host: "cluster0.acme.example:27017",
    grant: "orders-db",
    call: "cluster0.acme.example:27017  orders.countDocuments()",
    ok: "1 result",
  },
] as const;
export type Tool = (typeof TOOLS)[number];

export type Step = { name: string; text: string };

/**
 * What happens when the agent asks for a tool, in three plain steps and the one raw call under them. A tool
 * outside the policy is refused at the second step, and the key never moves.
 */
export function story(tool: Tool, allowed: boolean): { steps: [Step, Step, Step]; call: string; answer: string } {
  return {
    steps: [
      { name: "The agent asks", text: `It sends the ${tool.name} call to Locksmith. It holds no key.` },
      {
        name: "Locksmith checks the policy",
        text: allowed ? `${tool.name} is in Emily's agent policy.` : `${tool.name} is not in Emily's agent policy.`,
      },
      allowed
        ? { name: "The call goes out", text: "Locksmith adds the key and hands back only the answer." }
        : { name: "The call is refused", text: "The agent can ask why. Only Emily can widen the policy." },
    ],
    call: `relay_request  ${tool.call}`,
    answer: allowed ? `${tool.ok} · the key was added by Locksmith` : "refused: host not in the agent policy",
  };
}

/**
 * The same call without Smith MCP: the agent holds the key itself and calls the tool directly, and nothing checks
 * the call. Every tool's key sits in the agent's config.
 */
export function bare(tool: Tool): { steps: [Step, Step, Step]; call: string; answer: string } {
  return {
    steps: [
      {
        name: "The agent holds the key",
        text: `It reads the ${tool.name} key from its own config, next to the other five.`,
      },
      { name: "Nothing checks the call", text: `It calls ${tool.host} itself. No policy sits between them.` },
      { name: "The key can leak", text: "Anything the agent reads, logs or sends can carry the key with it." },
    ],
    call: `${tool.call}  (key: ${tool.grant} from the agent's .env)`,
    answer: `${tool.ok} · the agent used the key itself`,
  };
}
