// The code the console shows for each agent framework, run with the framework's newest release: it signs in, finds its
// key, uses it, waits for a person where the workspace says so, and signs in again when its token ends. A framework that
// changes how it speaks MCP fails here before a customer meets it.
import { randomBytes } from "node:crypto";
import { expect, test } from "../../fixtures/agents";
import { startFront } from "./front";
import { FRAMEWORKS, start } from "./program";

/** A person decides each POST; the agent may read. */
const ASK_BEFORE_POST = {
  v: 2,
  rules: [
    { methods: ["GET"], effect: "allow" },
    { methods: ["POST"], effect: "approve" },
  ],
  git: "deny",
  databases: "deny",
  cloud: "deny",
  mcp: "rules",
};

for (const { id, name } of FRAMEWORKS) {
  test(`${name}: the console's code works from sign-in to an approved call`, async ({ workspace, upstream }) => {
    const value = `e2e-canary-${randomBytes(16).toString("hex")}`;
    const key = await workspace.secret("PAY_KEY", value);
    await workspace.httpBinding(key, upstream.origin);
    const made = await (await workspace.call("POST", "/v1/agents", { name: `job-${id}` })).json();
    const agent = `/v1/agents/${made.agent.id}`;
    expect((await workspace.call("POST", `${agent}/grants`, { secret_id: key.id })).ok(), "granted").toBe(true);
    expect((await workspace.call("PUT", `${agent}/limits`, { limits: ASK_BEFORE_POST })).ok(), "limits").toBe(true);

    const front = await startFront();
    const heard: string[] = [];
    let program: Awaited<ReturnType<typeof start>> | undefined;
    try {
      program = await start(id, front.url, { id: made.agent.id, key: made.enrollment_secret });
      const ask = async (tool: string, args: Record<string, unknown> = {}) => {
        const said = await program!.call(tool, args);
        heard.push(said);
        return said;
      };
      const send = (method: string, path: string) =>
        ask("relay_http_request", { secret_id: key.id, method, url: `${upstream.origin}${path}` });
      const read = `/read/${test.info().testId}`;
      const pay = `/pay/${test.info().testId}`;

      expect(
        program.tools.some((t) => t.endsWith("relay_http_request")),
        "it has its tools",
      ).toBe(true);
      expect(await ask("list_my_keys"), "it finds its key").toContain("PAY_KEY");
      await send("GET", read);
      expect(upstream.carried(read, "x-e2e", value), "the call went out with the key").toBe(true);

      expect(await send("POST", pay), "a person decides first").toContain("approval_required");
      expect(upstream.received(pay), "nothing was sent before that").toHaveLength(0);
      const { items } = await (await workspace.call("GET", "/v1/agent-approvals?state=open")).json();
      expect(items).toHaveLength(1);
      const yes = await workspace.call("POST", `/v1/agent-approvals/${items[0].id}/approve`, { scope: "call" });
      expect(yes.ok(), "approved").toBe(true);
      await send("POST", pay);
      expect(upstream.carried(pay, "x-e2e", value), "the approved call went out").toBe(true);

      const before = front.tokens();
      front.endTokens();
      expect(await ask("list_my_keys"), "its token ended, and it goes on").toContain("PAY_KEY");
      expect(front.tokens(), "it signed in again").toBeGreaterThan(before);

      const shown = [...heard].some((said) => said.includes(value));
      expect(shown, "the agent saw the key's value").toBe(false);
      const clients = await (await workspace.call("GET", "/v1/mcp/clients")).text();
      expect(clients, "the console lists the agent as connected").toContain(made.agent.id);
    } finally {
      await program?.stop();
      await front.close();
    }
  });
}
