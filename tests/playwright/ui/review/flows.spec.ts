// Weak spots found by using the product, each kept as one check. A failure means the weak spot is there; when one is
// fixed for good, move its check to the suite it belongs to (ui/web, backend/gateway) so it can't come back.
import { test as kitTest } from "./explore";
import { expect } from "./review";
import { setups } from "./setups";

kitTest("an unblocked agent works again without a new sign-in", async ({ kit }) => {
  const { env, agents, secret } = await setups.agentsOnKey(kit);
  const agent = agents[0]!;
  const send = async () =>
    (await kit.relay(agent, secret, `${kit.upstream.origin}/`).catch(() => ({ status: 0 }))).status;
  const path = `/v1/agents/${agent.id}/block`;
  expect((await env.call("PUT", path, { duration: "indefinite" })).ok(), "block").toBe(true);
  await expect.poll(send, { timeout: 20_000 }).not.toBe(200);
  expect((await env.call("DELETE", path)).ok(), "unblock").toBe(true);
  await expect.poll(send, { timeout: 20_000, message: "still refused 20 s after the unblock" }).toBe(200);
});
