// The relay: an agent names a secret it holds a grant for and a URL on the host the secret is bound to; the gateway
// adds the secret and sends the request. The agent never holds the value, and never gets it back.
import { expect, relay, relayed, test } from "../../fixtures/agents";

test("the gateway adds the secret to the request, and the upstream receives it", async ({
  bound,
  gateways,
  upstream,
}) => {
  const path = `/relay/${test.info().testId}`;
  expect(await relay(gateways.a, bound.agent.token, bound.uuid, bound.url(path))).toBe(200);
  expect(upstream.received(path).map((r) => r.method)).toEqual(["GET"]);
  expect(upstream.carried(path, "x-e2e", bound.value), "the secret in X-E2E").toBe(true);
});

test("an upstream that sends the secret back does not hand it to the agent", async ({ bound, gateways, upstream }) => {
  const path = `/reflect/${test.info().testId}`;
  const r = await relayed(gateways.a, bound.agent.token, bound.uuid, bound.url(path));
  // The request went through and the upstream got the value to send back; the agent still never sees it.
  expect(upstream.carried(path, "x-e2e", bound.value), "the upstream got the secret to send back").toBe(true);
  expect(r.status, "relayed").toBe(200);
  expect(r.body.includes(bound.value), "the value reached the agent").toBe(false);
});

test("an agent cannot send the secret to a host it is not bound to", async ({ bound, gateways, upstream }) => {
  const path = `/elsewhere/${test.info().testId}`;
  expect(await relay(gateways.a, bound.agent.token, bound.uuid, `https://other.invalid${path}`)).toBe(403);
  expect(upstream.received(path)).toHaveLength(0);
});

test("a blocked agent is refused, and works again once unblocked without a new sign-in", async ({
  bound,
  gateways,
  workspace,
}) => {
  const send = () => relay(gateways.a, bound.agent.token, bound.uuid, bound.url(`/block/${test.info().testId}`));
  const path = `/v1/agents/${bound.agent.id}/block`;
  expect(await send(), "before the block").toBe(200);
  expect((await workspace.call("PUT", path, { duration: "indefinite" })).ok(), "block").toBe(true);
  await expect.poll(send, { timeout: 20_000 }).toBe(403);
  expect((await workspace.call("DELETE", path)).ok(), "unblock").toBe(true);
  await expect.poll(send, { timeout: 20_000 }).toBe(200);
});
