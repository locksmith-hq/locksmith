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
  const [seen] = upstream.received(path);
  expect(seen?.method).toBe("GET");
  // Compared, never printed.
  expect(seen?.headers["x-e2e"] === bound.value).toBe(true);
});

test("an upstream that sends the secret back does not hand it to the agent", async ({ bound, gateways }) => {
  const r = await relayed(gateways.a, bound.agent.token, bound.uuid, bound.url(`/reflect/${test.info().testId}`));
  expect(r.body.includes(bound.value), "the value reached the agent").toBe(false);
});

test("an agent cannot send the secret to a host it is not bound to", async ({ bound, gateways, upstream }) => {
  const path = `/elsewhere/${test.info().testId}`;
  expect(await relay(gateways.a, bound.agent.token, bound.uuid, `https://other.invalid${path}`)).toBe(403);
  expect(upstream.received(path)).toEqual([]);
});
