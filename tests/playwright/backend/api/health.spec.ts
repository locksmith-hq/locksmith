import { expect, test } from "../../fixtures/api";

// The smallest check that the API is up with its database and core service, and refuses calls without a token. It
// also shows the shape of a backend test: requests only, no browser.

test("the API is ready and refuses a call without a token", async ({ api }) => {
  expect((await api.get("/readyz")).status()).toBe(200);
  expect((await api.get("/v1/agents")).status()).toBe(401);
});
