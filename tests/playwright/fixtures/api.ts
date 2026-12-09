// Requests straight to the services of the dev stack, for backend tests and for UI tests that set up or check data
// without clicking through the console. Add helpers for signed-in calls here, next to the plain clients.
import { test as base, type APIRequestContext } from "@playwright/test";
import { DEV } from "../stacks";

/** A request client for one service, closed when the test ends. */
async function client(
  playwright: { request: { newContext: (o: { baseURL: string }) => Promise<APIRequestContext> } },
  baseURL: string,
  use: (r: APIRequestContext) => Promise<void>,
) {
  const r = await playwright.request.newContext({ baseURL });
  await use(r);
  await r.dispose();
}

/** `api` is the Rust API (`locksmith-api`) and `gateway` the agent gateway, whatever the project's own baseURL. */
export const test = base.extend<{ api: APIRequestContext; gateway: APIRequestContext }>({
  api: async ({ playwright }, use) => client(playwright, DEV.api, use),
  gateway: async ({ playwright }, use) => client(playwright, DEV.gateway, use),
});
export { expect } from "@playwright/test";
