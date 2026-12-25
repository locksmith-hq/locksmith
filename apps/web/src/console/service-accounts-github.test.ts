import { expect, test, vi } from "vitest";

const connection = (id: string, provider: string, api_url?: string) => ({
  id,
  provider,
  config: api_url ? { api_url } : {},
});
const fake = {
  listWorkspaceConnections: vi.fn(async () => [
    connection("con_app", "github"),
    connection("con_token", "github", "https://api.github.com"),
    connection("con_refused", "github"),
    connection("con_own", "github", "https://github.acme.test/api/v3"),
    connection("con_render", "render"),
  ]),
  connectionOptions: vi.fn(async (id: string, field: string, repository?: string) => {
    if (id === "con_refused") throw new Error("GitHub refused the sign-in");
    if (field === "environment")
      return [{ id: "production", name: "production" }].filter(() => repository === "acme/shop");
    return id === "con_app"
      ? [
          { id: "8", name: "acme/web" },
          { id: "7", name: "acme/shop" },
        ]
      : [{ id: "7", name: "acme/shop" }];
  }),
};
vi.mock("./live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
}));
const { github } = await import("./service-accounts-data");

test("repositories of every github.com connection are listed once, whatever one of them refuses", async () => {
  const all = await github.repositories();
  expect(all.map((r) => [r.id, r.name])).toEqual([
    ["7", "acme/shop"],
    ["8", "acme/web"],
  ]);
  const asked = fake.connectionOptions.mock.calls.map(([id]) => id);
  expect(asked).toEqual(["con_app", "con_token", "con_refused"]);
});

test("a repository's environments come through the connection that listed it", async () => {
  expect(await github.environments({ id: "7", name: "acme/shop", connectionId: "con_app" })).toEqual(["production"]);
  expect(fake.connectionOptions).toHaveBeenLastCalledWith("con_app", "environment", "acme/shop");
});
