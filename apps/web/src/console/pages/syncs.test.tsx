import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const sync = {
  id: "y1",
  project_id: "p1",
  environment_id: "e1",
  env: "staging",
  connection_id: "c1",
  name: "staging to web",
  provider: "render",
  scope: { service_id: "srv-abc" },
  options: { prefix: "", suffix: "", existing: "keep", deletion: "keep" },
  auto_sync: false,
  state: "ok",
  stale: true,
  managed: 0,
  last_error: null,
  last_report: null,
  last_run_at: null,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
};

const fake = {
  listIntegrationProviders: vi.fn(async () => [
    {
      id: "render",
      name: "Render",
      category: "hosting",
      capabilities: {},
      auth: [],
      config: [],
      scope: [],
      available: true,
    },
  ]),
  listConnections: vi.fn(async () => [
    {
      id: "c1",
      project_id: "p1",
      name: "Render team",
      provider: "render",
      auth_method: "api-key",
      config: {},
      credentials: {},
      syncs: 1,
      created_at: "2026-12-10T08:00:00Z",
      updated_at: "2026-12-10T08:00:00Z",
    },
  ]),
  listSyncs: vi.fn(async () => [sync]),
  runSync: vi.fn(async () => ({ ...sync, state: "failed", stale: false, last_error: "auth" })),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
}));

const { LiveSyncs } = await import("./syncs");

test("a project's syncs show their state, and Run now reports a failure in words", async () => {
  const say = vi.fn();
  render(<LiveSyncs project="billing" say={say} />);
  expect(await screen.findByText(/staging to web/)).toBeTruthy();
  expect(screen.getByText("Out of date")).toBeTruthy();
  expect(screen.getAllByText("Render team").length).toBeGreaterThan(0);
  fireEvent.click(screen.getByRole("button", { name: "Run staging to web now" }));
  await waitFor(() =>
    expect(say).toHaveBeenCalledWith("The other system refused the sign-in. Check the connection's sign-in secret."),
  );
  expect(fake.runSync).toHaveBeenCalledWith(expect.anything(), "y1");
});
