import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const render_ = {
  id: "render",
  name: "Render",
  category: "hosting",
  capabilities: {},
  auth: [],
  config: [],
  scope: [{ name: "service_id", label: "Service ID", sealed: false, required: true, example: "srv-d0abc123xyz" }],
  check_scope: [],
  options: ["service_id"],
  available: true,
};
const connection = {
  id: "c1",
  project_id: "p1",
  name: "Render team",
  provider: "render",
  auth_method: "api-key",
  config: {},
  credentials: {},
  syncs: 0,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
};

const fake = {
  connectionOptions: vi.fn(async () => [
    { id: "srv-a", name: "api" },
    { id: "srv-b", name: "worker" },
  ]),
  createSync: vi.fn(async (_p: string, env: string, body: { scope: Record<string, string> }) => ({
    id: "y1",
    connection_id: "c1",
    env,
    auto_sync: true,
    ...body,
  })),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  // Every connection here is the page's own project's.
  projectNameOf: () => undefined,
  projectIdOf: () => undefined,
  pollingAllowed: () => true,
}));

const { SyncModal } = await import("./syncs");

const open = (onMade = vi.fn()) =>
  render(
    <SyncModal
      project="billing"
      connections={[connection] as never}
      providers={[render_] as never}
      connectionId="c1"
      fresh
      onClose={() => {}}
      onMade={onMade}
    />,
  );

/** The step that says where the secrets go. */
const toDestination = () => fireEvent.click(screen.getByRole("button", { name: "Next" }));

test("right after connecting, the sync step picks the target from the provider's list", async () => {
  const onMade = vi.fn();
  open(onMade);
  expect(screen.getByText("Sync to Render team")).toBeTruthy();
  toDestination();
  expect(await screen.findByRole("combobox", { name: "Service ID" })).toBeTruthy();
  expect(fake.connectionOptions).toHaveBeenCalledWith("c1", "service_id");
  // Nothing is chosen until the person picks.
  expect(screen.getByText("Choose a service id")).toBeTruthy();
  fireEvent.click(screen.getByRole("combobox", { name: "Service ID" }));
  fireEvent.click(await screen.findByRole("option", { name: /worker/ }));
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  fireEvent.click(await screen.findByRole("button", { name: "Add sync" }));
  await waitFor(() => expect(onMade).toHaveBeenCalled());
  const [, , body] = fake.createSync.mock.calls[0]!;
  expect(body.scope).toEqual({ service_id: "srv-b" });
});

test("when the list cannot be read, the id is typed and the reason shown", async () => {
  fake.connectionOptions.mockRejectedValueOnce(new Error("Render refused the sign-in"));
  open();
  toDestination();
  expect(await screen.findByText(/Could not list them: Render refused the sign-in/)).toBeTruthy();
  expect(screen.getByRole("textbox", { name: "Service ID" })).toBeTruthy();
});

test("a target past the list can still be typed", async () => {
  open();
  toDestination();
  await screen.findByRole("combobox", { name: "Service ID" });
  fireEvent.click(screen.getByRole("button", { name: "Type the id" }));
  expect(screen.getByRole("textbox", { name: "Service ID" })).toBeTruthy();
});
