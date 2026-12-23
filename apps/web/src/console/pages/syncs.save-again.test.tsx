import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { members } from "../data";

// Self-host trial 5, Medium 5: a connection saved before beta.6 (or by a project admin) does not let its syncs reach
// the install's internal hosts. A workspace owner or admin can save it again from its row; nobody else is offered it,
// since another manager's save would take that away.
const gitlab = {
  id: "gitlab",
  name: "GitLab",
  category: "ci",
  capabilities: { sync_out: true },
  auth: [{ method: "api-key", label: "Access token", fields: [] }],
  config: [],
  scope: [],
  available: true,
};
const connection = (id: string, name: string, config: Record<string, string>) => ({
  id,
  project_id: "p1",
  name,
  provider: "gitlab",
  auth_method: "api-key",
  config,
  credentials: {},
  syncs: 1,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
});
const corp = connection("c1", "Corp GitLab", { instance_url: "https://git.corp.example" });

const fake = {
  listIntegrationProviders: vi.fn(async () => [gitlab]),
  listConnections: vi.fn(async () => [corp, connection("c2", "Hosted", {})]),
  listClusters: vi.fn(async () => []),
  listSyncs: vi.fn(async () => []),
  updateConnection: vi.fn(async (_id: string, _body: unknown) => corp),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  // "p2" is the API id of another project, acme-api, that shared a connection with this one.
  projectNameOf: (id: string) => (id === "p2" ? "acme-api" : undefined),
  projectIdOf: () => "p1",
  pollingAllowed: () => false,
}));

const { LiveSyncs } = await import("./syncs");
const viewerRole = members[0]!.role;
afterEach(() => {
  members[0]!.role = viewerRole;
});

test("an owner saves a self-hosted connection again with its own settings", async () => {
  members[0]!.role = "Owner";
  const say = vi.fn();
  render(<LiveSyncs project="billing" say={say} />);
  const again = await screen.findByRole("button", { name: "Save Corp GitLab again" });
  // A connection to the provider's own service has no address to save.
  expect(screen.queryByRole("button", { name: "Save Hosted again" })).toBeNull();
  fireEvent.click(again);
  await waitFor(() =>
    expect(fake.updateConnection).toHaveBeenCalledWith("c1", { config: { instance_url: "https://git.corp.example" } }),
  );
  await waitFor(() => expect(say).toHaveBeenCalledWith("Saved Corp GitLab. Run its syncs again."));
});

test("a member who manages the project is not offered it", async () => {
  members[0]!.role = "Member";
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText("Corp GitLab")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Save Corp GitLab again" })).toBeNull();
});

test("a connection shared from another project is used here but changed only there", async () => {
  members[0]!.role = "Owner";
  fake.listConnections.mockImplementationOnce(async () => [{ ...corp, project_id: "p2" }]);
  render(<LiveSyncs project="billing" say={vi.fn()} />);
  expect(await screen.findByText("Shared from acme-api")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Save Corp GitLab again" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Actions for Corp GitLab" })).toBeNull();
});
