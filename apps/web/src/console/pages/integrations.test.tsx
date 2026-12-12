import { render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";

const connection = (id: string, name: string, config: Record<string, string>) => ({
  id,
  project_id: "p1",
  name,
  provider: "gitlab",
  auth_method: "api-key",
  config,
  credentials: {},
  syncs: 2,
  created_at: "2026-12-10T08:00:00Z",
  updated_at: "2026-12-10T08:00:00Z",
});

const fake = {
  listIntegrationProviders: vi.fn(async () => [{ id: "gitlab", name: "GitLab" }]),
  listConnections: vi.fn(async (project: string) => {
    if (project === "acme-web") throw new Error("Forbidden");
    if (project === "acme-api")
      return [connection("c1", "Company GitLab", { instance_url: "https://git.corp.example" })];
    return [];
  }),
};

vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
}));

const { LiveIntegrations } = await import("./integrations");

test("every managed project's connections are listed with their address and a link to its syncs", async () => {
  render(<LiveIntegrations />);
  expect(await screen.findByText("Company GitLab")).toBeTruthy();
  expect(screen.getByText("https://git.corp.example")).toBeTruthy();
  expect(screen.getByText("2 syncs")).toBeTruthy();
  const open = screen.getByRole("link", { name: "Open Company GitLab in acme-api's syncs" });
  expect(open.getAttribute("href")).toBe("#/secrets/acme-api/syncs");
  expect(screen.queryByText(/No connections yet/)).toBeNull();
});

test("a viewer who manages no project is told who sees connections, not that there are none", async () => {
  fake.listConnections.mockImplementation(async () => {
    throw Object.assign(new Error("Forbidden"), { status: 403 });
  });
  render(<LiveIntegrations />);
  expect(await screen.findByText("Only a project's admins see its connections")).toBeTruthy();
  expect(screen.queryByText(/No connections yet/)).toBeNull();
});

test("a failure that is not a refusal does not claim the viewer lacks access", async () => {
  fake.listConnections.mockImplementation(async () => {
    throw new Error("network down");
  });
  render(<LiveIntegrations />);
  expect(await screen.findByText(/No connections yet/)).toBeTruthy();
  expect(screen.queryByText("Only a project's admins see its connections")).toBeNull();
});
