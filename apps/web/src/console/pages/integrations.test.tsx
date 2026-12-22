import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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
  status: "ok",
  status_reason: null,
  status_message: null,
  status_at: "2026-12-10T08:00:00Z",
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
  shareConnection: vi.fn(async (id: string, projects: string[], keep: string[] = [], every?: boolean) => ({
    ...connection(id, "Company GitLab", { instance_url: "https://git.corp.example" }),
    shared_with: [...keep, ...projects.map((p) => Object.keys(names).find((k) => names[k] === p)!)],
    all_projects: every ?? false,
  })),
  checkConnection: vi.fn(async (id: string) => ({
    ...connection(id, "Company GitLab", { instance_url: "https://git.corp.example" }),
    status: "failing",
    status_reason: "auth",
    status_message: "GitLab refused the sign-in. Check the token and its scopes.",
  })),
};

const names: Record<string, string> = { p1: "acme-api", p2: "billing" };
vi.mock("../live", () => ({
  send: (call: (r: typeof fake) => Promise<unknown>) => call(fake),
  isLive: () => true,
  projectNameOf: (id: string) => names[id],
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

test("a connection shows whether its sign-in works, and Check now shows what the provider said", async () => {
  render(<LiveIntegrations />);
  expect(await screen.findByText("Connected")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Check Company GitLab now" }));
  expect(await screen.findByText("Sign-in failing")).toBeTruthy();
  expect(screen.getByText(/GitLab refused the sign-in/)).toBeTruthy();
  expect(fake.checkConnection).toHaveBeenCalledWith("c1");
});

test("a connection shared with another project is listed once, and Share sets the projects", async () => {
  // p9 is a project this viewer cannot open: it stays on the list, by its id.
  const shared = { ...connection("c1", "Company GitLab", {}), shared_with: ["p2", "p9"] };
  fake.listConnections.mockImplementation(async (project: string) =>
    project === "acme-api" || project === "billing" ? [shared] : [],
  );
  render(<LiveIntegrations />);
  expect(await screen.findAllByText("Company GitLab")).toHaveLength(1);
  expect(screen.getByText("Shared with billing, a project you cannot open")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Share Company GitLab with projects" }));
  const ops = screen.getByRole("checkbox", { name: "billing" });
  expect(ops.getAttribute("aria-checked")).toBe("true");
  fireEvent.click(ops);
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(fake.shareConnection).toHaveBeenCalledWith("c1", [], ["p9"], undefined));
  expect(await screen.findByText("Shared with a project you cannot open")).toBeTruthy();
});

test("a connection for every project reads All projects, and an admin opens one to every project", async () => {
  const every = { ...connection("c1", "Company GitLab", {}), shared_with: [], all_projects: true };
  const own = { ...connection("c2", "Team GitLab", {}), shared_with: [], all_projects: false };
  fake.listConnections.mockImplementation(async (project: string) =>
    project === "acme-api" ? [every, own] : project === "billing" ? [every] : [],
  );
  render(<LiveIntegrations />);
  expect(await screen.findAllByText("Company GitLab")).toHaveLength(1);
  expect(screen.getByText("All projects")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Share Team GitLab with projects" }));
  const all = screen.getByRole("switch", { name: "Every project" });
  expect(all.getAttribute("aria-checked")).toBe("false");
  fireEvent.click(all);
  expect(screen.queryByRole("checkbox", { name: "billing" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(fake.shareConnection).toHaveBeenLastCalledWith("c2", [], [], true));
  expect(await screen.findAllByText("All projects")).toHaveLength(2);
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
