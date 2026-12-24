import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { sampleProviders } from "../sampleProviders";
import { beforeEach, expect, test, vi } from "vitest";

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

const access = vi.hoisted(() => ({
  admin: false,
  projects: ["acme-api", "billing", "acme-web"],
  managed: ["acme-api", "billing", "acme-web"],
}));
vi.mock("../permissions", () => ({
  can: () => access.admin,
  managesProject: (p: string) => access.admin || access.managed.includes(p),
}));
vi.mock("../data", async (importOriginal) => {
  const real = await importOriginal<typeof import("../data")>();
  return {
    ...real,
    get projects() {
      return access.projects.map((id) => ({ ...real.projects[0]!, id }));
    },
  };
});

const fake = {
  listWorkspaceConnections: vi.fn(async (): Promise<unknown[]> => []),
  deleteConnection: vi.fn(async () => {}),
  sealConnectionToken: vi.fn(async () => "sealed-ref"),
  createConnection: vi.fn(async (_project: string | null, _body: unknown) => ({
    ...connection("c9", "Company Bitbucket", {}),
    project_id: null,
    all_projects: true,
    shared_with: [],
  })),
  listIntegrationProviders: vi.fn(async () => [
    { id: "gitlab", name: "GitLab", auth: [], config: [], scope: [], capabilities: {}, available: true },
  ]),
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

beforeEach(() => {
  access.admin = false;
  access.projects = ["acme-api", "billing", "acme-web"];
  access.managed = [...access.projects];
});

test("every managed project's connections are listed with their address and a link to its syncs", async () => {
  render(<LiveIntegrations />);
  expect(await screen.findByText("Company GitLab")).toBeTruthy();
  expect(screen.getByText("https://git.corp.example")).toBeTruthy();
  expect(screen.getByText("2 syncs")).toBeTruthy();
  const open = screen.getByRole("link", { name: "Open Company GitLab in acme-api's integrations" });
  expect(open.getAttribute("href")).toBe("#/projects/acme-api/integrations");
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
  access.admin = true;
  fake.listWorkspaceConnections.mockResolvedValueOnce([every, own]);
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
  access.managed = [];
  fake.listConnections.mockClear();
  render(<LiveIntegrations />);
  expect(await screen.findByText("Only a project's admins see its connections")).toBeTruthy();
  expect(screen.queryByText(/No connections yet/)).toBeNull();
  // And the API is not asked for what it would refuse.
  expect(fake.listConnections).not.toHaveBeenCalled();
});

test("a failure that is not a refusal does not claim the viewer lacks access", async () => {
  fake.listConnections.mockImplementation(async () => {
    throw new Error("network down");
  });
  render(<LiveIntegrations />);
  expect(await screen.findByText(/No connections yet/)).toBeTruthy();
  expect(screen.queryByText("Only a project's admins see its connections")).toBeNull();
});

test("an owner or admin connects and manages the workspace's connections with no project at all", async () => {
  access.admin = true;
  access.projects = [];
  const global = { ...connection("c7", "Acme GitHub", {}), project_id: null, all_projects: true, shared_with: [] };
  fake.listWorkspaceConnections.mockResolvedValueOnce([global]);
  render(<LiveIntegrations />);
  expect(await screen.findByText("Acme GitHub")).toBeTruthy();
  expect(screen.getByText("All projects")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Add connection" })).toBeTruthy();
  // No project: nothing to open and nothing to sync yet.
  expect(screen.queryByRole("link", { name: /Open Acme GitHub/ })).toBeNull();
  expect(screen.queryByRole("button", { name: "Add a sync to Acme GitHub" })).toBeNull();
});

test("a project's admin adds connections on the project's Integrations tab, not on the global page", async () => {
  access.projects = ["billing"];
  render(<LiveIntegrations />);
  expect(await screen.findByText(/Add one to a project on its Integrations tab/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Add connection" })).toBeNull();
});

test("connecting on the global page names no project, before or after", async () => {
  access.admin = true;
  fake.listIntegrationProviders.mockResolvedValueOnce(sampleProviders.filter((p) => p.id === "bitbucket") as never);
  render(<LiveIntegrations />);
  fireEvent.click(await screen.findByRole("button", { name: "Add connection" }));
  fireEvent.click(screen.getAllByRole("button", { name: /Bitbucket/ }).at(-1)!);
  expect(screen.queryByRole("combobox", { name: "Project" })).toBeNull();
  fireEvent.change(screen.getByLabelText(/token/i), { target: { value: "token" } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect Bitbucket/ }));
  expect(await screen.findByText("Company Bitbucket")).toBeTruthy();
  expect(fake.createConnection).toHaveBeenCalledWith(null, expect.objectContaining({ name: "Bitbucket" }));
  // Connecting ends here: no form for a sync opens by itself, so none asks for a project.
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});

test("a sync to a workspace connection asks which project it is for", async () => {
  access.admin = true;
  const global = { ...connection("c7", "Acme GitHub", {}), project_id: null, all_projects: false, shared_with: ["p2"] };
  const every = { ...global, id: "c8", name: "Acme GitLab", all_projects: true };
  fake.listWorkspaceConnections.mockResolvedValueOnce([global, every]);
  render(<LiveIntegrations />);
  // Limited to one project, it reads that project's name and offers no other.
  expect(await screen.findByText("billing")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Add a sync to Acme GitHub" }));
  expect(await screen.findByRole("combobox", { name: "Environment" })).toBeTruthy();
  expect(screen.queryByRole("combobox", { name: "Project" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  fireEvent.click(screen.getByRole("button", { name: "Add a sync to Acme GitLab" }));
  expect((await screen.findByRole("combobox", { name: "Project" })).textContent).toContain("acme-api");
});

test("a workspace connection is removed here, after a confirmation", async () => {
  access.admin = true;
  const global = { ...connection("c7", "Acme GitHub", {}), project_id: null, all_projects: true, shared_with: [] };
  fake.listWorkspaceConnections.mockResolvedValueOnce([global]);
  render(<LiveIntegrations />);
  await screen.findByText("Acme GitHub");
  const more = screen.getByRole("button", { name: /actions.*Acme GitHub|Acme GitHub.*actions/i });
  fireEvent.pointerDown(more, { button: 0, ctrlKey: false });
  fireEvent.click(await screen.findByRole("menuitem", { name: "Remove" }));
  expect(await screen.findByText(/Its 2 syncs stop too/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(fake.deleteConnection).toHaveBeenCalledWith("c7"));
  await waitFor(() => expect(screen.queryByText("Acme GitHub")).toBeNull());
});
