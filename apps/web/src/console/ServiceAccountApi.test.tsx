// A service account's API access and keys: what is refused, what is sent, and what the lists show.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { ApiKeyView, ServiceAccountAccessView } from "./live";

const { api, state } = vi.hoisted(() => ({
  api: {
    serviceAccountAccess: vi.fn(),
    setServiceAccountAccess: vi.fn(),
    serviceAccountKeys: vi.fn(),
    createServiceAccountKey: vi.fn(),
    replaceApiKey: vi.fn(),
    revokeApiKey: vi.fn(),
  },
  state: { live: true },
}));
vi.mock("./live", async (original) => ({
  ...(await original<object>()),
  ...api,
  isLive: () => state.live,
  projectIdOf: (name: string) => `prj_${name}`,
  projectNameOf: (id: string) => (id === "prj_hidden" ? undefined : id.replace("prj_", "")),
}));
vi.mock("./stepUp", () => ({ withFreshCode: (change: () => Promise<unknown>) => change() }));
const { ServiceAccountAccess, ServiceAccountKeys } = await import("./ServiceAccountApi");

const account = { id: "svc_1", name: "deploy" };
const key = (id: string, more: Partial<ApiKeyView> = {}): ApiKeyView => ({
  id,
  service_account_id: "svc_1",
  name: "ci",
  prefix: "lssk_",
  last4: "x7Qa",
  access: { secrets: "change" },
  all_projects: true,
  project_ids: [],
  allowed_cidrs: [],
  state: "active",
  created_at: "2026-12-01T10:00:00Z",
  expires_at: "2027-12-01T10:00:00Z",
  ...more,
});
const nothing: ServiceAccountAccessView = {
  access: {},
  all_projects: false,
  project_ids: [],
  production: false,
  manage_agents: false,
};
const user = userEvent.setup({ pointerEventsCheck: 0 });
const say = vi.fn();
const press = async (name: string) => user.click(await screen.findByRole("button", { name }));
const level = async (area: string, name: string) =>
  user.click(within(await screen.findByRole("radiogroup", { name: area })).getByRole("radio", { name }));

beforeEach(() => {
  vi.clearAllMocks();
  state.live = true;
  api.serviceAccountAccess.mockResolvedValue(nothing);
  api.setServiceAccountAccess.mockImplementation((_id: string, next: ServiceAccountAccessView) =>
    Promise.resolve(next),
  );
  api.serviceAccountKeys.mockResolvedValue({ items: [key("key_1")], next: null });
  api.createServiceAccountKey.mockResolvedValue({ api_key: key("key_2"), key: "lssk_made_once" });
  api.replaceApiKey.mockResolvedValue({ api_key: key("key_2"), key: "lssk_new_once" });
  api.revokeApiKey.mockResolvedValue(undefined);
});

test("a new account has no access, and is given some, production only when it is ticked", async () => {
  render(<ServiceAccountAccess account={account} say={say} />);
  expect(await screen.findByText("No API access.")).toBeVisible();
  await press("Change access");
  await press("Next");
  await level("Secrets", "Change only");
  await level("Audit log", "View");
  await press("Save access");
  await waitFor(() =>
    expect(api.setServiceAccountAccess).toHaveBeenLastCalledWith("svc_1", {
      access: { secrets: "change_only", audit_log: "view" },
      all_projects: true,
      project_ids: [],
      production: false,
      manage_agents: false,
    }),
  );
  expect(await screen.findByText("Secrets: change only, Audit log: view")).toBeVisible();
  expect(screen.getByText("All projects, without changes in production")).toBeVisible();
  expect(say).toHaveBeenCalledWith("The access of deploy is changed");

  await press("Change access");
  await user.click(await screen.findByRole("checkbox", { name: "Change production and restricted secrets" }));
  await press("Save access");
  expect(await screen.findByText("All projects, production included")).toBeVisible();
});

test("managing agents is offered with change on agents in every project, and goes away without it", async () => {
  render(<ServiceAccountAccess account={account} say={say} />);
  const box = () => screen.queryByRole("checkbox", { name: "Manage agents and give access" });
  await press("Change access");
  await press("Next");
  expect(box()).toBeNull();
  await level("Agent access", "Change");
  await user.click(box()!);
  await level("Agent access", "View");
  expect(box()).toBeNull();
  await press("Save access");
  await waitFor(() => expect(api.setServiceAccountAccess).toHaveBeenCalledTimes(1));
  expect(api.setServiceAccountAccess.mock.lastCall![1].manage_agents).toBe(false);

  await press("Change access");
  await press("Next");
  await level("Agent access", "Change");
  await user.click(box()!);
  await press("Save access");
  expect(await screen.findByText(/Manages agents and gives access/)).toBeVisible();
  expect(api.setServiceAccountAccess.mock.lastCall![1].manage_agents).toBe(true);
});

test("chosen projects need one, keep the ones this admin cannot see, and lose the workspace's areas", async () => {
  api.serviceAccountAccess.mockResolvedValue({
    access: { secrets: "view", users: "view" },
    all_projects: true,
    project_ids: [],
    production: false,
    manage_agents: false,
  });
  const { unmount } = render(<ServiceAccountAccess account={account} say={say} />);
  await press("Change access");
  await user.click(await screen.findByRole("radio", { name: "Chosen projects" }));
  await press("Save access");
  expect(await screen.findByText("Choose at least one project.")).toBeVisible();
  expect(api.setServiceAccountAccess).not.toHaveBeenCalled();
  unmount();

  api.serviceAccountAccess.mockResolvedValue({
    access: { secrets: "view", users: "view" },
    all_projects: false,
    project_ids: ["prj_hidden"],
    production: false,
    manage_agents: false,
  });
  render(<ServiceAccountAccess account={account} say={say} />);
  expect(await screen.findByText(/A project you cannot open/)).toBeVisible();
  await press("Change access");
  await press("Save access");
  await waitFor(() =>
    expect(api.setServiceAccountAccess).toHaveBeenCalledWith("svc_1", {
      access: { secrets: "view" },
      all_projects: false,
      project_ids: ["prj_hidden"],
      production: false,
      manage_agents: false,
    }),
  );
});

test("a failed read or save says why, and can be tried again", async () => {
  api.serviceAccountAccess.mockRejectedValueOnce(new Error("The API is not answering"));
  render(<ServiceAccountAccess account={account} say={say} />);
  expect(await screen.findByText("The API is not answering")).toBeVisible();
  await press("Try again");
  await press("Change access");
  api.setServiceAccountAccess.mockRejectedValueOnce(new Error("Not from the command line"));
  await press("Save access");
  expect(await screen.findByText("Not from the command line")).toBeVisible();
});

test("a key needs a name, lasts a year unless told otherwise, and is shown once", async () => {
  render(<ServiceAccountKeys account={account} say={say} />);
  const row = (await screen.findByText("ci")).closest("tr")!;
  expect(row).toHaveTextContent("Any address");
  await press("New API key");
  await press("Create key");
  expect(await screen.findByText("Give the key a name.")).toBeVisible();
  await user.type(screen.getByLabelText(/^Name/), " pipeline ");
  api.createServiceAccountKey.mockRejectedValueOnce(new Error("This service account has 10 API keys"));
  await press("Create key");
  expect(await screen.findByText("This service account has 10 API keys")).toBeVisible();
  await press("Create key");
  expect(await screen.findByLabelText("API key for pipeline")).toHaveValue("lssk_made_once");
  expect(api.createServiceAccountKey).toHaveBeenLastCalledWith("svc_1", {
    name: "pipeline",
    allowed_cidrs: [],
    expires_in_days: 365,
    reads_production: false,
  });
  await press("I have copied it");
  expect(screen.queryByLabelText("API key for pipeline")).toBeNull();
  expect(api.serviceAccountKeys).toHaveBeenCalledTimes(2);
});

test("a key reads production secrets only when that is ticked, and the list says which one does", async () => {
  api.serviceAccountKeys.mockResolvedValue({
    items: [key("key_1"), key("key_2", { name: "prod", reads_production: true })],
    next: null,
  });
  render(<ServiceAccountKeys account={account} say={say} />);
  expect((await screen.findByText("ci")).closest("tr")!).toHaveTextContent("No access");
  expect(screen.getByText("prod").closest("tr")!).toHaveTextContent("Can read");
  await press("New API key");
  await user.type(screen.getByLabelText(/^Name/), "server");
  await user.click(screen.getByRole("checkbox", { name: "Read production secrets" }));
  await press("Create key");
  await waitFor(() =>
    expect(api.createServiceAccountKey).toHaveBeenCalledWith(
      "svc_1",
      expect.objectContaining({ name: "server", reads_production: true }),
    ),
  );
});

test("a key is replaced and revoked, and older ones are a page away", async () => {
  api.serviceAccountKeys.mockResolvedValueOnce({ items: [key("key_1")], next: "more" });
  api.serviceAccountKeys.mockResolvedValueOnce({ items: [key("key_0", { name: "old" })], next: null });
  render(<ServiceAccountKeys account={account} say={say} />);
  await press("Show more");
  expect(await screen.findByText("old")).toBeVisible();
  expect(api.serviceAccountKeys).toHaveBeenLastCalledWith("svc_1", "more");
  await press("Actions for ci");
  await user.click(await screen.findByRole("menuitem", { name: "Revoke" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Revoke key" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("ci is revoked"));
  expect(api.revokeApiKey).toHaveBeenCalledWith("key_1");
  await press("Actions for old");
  await user.click(await screen.findByRole("menuitem", { name: "Replace" }));
  await press("Replace key");
  expect(await screen.findByLabelText("API key for old")).toHaveValue("lssk_new_once");
  expect(api.replaceApiKey).toHaveBeenCalledWith("key_0", 24, 365);
});

test("an account whose projects were all deleted is not widened to every project", async () => {
  api.serviceAccountAccess.mockResolvedValue({ ...nothing, access: { secrets: "change" } });
  render(<ServiceAccountAccess account={account} say={say} />);
  await press("Change access");
  expect(await screen.findByRole("radio", { name: "Chosen projects" })).toBeChecked();
  await press("Save access");
  expect(await screen.findByText("Choose at least one project.")).toBeVisible();
  expect(api.setServiceAccountAccess).not.toHaveBeenCalled();
});

test("without an API the sections show sample data and make nothing real", async () => {
  state.live = false;
  const show = (id: string) => (
    <>
      <ServiceAccountAccess key={`a${id}`} account={{ id, name: "deploy" }} say={say} />
      <ServiceAccountKeys key={`k${id}`} account={{ id, name: "deploy" }} say={say} />
    </>
  );
  const { rerender } = render(show("svc_shop"));
  expect(screen.getByText("Projects: view, Secrets: change")).toBeVisible();
  expect(screen.getByText("Release server")).toBeVisible();
  rerender(show("svc_new"));
  expect(screen.getByText("No API access.")).toBeVisible();
  expect(screen.getByText("No API keys.")).toBeVisible();
  expect(api.serviceAccountKeys).not.toHaveBeenCalled();
});
