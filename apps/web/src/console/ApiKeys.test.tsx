// API keys: a user's own (make, copy once, replace, revoke) and the workspace's (everyone's keys and the rules).
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { ApiKeyRules, ApiKeyView } from "./live";

const { api, state } = vi.hoisted(() => ({
  api: {
    apiKeys: vi.fn(),
    apiKeyRules: vi.fn(),
    createApiKey: vi.fn(),
    replaceApiKey: vi.fn(),
    revokeApiKey: vi.fn(),
    setApiKeyRules: vi.fn(),
  },
  state: { live: true },
}));
vi.mock("./live", async (original) => ({
  ...(await original<object>()),
  ...api,
  isLive: () => state.live,
  emailOfUser: (id: string) => (id === "usr_1" ? "alice@example.com" : undefined),
  projectIdOf: (name: string) => `prj_${name}`,
  projectNameOf: (id: string) => (id === "prj_shop" ? "shop" : undefined),
}));
vi.mock("./stepUp", () => ({ withFreshCode: (change: () => Promise<unknown>) => change() }));
const { MyApiKeys, WorkspaceApiKeys } = await import("./ApiKeys");

const RULES: ApiKeyRules = {
  enabled: true,
  max_days: 180,
  max_days_presets: [30, 60, 90, 180, 365],
  max_per_user: 10,
  outlasting: [],
};
const key = (id: string, more: Partial<ApiKeyView> = {}): ApiKeyView => ({
  id,
  user_id: "usr_1",
  name: "backup",
  prefix: "lsuk_",
  last4: "x7Qa",
  access: { secrets: "change_only" },
  all_projects: true,
  project_ids: [],
  allowed_cidrs: [],
  state: "active",
  created_at: "2026-12-01T10:00:00Z",
  expires_at: "2027-03-01T10:00:00Z",
  ...more,
});
const user = userEvent.setup({ pointerEventsCheck: 0 });
const say = vi.fn();
const act = async (name: string, action: string) => {
  await user.click(await screen.findByRole("button", { name: `Actions for ${name}` }));
  await user.click(await screen.findByRole("menuitem", { name: action }));
};
const press = async (name: string) => user.click(await screen.findByRole("button", { name }));
const confirm = async (name: string) =>
  user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name }));

beforeEach(() => {
  vi.clearAllMocks();
  state.live = true;
  api.apiKeys.mockResolvedValue({ items: [key("key_1")], next: null });
  api.apiKeyRules.mockResolvedValue(RULES);
  api.createApiKey.mockResolvedValue({ api_key: key("key_2"), key: "lsuk_made_once" });
  api.replaceApiKey.mockResolvedValue({ api_key: key("key_2"), key: "lsuk_new_once" });
  api.revokeApiKey.mockResolvedValue(undefined);
});

test("each key says what it may do, where, and whether it works", async () => {
  api.apiKeys.mockResolvedValue({
    items: [
      key("key_1", {
        last_used_ip: "203.0.113.7",
        last_used_at: "2026-12-24T10:00:00Z",
        allowed_cidrs: ["10.0.0.0/8"],
      }),
      key("key_2", { name: "part", all_projects: false, project_ids: ["prj_shop", "prj_x"], replaced_by: "key_1" }),
      key("key_3", { name: "gone", state: "revoked", access: {}, all_projects: false }),
      key("key_4", { name: "late", state: "expired" }),
    ],
    next: null,
  });
  render(<MyApiKeys say={say} />);
  const row = async (name: string) => (await screen.findByText(name)).closest("tr")!;
  expect(await row("backup")).toHaveTextContent("Secrets: change onlyAll projects, from 10.0.0.0/8");
  expect(await row("backup")).toHaveTextContent("203.0.113.7");
  expect(await row("backup")).toHaveTextContent("Active");
  expect(await row("part")).toHaveTextContent("shop, A project you cannot open");
  expect(await row("part")).toHaveTextContent("Replaced");
  expect(await row("gone")).toHaveTextContent("No accessNo project left");
  expect(await row("late")).toHaveTextContent("Expired");
  // Nothing can be done to a key that ended.
  expect(within(await row("gone")).queryByRole("button")).toBeNull();
  expect(api.apiKeys).toHaveBeenCalledWith(false, null);
});

test("a new key is made from the three steps and shown once", async () => {
  render(<MyApiKeys say={say} />);
  await press("New API key");
  await press("Next");
  expect(await screen.findByText("Give the key a name.")).toBeVisible();
  // No longer than the workspace allows.
  await user.click(screen.getByRole("button", { name: /^Expiration date/ }));
  expect(screen.queryByRole("button", { name: "1 year" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "30 days" }));
  await user.type(screen.getByLabelText(/^Name/), "  nightly  ");
  await press("Next");
  await user.click(await screen.findByRole("radio", { name: "Chosen projects" }));
  await press("Next");
  expect(await screen.findByText("Choose at least one project.")).toBeVisible();
  const boxes = within(screen.getByRole("group", { name: "Projects" })).getAllByRole("checkbox");
  await user.click(boxes[0]!);
  await press("Next");
  // Areas of the whole workspace are not offered to a key for chosen projects.
  const secrets = within(await screen.findByRole("radiogroup", { name: "Secrets" }));
  expect(secrets.getAllByRole("radio").map((r) => r.getAttribute("aria-label"))).toEqual([
    "None",
    "View",
    "Change",
    "Change only",
  ]);
  expect(screen.queryByRole("radiogroup", { name: "Agent access" })).toBeNull();
  await user.click(secrets.getByRole("radio", { name: "Change only" }));
  expect(screen.getByText("Save new values, see nothing")).toBeVisible();
  await press("Create key");
  expect(await screen.findByLabelText("API key for nightly")).toHaveValue("lsuk_made_once");
  const input = api.createApiKey.mock.calls[0]![0];
  expect(input).toMatchObject({
    name: "nightly",
    access: { projects: "view", secrets: "change_only" },
    all_projects: false,
    allowed_cidrs: [],
    expires_in_days: 30,
  });
  expect(input.project_ids).toHaveLength(1);
  // The command names the setting, never the key.
  expect(document.body.textContent).toContain("$LOCKSMITH_API_KEY");
  expect(document.body.textContent).not.toContain("lsuk_made_once");
  await user.keyboard("{Escape}");
  expect(screen.getByLabelText("API key for nightly")).toBeInTheDocument();
  await press("I have copied it");
  expect(screen.queryByLabelText("API key for nightly")).toBeNull();
  expect(api.apiKeys).toHaveBeenCalledTimes(2);
});

test("a refused key keeps the form open with the reason", async () => {
  api.createApiKey.mockRejectedValue(new Error("You have 10 API keys in this workspace."));
  render(<MyApiKeys say={say} />);
  await press("New API key");
  await user.type(screen.getByLabelText(/^Name/), "x");
  await press("Next");
  await press("Next");
  await press("Create key");
  expect(await screen.findByText("You have 10 API keys in this workspace.")).toBeVisible();
});

test("replacing a key keeps the old one for as long as chosen", async () => {
  render(<MyApiKeys say={say} />);
  api.replaceApiKey.mockRejectedValueOnce(new Error("This key has ended."));
  await act("backup", "Replace");
  await user.click(await screen.findByRole("radio", { name: "7 days" }));
  await user.click(screen.getByRole("button", { name: /^Expiration date/ }));
  // Any day up to the longest the workspace allows, not only the usual lengths.
  const tomorrow = new Date();
  tomorrow.setDate(tomorrow.getDate() + 1);
  await user.click(await screen.findByRole("button", { name: "30 days" }));
  expect(api.replaceApiKey).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: /^Expiration date/ }));
  await user.click(await screen.findByRole("button", { name: "Go to the Previous Month" }));
  await user.click(document.querySelector(`[data-day="${tomorrow.toLocaleDateString()}"]`)!);
  await press("Replace key");
  expect(await screen.findByText("This key has ended.")).toBeVisible();
  await press("Replace key");
  expect(await screen.findByLabelText("API key for backup")).toHaveValue("lsuk_new_once");
  expect(api.replaceApiKey).toHaveBeenLastCalledWith("key_1", 168, 1);
  await press("I have copied it");
  await waitFor(() => expect(api.apiKeys).toHaveBeenCalledTimes(2));
});

test("revoking asks first, and a refusal leaves the key working", async () => {
  render(<MyApiKeys say={say} />);
  api.revokeApiKey.mockRejectedValueOnce(new Error("no"));
  await act("backup", "Revoke");
  expect(api.revokeApiKey).not.toHaveBeenCalled();
  await confirm("Revoke key");
  await waitFor(() => expect(api.revokeApiKey).toHaveBeenCalledTimes(1));
  expect(screen.getByText("Active")).toBeInTheDocument();
  await act("backup", "Revoke");
  await confirm("Revoke key");
  expect(await screen.findByText("Revoked")).toBeInTheDocument();
  expect(say).toHaveBeenCalledWith("backup is revoked");
});

test("a workspace that turned keys off says so and makes none", async () => {
  api.apiKeyRules.mockResolvedValue({ ...RULES, enabled: false });
  render(<MyApiKeys say={say} />);
  expect(await screen.findByText(/turned off in this workspace/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "New API key" })).toBeNull();
  await user.click(await screen.findByRole("button", { name: "Actions for backup" }));
  expect(await screen.findByRole("menuitem", { name: "Revoke" })).toBeVisible();
  expect(screen.queryByRole("menuitem", { name: "Replace" })).toBeNull();
});

test("a list that does not load can be asked for again, and an older API has none", async () => {
  api.apiKeys.mockRejectedValueOnce(new Error("offline"));
  const { unmount } = render(<MyApiKeys say={say} />);
  expect(await screen.findByText("offline")).toBeVisible();
  await press("Try again");
  expect(await screen.findByText("backup")).toBeVisible();
  unmount();
  api.apiKeys.mockRejectedValue(Object.assign(new Error("no"), { status: 404 }));
  const mine = render(<MyApiKeys say={say} />);
  await waitFor(() => expect(mine.container).toBeEmptyDOMElement());
  render(<WorkspaceApiKeys say={say} />);
  expect(await screen.findByText("API keys are not on this server")).toBeVisible();
});

test("admins see whose key each is and can only revoke it", async () => {
  api.apiKeys.mockResolvedValueOnce({ items: [key("key_1")], next: "more" }).mockResolvedValueOnce({
    items: [
      key("key_2", { name: "second", user_id: "usr_9" }),
      key("key_3", { name: "pipeline", user_id: undefined, service_account_id: "svc_1", prefix: "lssk_" }),
    ],
    next: null,
  });
  render(<WorkspaceApiKeys say={say} />);
  expect(await screen.findByText("alice@example.com")).toBeVisible();
  expect(api.apiKeys).toHaveBeenCalledWith(true, null);
  await press("Show more");
  expect(await screen.findByText("Former user")).toBeVisible();
  expect(screen.getByText("A service account")).toBeVisible();
  expect(api.apiKeys).toHaveBeenLastCalledWith(true, "more");
  expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Actions for second" }));
  expect((await screen.findAllByRole("menuitem")).map((m) => m.textContent)).toEqual(["Revoke"]);
});

test("turning keys off asks first; the longest expiry is saved when picked", async () => {
  api.setApiKeyRules.mockImplementation((c: object) => Promise.resolve({ ...RULES, ...c }));
  render(<WorkspaceApiKeys say={say} />);
  const on = await screen.findByRole("switch", { name: "Let users have API keys" });
  await waitFor(() => expect(on).toBeChecked());
  await user.click(on);
  expect(api.setApiKeyRules).not.toHaveBeenCalled();
  await confirm("Turn off");
  await waitFor(() => expect(on).not.toBeChecked());
  expect(api.setApiKeyRules).toHaveBeenCalledWith({ enabled: false });
  await user.click(on);
  await waitFor(() => expect(say).toHaveBeenCalledWith("API keys are on"));
  await user.click(screen.getByRole("combobox", { name: "Longest expiry" }));
  await user.click(await screen.findByRole("option", { name: "30 days" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("New keys last at most 30 days"));
  api.setApiKeyRules.mockRejectedValue(new Error("no"));
  await user.click(on);
  await confirm("Turn off");
  await waitFor(() => expect(api.setApiKeyRules).toHaveBeenCalledTimes(4));
  expect(on).toBeChecked();
});

test("a shorter limit asks what to do with the keys that outlast it", async () => {
  api.apiKeyRules.mockResolvedValue({ ...RULES, outlasting: [{ max_days: 30, keys: 3 }] });
  api.setApiKeyRules.mockImplementation(({ max_days }) => Promise.resolve({ ...RULES, max_days }));
  render(<WorkspaceApiKeys say={say} />);
  const pick = async (name: string) => {
    await user.click(await screen.findByRole("combobox", { name: "Longest expiry" }));
    await user.click(await screen.findByRole("option", { name }));
  };
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Longest expiry" })).toBeEnabled());
  await pick("30 days");
  expect(await screen.findByText("3 keys last longer than that.")).toBeVisible();
  await press("Cancel");
  expect(api.setApiKeyRules).not.toHaveBeenCalled();
  await pick("30 days");
  await user.click(await screen.findByRole("radio", { name: "Shorten them" }));
  expect(screen.getByText(/no sooner than 7 days from now/)).toBeVisible();
  await press("Save");
  await waitFor(() => expect(say).toHaveBeenCalledWith("New keys last at most 30 days"));
  expect(api.setApiKeyRules).toHaveBeenCalledWith({ max_days: 30, shorten_existing: true });
  expect(api.apiKeys).toHaveBeenCalledTimes(2);
  // A longer limit changes no key, so nothing is asked.
  await pick("60 days");
  await waitFor(() => expect(api.setApiKeyRules).toHaveBeenLastCalledWith({ max_days: 60 }));
});

test("sample data makes a key that is plainly not real", async () => {
  state.live = false;
  render(<MyApiKeys say={say} />);
  await act("terraform", "Replace");
  await press("Replace key");
  expect(await screen.findByLabelText("API key for terraform")).toHaveValue("lsuk_sample_not_a_real_key");
  expect(api.replaceApiKey).not.toHaveBeenCalled();
});
