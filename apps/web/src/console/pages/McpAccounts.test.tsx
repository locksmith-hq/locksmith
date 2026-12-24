// A server whose users sign in with OAuth: connecting one, and the viewer's own accounts there. The popup is a fake
// window, and the API's answers about a sign-in are what `flow` says.
import type { McpAccountList, McpServer, OAuthFlow } from "@locksmith/control-plane-client";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { sampleState } from "./mcp-servers-data";
import { McpServers } from "./mcp-servers";

const notion = sampleState().servers.find((s) => s.auth === "oauth")!;
const db = vi.hoisted(() => ({
  server: null as McpServer | null,
  accounts: null as McpAccountList | null,
  flow: null as Partial<OAuthFlow> | null,
}));
const started = { id: "oaf_1", start_url: "https://gw.example/oauth/start?state=s", binding: "b", expires_at: "" };
const fake = vi.hoisted(() => ({
  listMcpCatalog: vi.fn(),
  listMcpServers: vi.fn(),
  listMcpRegistry: vi.fn(async () => ({ items: [], next_cursor: null, mirrored_at: null })),
  getMcpServer: vi.fn(),
  createMcpServer: vi.fn(),
  updateMcpServer: vi.fn(),
  listMcpServerTools: vi.fn(async () => []),
  listMcpRules: vi.fn(async () => []),
  startMcpSignIn: vi.fn(),
  startMcpAccountSignIn: vi.fn(),
  listMcpAccounts: vi.fn(),
  updateMcpAccount: vi.fn(),
  deleteMcpAccount: vi.fn(),
  setMcpAgentAccount: vi.fn(),
  sealConnectionToken: vi.fn(async () => "sealed-ref"),
  oauthSignIn: vi.fn(),
}));
vi.mock("../live", async (original) => ({
  ...(await original<typeof import("../live")>()),
  isLive: () => true,
  send: (f: (r: typeof fake) => Promise<unknown>) => f(fake),
}));

const user = userEvent.setup();
const say = vi.fn();
const popup = { closed: false, close: vi.fn(), postMessage: vi.fn(), location: { href: "" } };

/** The popup's last page says the sign-in is over; how it went is the API's to say. */
const popupEnds = async (flow: Partial<OAuthFlow>) => {
  await waitFor(() => expect(popup.location.href).toBe(started.start_url));
  db.flow = flow;
  const e = new MessageEvent("message", { origin: "https://gw.example", data: { type: "locksmith-oauth" } });
  Object.defineProperty(e, "source", { value: popup });
  window.dispatchEvent(e);
};

beforeEach(() => {
  vi.clearAllMocks();
  popup.location.href = "";
  vi.stubGlobal("open", () => popup);
  db.server = { ...notion };
  db.accounts = structuredClone(sampleState().accounts[notion.id]!);
  db.flow = { status: "pending" };
  fake.listMcpCatalog.mockResolvedValue([]);
  fake.listMcpServers.mockResolvedValue([]);
  fake.getMcpServer.mockImplementation(async () => db.server);
  fake.createMcpServer.mockImplementation(async () => db.server);
  fake.updateMcpServer.mockImplementation(async () => db.server);
  fake.listMcpAccounts.mockImplementation(async () => structuredClone(db.accounts));
  fake.startMcpSignIn.mockResolvedValue(started);
  fake.startMcpAccountSignIn.mockResolvedValue(started);
  fake.oauthSignIn.mockImplementation(async () => ({ id: "oaf_1", provider: "mcp", ...db.flow }));
  fake.updateMcpAccount.mockResolvedValue({});
  fake.deleteMcpAccount.mockResolvedValue(undefined);
  fake.setMcpAgentAccount.mockResolvedValue(undefined);
});

const CHOOSE = "https://github.example/apps/locksmith/installations/new";
const URL_ = "https://mcp.example.com/mcp";
async function customServer() {
  render(<McpServers say={say} />);
  await user.click(await screen.findByRole("button", { name: /Add server/ }));
  await user.click(await screen.findByRole("button", { name: /Custom server/ }));
  const form = await screen.findByRole("form", { name: "Add a custom server" });
  await user.type(within(form).getByLabelText("Name"), "Docs");
  await user.type(within(form).getByLabelText("Address"), URL_);
  await user.click(within(form).getByRole("button", { name: "Next" }));
  return form;
}

test("a server is connected with the admin's own sign-in, and not before it", async () => {
  const form = await customServer();
  await user.click(within(form).getByRole("button", { name: "Next" }));
  expect(within(form).getByText("Sign in first.")).toBeTruthy();

  await user.click(within(form).getByRole("button", { name: "Sign in with Docs" }));
  expect(fake.startMcpSignIn).toHaveBeenCalledWith({ url: URL_ });
  await popupEnds({ status: "done" });
  expect(await within(form).findByText("Signed in to Docs")).toBeTruthy();
  await user.click(within(form).getByRole("button", { name: "Next" }));
  await user.click(within(form).getByRole("button", { name: "Add server" }));
  await waitFor(() =>
    expect(fake.createMcpServer).toHaveBeenCalledWith(
      expect.objectContaining({ url: URL_, credential: { auth: "oauth", flow_id: "oaf_1" } }),
    ),
  );
});

test("a server that offers no OAuth says so", async () => {
  const form = await customServer();
  await user.click(within(form).getByRole("button", { name: "Sign in with Docs" }));
  await popupEnds({ status: "failed", reason: "no_oauth" });
  expect(await within(form).findByRole("alert")).toHaveTextContent("This server does not offer OAuth.");
});

test("a vendor that registers no client asks the admin for one, and its secret leaves the browser sealed", async () => {
  const form = await customServer();
  await user.click(within(form).getByRole("button", { name: "Sign in with Docs" }));
  await popupEnds({ status: "failed", reason: "needs_client" });
  expect(await within(form).findByText("https://gw.example/oauth/callback")).toBeTruthy();
  const again = within(form).getByRole("button", { name: "Sign in with Docs" });
  expect(again).toBeDisabled();
  await user.type(within(form).getByLabelText("Client ID"), "client-1");
  await user.type(within(form).getByLabelText("Client secret"), "canary-secret");
  await user.click(again);
  await waitFor(() =>
    expect(fake.startMcpSignIn).toHaveBeenLastCalledWith({
      url: URL_,
      client: { client_id: "client-1", secret_ref: "sealed-ref" },
    }),
  );
  expect(fake.sealConnectionToken).toHaveBeenCalledWith(null, "canary-secret");
  expect(JSON.stringify(fake.startMcpSignIn.mock.calls)).not.toContain("canary-secret");
});

test("with Locksmith's own app nothing is typed, and the admin is led to choose repositories", async () => {
  const form = await customServer();
  expect(within(form).queryByLabelText("Client ID")).toBeNull();
  await user.click(within(form).getByRole("button", { name: "Sign in with Docs" }));
  expect(fake.startMcpSignIn).toHaveBeenCalledWith({ url: URL_ });
  await popupEnds({ status: "done", install_url: CHOOSE });
  expect(await within(form).findByRole("link", { name: "Choose repositories" })).toHaveAttribute("href", CHOOSE);
});

test("an admin may use an app of their own, and go back to Locksmith's", async () => {
  vi.stubEnv("VITE_GATEWAY_URL", "https://gw.example");
  const form = await customServer();
  await user.click(within(form).getByRole("button", { name: "Use your own app" }));
  expect(within(form).getByText("https://gw.example/oauth/callback")).toBeTruthy();
  await user.type(within(form).getByLabelText("Client ID"), "client-1");
  await user.click(within(form).getByRole("button", { name: "Use Locksmith's app" }));
  expect(within(form).queryByLabelText("Client ID")).toBeNull();
  await user.click(within(form).getByRole("button", { name: "Use your own app" }));
  await user.click(within(form).getByRole("button", { name: "Sign in with Docs" }));
  await waitFor(() =>
    expect(fake.startMcpSignIn).toHaveBeenLastCalledWith({ url: URL_, client: { client_id: "client-1" } }),
  );
  vi.unstubAllEnvs();
});

const accounts = async () => {
  render(<McpServers sub={`${notion.id}/accounts`} say={say} />);
  return screen.findByRole("table", { name: "Your accounts" });
};
const menu = async (name: string, item: string) => {
  await user.click(screen.getByRole("button", { name: new RegExp(`Actions for ${name}`) }));
  await user.click(await screen.findByRole("menuitem", { name: item }));
};

test("a user adds another account, with a name", async () => {
  await accounts();
  await user.click(screen.getByRole("button", { name: "Add account" }));
  const dialog = await screen.findByRole("dialog", { name: "Add a Notion account" });
  await user.type(within(dialog).getByLabelText("Name"), "Side project");
  await user.click(within(dialog).getByRole("button", { name: "Sign in with Notion" }));
  expect(fake.startMcpAccountSignIn).toHaveBeenCalledWith(notion.id, { name: "Side project" });
  db.accounts!.items.push({ ...db.accounts!.items[1]!, id: "acc-3", name: "Side project", status: "connected" });
  await popupEnds({ status: "done", account_id: "acc-3" });
  expect(await screen.findByRole("cell", { name: "Side project" })).toBeTruthy();
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("an account signed in to with Locksmith's app ends with choosing repositories, which can be changed later", async () => {
  db.accounts!.items[0]!.install_url = CHOOSE;
  await accounts();
  await user.click(screen.getByRole("button", { name: "Add account" }));
  await user.click(await screen.findByRole("button", { name: "Sign in with Notion" }));
  await popupEnds({ status: "done", account_id: "acc-3", install_url: CHOOSE });
  const dialog = await screen.findByRole("dialog", { name: "Signed in to Notion" });
  expect(within(dialog).getByRole("link", { name: "Choose repositories" })).toHaveAttribute("href", CHOOSE);
  await user.click(within(dialog).getByRole("button", { name: "Done" }));
  const open = vi.fn();
  vi.stubGlobal("open", open);
  await menu("Work", "Choose repositories");
  expect(open).toHaveBeenCalledWith(CHOOSE, "_blank", "noopener,noreferrer");
});

test("an account whose sign-in ended is signed in to again; a vendor's missing client is an admin's to set", async () => {
  const table = await accounts();
  const row = within(table).getByRole("row", { name: /Personal/ });
  expect(within(row).getByText("Sign-in needed")).toBeTruthy();
  await user.click(within(row).getByRole("button", { name: "Sign in again" }));
  const dialog = await screen.findByRole("dialog", { name: "Sign in again to Personal" });
  await user.click(within(dialog).getByRole("button", { name: "Sign in with Notion" }));
  expect(fake.startMcpAccountSignIn).toHaveBeenCalledWith(notion.id, { account_id: "acc-personal" });
  await popupEnds({ status: "failed", reason: "needs_client" });
  expect(await within(dialog).findByRole("alert")).toHaveTextContent("An admin can set it in the server's settings.");
  expect(within(dialog).queryByLabelText("Client ID")).toBeNull();
});

test("a user renames an account, makes one the default and disconnects one", async () => {
  await accounts();
  await menu("Personal", "Make default");
  expect(fake.updateMcpAccount).toHaveBeenCalledWith(notion.id, "acc-personal", { is_default: true });
  await menu("Work", "Rename");
  const form = await screen.findByRole("form", { name: "Rename account" });
  await user.clear(within(form).getByLabelText("Name"));
  expect(within(form).getByRole("button", { name: "Save" })).toBeDisabled();
  await user.type(within(form).getByLabelText("Name"), "Company");
  await user.click(within(form).getByRole("button", { name: "Save" }));
  expect(fake.updateMcpAccount).toHaveBeenLastCalledWith(notion.id, "acc-work", { name: "Company" });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await menu("Personal", "Disconnect");
  const asked = await screen.findByRole("alertdialog", { name: "Disconnect Personal?" });
  await user.click(within(asked).getByRole("button", { name: "Disconnect" }));
  await waitFor(() => expect(fake.deleteMcpAccount).toHaveBeenCalledWith(notion.id, "acc-personal"));
});

test("each agent uses the default account, or the one picked for it", async () => {
  await accounts();
  const agents = screen.getByRole("table", { name: "Your agents" });
  expect(within(agents).getByRole("combobox", { name: "Account for claude-laptop" })).toHaveTextContent(
    "Default (Work)",
  );
  await user.click(within(agents).getByRole("combobox", { name: "Account for cursor" }));
  await user.click(await screen.findByRole("option", { name: "Default (Work)" }));
  expect(fake.setMcpAgentAccount).toHaveBeenCalledWith(notion.id, "cursor", null);
});

test("a user with no account is told on the server's page and asked to sign in", async () => {
  db.server = { ...notion, my_sign_in: "not_connected" };
  db.accounts = { items: [], agents: [] };
  const { unmount } = render(<McpServers sub={`${notion.id}/tools`} say={say} />);
  expect(await screen.findByText(/Your agents use Notion with your account/)).toBeTruthy();
  unmount();
  render(<McpServers sub={`${notion.id}/accounts`} say={say} />);
  expect(await screen.findByText(/No account yet/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Add account" })).toBeTruthy();
});

test("a user no rule covers is told to ask an admin and offered no sign-in", async () => {
  db.server = { ...notion, my_sign_in: "no_access" };
  db.accounts!.items[0]!.status = "needs_sign_in";
  const { unmount } = render(<McpServers sub={`${notion.id}/tools`} say={say} />);
  expect(await screen.findByText(/No access rule lets your agents use Notion/)).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Sign in" })).toBeNull();
  unmount();
  render(<McpServers sub={`${notion.id}/accounts`} say={say} />);
  expect(await screen.findByRole("table", { name: "Your accounts" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Add account" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Sign in again" })).toBeNull();
});

test("the list says when agents last used a server, and asks for a sign-in only where one is missing", async () => {
  fake.listMcpServers.mockImplementation(async () => [db.server]);
  db.server = { ...notion, my_sign_in: "connected", last_used_at: null };
  const { unmount } = render(<McpServers say={say} />);
  const table = await screen.findByRole("table");
  expect(within(table).getByRole("columnheader", { name: "Last used" })).toBeTruthy();
  expect(within(table).getByText("never")).toBeTruthy();
  expect(within(table).queryByRole("link", { name: /Sign in/ })).toBeNull();
  unmount();
  db.server = { ...notion, my_sign_in: "needs_sign_in", last_used_at: "2026-12-10T12:00:00Z" };
  render(<McpServers say={say} />);
  const link = await screen.findByRole("link", { name: "Sign in again" });
  expect(link.getAttribute("href")).toContain(`${notion.id}/accounts`);
  expect(screen.queryByText("never")).toBeNull();
});
