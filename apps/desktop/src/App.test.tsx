import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { emit } from "@tauri-apps/api/event";
import { clearMocks } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mockApp, tell } from "./app-mock";
import { App } from "./App";
import { api, type Session } from "./lib/bridge";
import { useRead } from "./lib/read";
import { show } from "./pages/findings/store";
import { PAGES } from "./shell/pages";

const OUT: Session = { signed_in: false, server: null, workspace: null };
const IN: Session = { signed_in: true, server: "https://locksmith.example.com", workspace: "org_a" };
const ACME = { id: "org_a", name: "Acme", role: "owner" };
const SIDE = { id: "org_b", name: "Side projects", role: "member" };

const PICTURE = "data:image/png;base64,iVBORw0KGgo=";

const workspaceMenu = () => screen.findByRole("button", { name: /^Switch workspace/ });
const userMenu = () => screen.findByRole("button", { name: /your account$/i });

let session: Session;
let orgs: { status: number; body: unknown };
let me: object;
let plan: string | null;
let billed: boolean;
let computer: string;
let agents: object[] | null;
/** The recorder on this computer. */
let recorder: object | null;
/** A command that answers with an error, by name. */
let refuse: Record<string, string>;
let calls: [string, unknown][];
/** The browser never answers a sign-in. */
let waits: boolean;
let managed: string | null;
/** The two-factor code the server waits for; null when it wants none. */
let wants: string | null;
/** Only this workspace wants the code; null: every one, and the list of them too. */
let wantedBy: string | null;
/** Why workspace `org_a` keeps this sign-in out, as the last part of the problem's type. */
let keepsOut: string | null;
let status: { proven: boolean; authenticator: boolean; can_send: boolean } & Record<string, unknown>;
let stop: (why: unknown) => void;

const KEY = {
  id: 1,
  page: 7,
  file: "~/shop/.env",
  lines: [1],
  rule: "npm-token",
  sure: true,
  modified: null,
  ignore: null,
  repository: null,
  change: { name: "NPM_TOKEN", edits: [] },
  removes: 1,
  open: 0,
  since: null,
  blocked: null,
  watched: "yes" as const,
};

beforeEach(() => {
  session = IN;
  orgs = { status: 200, body: { items: [ACME, SIDE] } };
  me = { display_name: "Dana Levi", email: "dana@acme.example", avatar: null };
  plan = null;
  billed = true;
  computer = "Dana's MacBook Pro";
  agents = null;
  recorder = null;
  refuse = {};
  waits = false;
  managed = null;
  wants = null;
  wantedBy = null;
  keepsOut = null;
  status = {
    proven: false,
    authenticator: false,
    can_send: true,
    email_hint: "d•••@acme.example",
    ask_every_sign_in: false,
  };
  calls = [];
  mockApp((command, args) => {
    calls.push([command, args]);
    if (command === "sign_in" && waits) return new Promise((_, no) => (stop = no));
    if (command === "cancel_sign_in") return undefined; // the test ends the sign-in with `stop`
    if (refuse[command]) throw { kind: "unavailable", message: refuse[command] };
    const a = args as Record<string, string>;
    if (command === "sign_in") session = { signed_in: true, server: a.server!, workspace: null };
    if (command === "sign_out") {
      session = OUT;
      void emit("signed-out");
    }
    if (command === "choose_workspace") session = { ...session, workspace: a.id! };
    if (command === "plugin:presence|enter_code") {
      if (a.code !== wants) throw { kind: "bad_request", message: "That code is not right." };
      wants = null;
    }
    if (command === "api" && a.path === "/v1/me/sign-in-code") return { status: 200, body: JSON.stringify(status) };
    // A code works for 10 minutes.
    if (command === "plugin:presence|send_code") status.code_expires_at = new Date(Date.now() + 600_000).toISOString();
    const asked = wantedBy ? session.workspace === wantedBy && !a.path?.startsWith("/v1/orgs?") : a.path !== "/v1/me";
    if (command === "api" && wants && asked)
      return { status: 403, body: JSON.stringify({ type: "urn:locksmith:problem:second-step-required" }) };
    if (command === "api" && keepsOut && session.workspace === "org_a" && !/^\/v1\/(me$|orgs\?)/.test(a.path!))
      return {
        status: 403,
        body: JSON.stringify({ type: `urn:locksmith:problem:${keepsOut}`, detail: "This workspace says no." }),
      };
    if (command === "plugin:findings|found") return { at: 0, files: 0, folders: [], findings: [], resolved: [] };
    if (command === "api" && a.path === "/v1/orgs/current/icon")
      return { status: 200, body: JSON.stringify({ icon: session.workspace === "org_a" ? PICTURE : null }) };
    if (command === "api" && a.path === "/v1/me") return { status: 200, body: JSON.stringify(me) };
    if (command === "plugin:settings|managed_server") return managed;
    if (command === "plugin:settings|computer_name") return computer;
    if (command === "plugin:agents|agents") return agents;
    if (command === "plugin:recordings|recorder_here") return recorder;
    if (command === "plugin:recordings|recordings_list") return { token: "1", order: [], rows: {} };
    if (command === "plugin:settings|has_billing") return billed;
    if (command === "api" && a.path!.startsWith("/v1/orgs"))
      return { status: orgs.status, body: JSON.stringify(orgs.body) };
    if (command === "api" && a.path === "/v1/entitlements")
      return plan
        ? {
            status: 200,
            body: JSON.stringify({ features: [], plan: { id: plan.toLowerCase(), name: plan }, limits: {}, usage: {} }),
          }
        : { status: 503, body: "{}" };
    if (command === "api") return { status: 200, body: JSON.stringify({ items: [] }) };
    if (command.startsWith("plugin:")) return null;
    return session;
  });
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

test.each(PAGES.filter((p) => p.id !== "settings").map((p) => p.name))(
  "%s covers only its own part of the window while it loads",
  async (name) => {
    mockApp((command) => (command === "session" ? session : new Promise(() => {})));
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name }));
    expect(screen.getByRole("heading", { level: 1, name })).toBeVisible();
    expect(document.querySelector(".ls-loader-fill")).toBeNull();
  },
);

test("signs in to Locksmith Cloud with one click, and opens the first workspace by itself", async () => {
  session = OUT;
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Continue with Google" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  expect(calls).toContainEqual(["sign_in", { server: "app.withlocksmith.com", way: "google" }]);
  expect(calls).toContainEqual(["choose_workspace", { id: "org_a" }]);
});

test("signs in to a self-hosted server with only its address, and can go back to Locksmith Cloud", async () => {
  session = OUT;
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Use a self-hosted server" }));
  await userEvent.click(screen.getByRole("button", { name: "Use Locksmith Cloud" }));
  expect(screen.queryByLabelText(/Server address/)).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Use a self-hosted server" }));
  const go = screen.getByRole("button", { name: "Continue in browser" });
  expect(go).toBeDisabled();
  await userEvent.type(screen.getByLabelText(/Server address/), "locksmith.example.com");
  await userEvent.click(go);
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  expect(calls).toContainEqual(["sign_in", { server: "locksmith.example.com", way: null }]);
});

test("offers the console's other ways to sign in, and finds the company's single sign-on by email", async () => {
  session = OUT;
  refuse.sign_in = "Single sign-on isn't set up for this address.";
  render(<App />);
  for (const [name, way] of [
    ["GitHub", "github"],
    ["email", "email"],
  ] as const) {
    await userEvent.click(await screen.findByRole("button", { name: `Continue with ${name}` }));
    expect(calls).toContainEqual(["sign_in", { server: "app.withlocksmith.com", way }]);
  }
  await userEvent.click(await screen.findByRole("button", { name: "Continue with SSO" }));
  await userEvent.type(screen.getByLabelText(/Organization email/), "dana@acme.example{Enter}");
  expect(calls).toContainEqual(["sign_in", { server: "app.withlocksmith.com", way: { sso: "dana@acme.example" } }]);
  expect(await screen.findByText(/isn't set up/)).toBeVisible();
  expect(screen.getByLabelText(/Organization email/)).toHaveValue("dana@acme.example"); // to correct a typo
  await userEvent.click(screen.getByRole("button", { name: "Other ways to sign in" }));
  expect(screen.getByRole("button", { name: "Continue with Google" })).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a server the company set is shown and leaves nothing to choose", async () => {
  session = OUT;
  managed = "https://locksmith.acme.example";
  render(<App />);
  expect(await screen.findByText("locksmith.acme.example")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Use a self-hosted server" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Continue in browser" }));
  await waitFor(() => expect(calls).toContainEqual(["sign_in", { server: managed, way: null }]));
});

test("a company server that cannot be read stops the sign-in until it can", async () => {
  session = OUT;
  refuse["plugin:settings|managed_server"] = "Ask your IT team.";
  render(<App />);
  expect(await screen.findByText("Ask your IT team.")).toBeVisible();
  expect(screen.queryByRole("button", { name: /^Continue/ })).toBeNull();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("button", { name: "Continue with Google" })).toBeEnabled();
  expect(screen.queryByText("Ask your IT team.")).toBeNull();
});

test("a sign-in left in the browser can be cancelled", async () => {
  session = OUT;
  waits = true;
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Continue with Google" }));
  expect(await screen.findByRole("button", { name: /Finish in your browser$/ })).toBeDisabled();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  const cancelled = stop;
  // At once, though its last request still runs; when that ends, it does not touch the next sign-in.
  await userEvent.click(screen.getByRole("button", { name: "Continue with Google" }));
  await act(async () => cancelled({ kind: "denied", message: "The sign-in was cancelled." }));
  expect(screen.getByRole("button", { name: /Finish in your browser$/ })).toBeDisabled();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("button", { name: "Continue with Google" })).toBeEnabled();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("says why a sign-in failed and lets the user try again", async () => {
  session = OUT;
  refuse.sign_in = "Sign-in was cancelled in the browser.";
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Continue with Google" }));
  expect(await screen.findByText("Sign-in was cancelled in the browser.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Continue with Google" })).toBeEnabled();
});

test("a sign-in that cannot be read is an error with a way to try again", async () => {
  refuse.session = "The keychain is locked.";
  render(<App />);
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
});

test("a user with no workspace is told what to do, and a failed read says why", async () => {
  session = { ...IN, workspace: null };
  orgs = { status: 503, body: { title: "Locksmith is starting" } };
  render(<App />);
  expect(await screen.findByText("Locksmith is starting")).toBeVisible();
  orgs = { status: 200, body: { items: [] } };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("No workspace")).toBeVisible();
  expect(screen.getByText(/If someone invited you, open the link in their email first/)).toBeVisible();
});

test("every page opens from the sidebar under its own name", async () => {
  render(<App />);
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(
    within(nav)
      .getAllByRole("button")
      .map((b) => b.textContent),
  ).toEqual(["Home", "Approvals", "Sessions", "Agents", "Secrets", "Findings", "Recordings"]);
  // Settings opens from the user menu, not a sidebar button, so the click-through skips it.
  for (const { name } of PAGES.filter((p) => p.id !== "settings")) {
    await userEvent.click(screen.getByRole("button", { name }));
    expect(screen.getByRole("heading", { level: 1, name })).toBeVisible();
    expect(screen.getByRole("button", { name })).toHaveAttribute("aria-current", "page");
  }
});

// A hidden label in a long page is placed absolutely. When `main`, which scrolls, is not what it is placed in, it makes
// the window longer than its frame, and the whole app scrolls away. There is no layout here, so this checks the class.
test("what a page places absolutely stays in the part that scrolls", async () => {
  render(<App />);
  await workspaceMenu();
  expect(screen.getByRole("main")).toHaveClass("relative", "overflow-auto");
});

test("the menu bar opens a page, and one that does not exist changes nothing", async () => {
  render(<App />);
  await screen.findByRole("heading", { level: 1, name: "Home" });
  await tell("open-page", "approvals");
  expect(screen.getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
  await tell("open-page", "nowhere");
  expect(screen.getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
});

test("one finding has a page of its own, and the sidebar and its breadcrumb lead back", async () => {
  // An earlier test left the list waiting for a scan.
  act(() => show({ at: 0, files: 1, folders: [], findings: [KEY], resolved: [] }));
  render(<App />);
  const user = userEvent.setup();
  const side = async () => user.click((await screen.findAllByRole("button", { name: /^Findings/ }))[0]!);
  await side();
  await user.click(await screen.findByRole("button", { name: "~/shop/.env, line 1" }));
  expect(screen.getByRole("heading", { level: 1, name: "NPM_TOKEN" })).toBeVisible();
  expect(screen.queryByRole("heading", { level: 1, name: "Findings" })).toBeNull();
  await user.click(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByRole("button"));
  expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
  await user.click(await screen.findByRole("button", { name: "~/shop/.env, line 1" }));
  await side();
  expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeVisible();
});

test("says when the server cannot be reached, until it can", async () => {
  render(<App />);
  await screen.findByRole("heading", { level: 1, name: "Home" });
  await tell("offline");
  expect(screen.getByText(/cannot be reached/)).toBeVisible();
  await tell("live", []);
  expect(screen.queryByText(/cannot be reached/)).toBeNull();
});

test("the workspace menu shows the open one with its picture and role, and changes to another", async () => {
  render(<App />);
  const menu = await workspaceMenu();
  expect(menu).toHaveTextContent("Acme");
  await waitFor(() => expect(menu.querySelector("img")).toHaveAttribute("src", PICTURE));
  await userEvent.click(menu);
  expect(await screen.findByRole("button", { name: /^Acme ?Owner$/ })).toHaveAttribute("aria-current", "true");
  await userEvent.click(screen.getByRole("button", { name: /^Side projects ?Member$/ }));
  await waitFor(async () => expect(await workspaceMenu()).toHaveTextContent("Side projects"));
  expect(calls).toContainEqual(["choose_workspace", { id: "org_b" }]);
  // Neither the menu nor the last workspace's picture stays.
  await waitFor(() => expect(screen.queryByRole("button", { name: /^Acme ?Owner$/ })).toBeNull());
  expect((await workspaceMenu()).querySelector("img")).toBeNull();
});

test("picking the open workspace only closes the menu", async () => {
  render(<App />);
  await userEvent.click(await workspaceMenu());
  await userEvent.click(await screen.findByRole("button", { name: /^Acme ?Owner$/ }));
  await waitFor(() => expect(screen.queryByRole("button", { name: /^Acme ?Owner$/ })).toBeNull());
  expect(calls.some(([c]) => c === "choose_workspace")).toBe(false);
});

test("a failed switch says why and keeps the workspace", async () => {
  refuse.choose_workspace = "The keychain is locked.";
  render(<App />);
  await userEvent.click(await workspaceMenu());
  await userEvent.click(await screen.findByRole("button", { name: /^Side projects ?Member$/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The keychain is locked.");
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("a workspace the user is no longer in gives way to one they have", async () => {
  session = { ...IN, workspace: "org_gone" };
  render(<App />);
  await waitFor(() => expect(calls).toContainEqual(["choose_workspace", { id: "org_a" }]));
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("a first workspace that could not be saved is tried again", async () => {
  session = { ...IN, workspace: null };
  refuse.choose_workspace = "The keychain is locked.";
  render(<App />);
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
});

test("the top bar names this computer and the agents working on it, and opens Agents", async () => {
  const agent = { protected: "yes", folders: [], seen: null, problem: null };
  agents = [
    { ...agent, id: "codex", name: "Codex", open: 1, since: 1 },
    { ...agent, id: "kiro", name: "Kiro", since: null },
  ];
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: /^Dana's MacBook Pro ?1 agent running$/ }));
  expect(screen.getByRole("heading", { level: 1, name: "Agents" })).toBeVisible();
  agents = [];
  await tell("agents");
  expect(await screen.findByRole("button", { name: /No agents running$/ })).toBeVisible();
});

test("a computer without a name is this computer", async () => {
  computer = "";
  render(<App />);
  expect(await screen.findByRole("button", { name: "This computer" })).toBeVisible();
});

test("the user menu shows who is signed in and the plan, and opens Settings", async () => {
  plan = "Free";
  render(<App />);
  const menu = await userMenu();
  await waitFor(() => expect(menu).toHaveTextContent(/Dana.*Free.*dana@acme\.example/));
  await userEvent.click(menu);
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
  expect(menu).toHaveAttribute("aria-current", "page");
});

test("a self-hosted server on Free names no plan, and a user without a name is their email", async () => {
  plan = "Free";
  billed = false;
  me = { display_name: null, email: "dana@acme.example", avatar: null };
  render(<App />);
  const menu = await screen.findByRole("button", { name: "dana@acme.example, your account" });
  await waitFor(() => expect(calls.some(([c]) => c === "plugin:settings|has_billing")).toBe(true));
  expect(menu).not.toHaveTextContent("Free");
});

test("the appearance is one choice, in Settings and in the user menu", async () => {
  render(<App />);
  const menu = await userMenu();
  await tell("open-page", "settings");
  const inSettings = within(screen.getByRole("main"));
  await userEvent.click(inSettings.getByRole("radio", { name: "Dark" }));
  await userEvent.click(menu);
  const inMenu = within(await screen.findByRole("dialog"));
  expect(inMenu.getByRole("radio", { name: "Dark" })).toBeChecked();
  await userEvent.click(inMenu.getByRole("radio", { name: "System" }));
  await userEvent.keyboard("{Escape}");
  expect(await inSettings.findByRole("radio", { name: "System" })).toBeChecked();
});

test("the user menu signs out, and says why when it cannot", async () => {
  render(<App />);
  await userEvent.click(await userMenu());
  refuse.sign_out = "The keychain is locked.";
  await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The keychain is locked.");
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("region", { name: "Sign in" })).toBeVisible();
});

test("signing out in Settings goes back to the sign-in page, and a failure says why", async () => {
  render(<App />);
  await tell("open-page", "settings");
  expect(await screen.findByText("dana@acme.example on https://locksmith.example.com")).toBeVisible();
  refuse.sign_out = "The keychain is locked.";
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("region", { name: "Sign in" })).toBeVisible();
});

test("a request goes to Rust as a path, never with a token or an address", async () => {
  await api.GET("/v1/orgs", { params: { query: { limit: 5 } } });
  expect(calls).toEqual([["api", { method: "GET", path: "/v1/orgs?limit=5", body: null }]]);
});

test("a read runs again for its own topics, on open and on focus, and keeps the last answer when it fails", async () => {
  let n = 0;
  let fail = false;
  const read = async () => {
    if (fail) throw new Error("No connection");
    return ++n;
  };
  function Probe() {
    const { data, error } = useRead(read, ["approvals"]);
    return (
      <p>
        {data} {error}
      </p>
    );
  }
  render(<Probe />);
  await screen.findByText("1");
  await tell("live", ["syncs"]);
  expect(screen.getByText("1")).toBeVisible();
  await tell("live", ["approvals"]);
  expect(await screen.findByText("2")).toBeVisible();
  await tell("live", []);
  expect(await screen.findByText("3")).toBeVisible();
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(await screen.findByText("4")).toBeVisible();
  fail = true;
  await tell("live", []);
  expect(await screen.findByText("4 No connection")).toBeVisible();
});

const sent = () => calls.filter(([c]) => c === "plugin:presence|send_code").length;
const codeField = () => screen.findByRole("textbox", { name: /Code/ });

test("a sign-in that needs a two-factor code asks for the emailed one, then opens the workspace", async () => {
  session = OUT;
  wants = "042917";
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Continue with Google" }));
  const field = await codeField();
  expect(screen.getByText("d•••@acme.example")).toBeVisible();
  // The last digit sends it; a wrong code leaves the boxes empty for the next one.
  await userEvent.type(field, "111111");
  expect(await screen.findByText("That code is not right.")).toBeVisible();
  expect(field).toHaveValue("");
  // Coming back from the mail app neither sends another code nor empties the boxes.
  await userEvent.type(field, "0429");
  expect(screen.getByRole("button", { name: "Continue" })).toBeDisabled();
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(field).toHaveValue("0429");
  expect(sent()).toBe(1);
  await userEvent.click(screen.getByRole("button", { name: "Send another code" }));
  expect(sent()).toBe(2);
  await userEvent.clear(field);
  await userEvent.click(field);
  await userEvent.paste("042 917");
  expect(await screen.findByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  expect(calls).toContainEqual(["choose_workspace", { id: "org_a" }]);
});

test("the open window asks for a code when the last one ran out, and none is emailed to an authenticator app", async () => {
  wants = "042917";
  status.authenticator = true;
  render(<App />);
  await codeField();
  expect(screen.queryByRole("button", { name: "Send another code" })).toBeNull();
  await userEvent.type(await codeField(), "042917");
  expect(await workspaceMenu()).toHaveTextContent("Acme");
  expect(sent()).toBe(0);
});

test("a user without their authenticator app enters a recovery code", async () => {
  wants = "K7QF-2M9X";
  status.authenticator = true;
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Use a recovery code" }));
  expect(screen.getByText("Enter one of your recovery codes. Each works once.")).toBeVisible();
  await userEvent.type(screen.getByRole("textbox", { name: /Recovery code/ }), " K7QF-2M9X{Enter}");
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("a code the server could not check stays, so the user can send it again", async () => {
  wants = "042917";
  refuse["plugin:presence|enter_code"] = "Could not reach Locksmith.";
  render(<App />);
  await userEvent.type(await codeField(), "042917");
  expect(await screen.findByText("Could not reach Locksmith.")).toBeVisible();
  expect(await codeField()).toHaveValue("042917");
  expect(await codeField()).toBeRequired();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("a code that still works is not sent again", async () => {
  wants = "042917";
  status.code_expires_at = new Date(Date.now() + 300_000).toISOString();
  render(<App />);
  await codeField();
  expect(sent()).toBe(0);
});

test("a server that cannot send email says so, and the user can try again or sign out", async () => {
  wants = "042917";
  status.can_send = false;
  render(<App />);
  expect(await screen.findByText(/cannot send email/)).toBeVisible();
  expect(screen.queryByRole("textbox")).toBeNull();
  status.can_send = true;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await codeField();
  refuse.sign_out = "The keychain is locked.";
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("button", { name: "Continue with Google" })).toBeVisible();
});

test("no code is sent while the window is closed, and an expired one is replaced when it opens again", async () => {
  let hidden = true;
  Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
  try {
    wants = "042917";
    render(<App />);
    const field = await codeField();
    expect(sent()).toBe(0);
    hidden = false;
    act(() => void window.dispatchEvent(new Event("focus")));
    await waitFor(() => expect(sent()).toBe(1));
    await userEvent.type(field, "0429");
    status.code_expires_at = new Date(Date.now() - 1000).toISOString();
    act(() => void window.dispatchEvent(new Event("focus")));
    await waitFor(() => expect(sent()).toBe(2));
  } finally {
    Reflect.deleteProperty(document, "hidden");
  }
});

test("a workspace that wants a code leaves the user's other workspaces open", async () => {
  wants = "042917";
  wantedBy = "org_a";
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Open Side projects" }));
  expect(await workspaceMenu()).toHaveTextContent("Side projects");
  expect(calls).toContainEqual(["choose_workspace", { id: "org_b" }]);
});

test("a user given a sign-in pass opens the workspace without a code, and is sent no second one", async () => {
  wants = "042917";
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "try again" }));
  await codeField(); // no pass yet
  expect(sent()).toBe(1);
  wants = null;
  await userEvent.click(await screen.findByRole("button", { name: "try again" }));
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("a workspace that wants another way to sign in says so, and leaves signing out and the other workspaces", async () => {
  keepsOut = "sign-in-method-not-allowed";
  render(<App />);
  expect(await screen.findByRole("heading", { name: "Sign in another way" })).toBeVisible();
  expect(screen.getByText("This workspace says no.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Try again" })).toBeNull(); // the same sign-in is refused again
  refuse.choose_workspace = refuse.sign_out = "The keychain is locked.";
  await userEvent.click(await screen.findByRole("button", { name: "Open Side projects" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The keychain is locked.");
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await waitFor(() => expect(screen.getAllByRole("alert")).toHaveLength(2));
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Open Side projects" }));
  expect(await workspaceMenu()).toHaveTextContent("Side projects");
});

test("a workspace closed to this network opens once the user is on the right one", async () => {
  keepsOut = "network-not-allowed";
  render(<App />);
  expect(await screen.findByRole("heading", { name: "Not available from this network" })).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { name: "Not available from this network" })).toBeVisible();
  keepsOut = null;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("single sign-on opens the workspace it belongs to, unless the user is not in it", async () => {
  session = { ...IN, workspace: null };
  me = { ...me, single_sign_on_workspace: "org_b" };
  render(<App />);
  expect(await workspaceMenu()).toHaveTextContent("Side projects");
  cleanup();
  session = { ...IN, workspace: null };
  me = { ...me, single_sign_on_workspace: "org_elsewhere" };
  render(<App />);
  expect(await workspaceMenu()).toHaveTextContent("Acme");
});

test("a user whose workspaces cannot be read, or who has none, can sign out", async () => {
  session = { ...IN, workspace: null };
  orgs = { status: 403, body: { title: "Invite required", detail: "Ask an admin for an invite." } };
  refuse.sign_out = "The keychain is locked.";
  render(<App />);
  expect(await screen.findByText("Ask an admin for an invite.")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByText("The keychain is locked.")).toBeVisible();
  refuse = {};
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("region", { name: "Sign in" })).toBeVisible();
});

test("what stops recording stands on top of every page but its own", async () => {
  plan = "Team";
  recorder = { state: "not_running", current: true, id: null, sends: false, blocks: null };
  const user = userEvent.setup();
  render(<App />);
  expect(await screen.findByText("Agent Audit stopped recording this computer.")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Agents" }));
  expect(screen.getByText("Agent Audit stopped recording this computer.")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Recordings" }));
  await waitFor(() => expect(screen.queryByText("Agent Audit stopped recording this computer.")).toBeNull());
});

test("a page that breaks says so, and the window and the other pages go on", async () => {
  let broken = true;
  const page = PAGES.find((p) => p.id === "sessions")!;
  vi.spyOn(page, "Page").mockImplementation(() => {
    if (broken) throw new Error("no");
    return <p>All is well.</p>;
  });
  vi.spyOn(console, "error").mockImplementation(() => {});
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Sessions" }));
  expect(screen.getByText("This page could not be shown")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Home" }));
  expect(screen.getByRole("heading", { level: 1, name: "Home" })).toBeVisible();
  expect(screen.queryByText("This page could not be shown")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Sessions" }));
  broken = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(screen.getByText("All is well.")).toBeVisible();
  vi.restoreAllMocks();
});
