import { act, cleanup, configure, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { fakeApi, page, Refused } from "./test-api";

// The console as a browser opens it: main.tsx runs from the top against an API that answers `fetch`.
configure({ asyncUtilTimeout: 10_000 });
vi.setConfig({ testTimeout: 30_000 });

// main.tsx makes its own root, which `cleanup` does not know: unmounted here, or it goes on working after the test.
const roots = vi.hoisted(() => [] as { unmount(): void }[]);
vi.mock("react-dom/client", async (original) => {
  const real = await original<typeof import("react-dom/client")>();
  const createRoot: typeof real.createRoot = (...args) => {
    const root = real.createRoot(...args);
    roots.push(root);
    return root;
  };
  return { ...real, createRoot, default: { ...real, createRoot } };
});

async function boot(hash = "", { path = "/", ...env }: Record<string, string> = {}) {
  history.replaceState(null, "", `${path}${hash}`);
  document.body.innerHTML = '<div id="root"></div>';
  const settings = {
    VITE_API_URL: "/",
    VITE_OIDC_ISSUER: "https://auth.example.com/realms/locksmith",
    VITE_OIDC_CLIENT_ID: "console",
    VITE_OIDC_COOKIE_SESSION: "1",
    ...env,
  };
  for (const [k, v] of Object.entries(settings)) vi.stubEnv(k, v);
  vi.resetModules();
  await import("./main");
  return userEvent.setup({ pointerEventsCheck: 0 });
}
const signedOut = { "GET /v1/me": () => new Refused(401) };
const consoleOpen = () => screen.findByRole("button", { name: /Search/ });

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});
afterEach(() => {
  cleanup();
  act(() => roots.splice(0).forEach((r) => r.unmount()));
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test("a signed-in user opens their workspace with its own data, never the sample's", async () => {
  const api = fakeApi();
  await boot("#/secrets/shop/secrets/development");
  await consoleOpen();
  expect(await screen.findByText("DB_URL")).toBeInTheDocument();
  expect(document.body.textContent).not.toContain("acme-api");
  // Every read of the workspace names it, and carries no token: the session cookie does that.
  const [read] = api.to("GET", "/v1/secrets");
  expect(read!.headers.get("x-locksmith-org")).toBe("org_1");
  expect(read!.headers.get("authorization")).toBeNull();
});

test("a signed-out visitor gets the sign-in page and nothing of the workspace is read", async () => {
  const api = fakeApi(signedOut);
  await boot("#/home");
  expect(await screen.findByRole("button", { name: /GitHub/ })).toBeInTheDocument();
  expect(api.asked.map((a) => a.path)).toEqual(["/v1/me"]);
});

test("an API that fails says so and shows no sample data in its place", async () => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  fakeApi({ "GET /v1/projects": () => new Refused(500, "about:blank", "The database is away") });
  await boot("#/home");
  expect(await screen.findByText("The console could not open")).toBeInTheDocument();
  expect(screen.getByText("The database is away")).toBeInTheDocument();
  expect(document.querySelector("main")).toBeNull();
});

test("a self-hosted console that cannot read its settings does not open", async () => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  fakeApi();
  await boot("", { VITE_RUNTIME_CONFIG: "1", VITE_API_URL: "" });
  expect(await screen.findByText(/could not read its settings from this server/)).toBeInTheDocument();
});

const invite = { email: "ada@example.com", workspace: "Acme", role: "member" };

test("a signed-in user is asked before an invite link joins them to a workspace", async () => {
  const api = fakeApi({
    "POST /v1/invites/preview": invite,
    "POST /v1/invites/accept": { org_id: "org_1" },
  });
  const user = await bootUntil("#/invite/tok-1", () => screen.findByRole("heading", { name: "Join Acme?" }));
  expect(api.to("POST", "/v1/invites/accept")).toHaveLength(0);
  await user.click(screen.getByRole("button", { name: "Join Acme" }));
  await consoleOpen();
  expect(api.to("POST", "/v1/invites/accept")[0]!.body).toEqual({ token: "tok-1" });
  // The link is spent, so it leaves the address bar.
  expect(location.hash).toBe("#/home");
  expect(api.to("POST", "/v1/auth/sign-in")).toHaveLength(1);
});

test("saying not now to an invite joins nothing and opens the user's own workspace", async () => {
  const api = fakeApi({ "POST /v1/invites/preview": invite });
  const user = await bootUntil("#/invite/tok-1", () => screen.findByRole("button", { name: "Not now" }));
  await user.click(screen.getByRole("button", { name: "Not now" }));
  await consoleOpen();
  expect(api.to("POST", "/v1/invites/accept")).toHaveLength(0);
});

test("an invite that was used or is for another address says whose account is signed in", async () => {
  fakeApi({
    "POST /v1/invites/preview": () => new Refused(404),
    "POST /v1/invites/accept": () => new Refused(404),
  });
  await boot("#/invite/tok-gone");
  expect(await screen.findByRole("heading", { name: "This invite is not for this account" })).toBeInTheDocument();
  expect(screen.getByText(/signed in as ada@example\.com/)).toBeInTheDocument();
});

test("the sign-in page of an invite link says what the invite is for", async () => {
  fakeApi({ ...signedOut, "POST /v1/invites/preview": invite });
  await boot("#/invite/tok-1");
  expect((await screen.findAllByText(/Acme/)).length).toBeGreaterThan(0);
  expect(sessionStorage.getItem("ls.invite-shown")).toBe("tok-1");
});

test("a setup link makes its user the owner; a spent one says how to get a new one", async () => {
  const api = fakeApi({ "POST /v1/setup": { org_id: "org_1" } });
  await boot("#/setup/first");
  await consoleOpen();
  expect(api.to("POST", "/v1/setup")[0]!.body).toEqual({ token: "first" });
  expect(location.hash).toBe("#/home");

  cleanup();
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  fakeApi({ "POST /v1/setup": () => new Refused(404) });
  await boot("#/setup/first");
  expect(await screen.findByText(/This setup link does not work any more/)).toBeInTheDocument();
});

test("a workspace that asks for a code opens only after the right one", async () => {
  let proven = false;
  const status = () => ({ proven, ask_every_sign_in: true, can_send: true, authenticator: true });
  const api = fakeApi({
    "GET /v1/orgs": () =>
      proven
        ? page([{ id: "org_1", name: "Acme", role: "owner" }])
        : new Refused(403, "urn:locksmith:problem:second-step-required", "Enter a code first"),
    "GET /v1/me/sign-in-code": status,
    "POST /v1/me/sign-in-code/verify": (a: { body: unknown }) => {
      if ((a.body as { code: string }).code !== "123456") return new Refused(400, "about:blank", "Wrong code");
      proven = true;
      return status();
    },
  });
  const user = await bootUntil("#/home", () => screen.findByLabelText("Code"));
  await user.type(screen.getByLabelText("Code"), "000000");
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(api.to("GET", "/v1/projects")).toHaveLength(0);
  await user.type(screen.getByLabelText("Code"), "123456");
  await waitFor(() => expect(api.to("GET", "/v1/projects")).toHaveLength(1));
  await consoleOpen();
});

test("a workspace that refuses this way of signing in offers the user's other workspaces", async () => {
  fakeApi({
    "GET /v1/orgs": page([
      { id: "org_1", name: "Acme", role: "member" },
      { id: "org_2", name: "Own", role: "owner" },
    ]),
    "GET /v1/orgs/current": () =>
      new Refused(403, "urn:locksmith:problem:sign-in-method-not-allowed", "Acme requires single sign-on."),
  });
  localStorage.setItem("locksmith.org", "org_1");
  await boot("#/home");
  expect(await screen.findByText("Acme requires single sign-on.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Open Own" })).toBeInTheDocument();
});

test("someone in no workspace makes their first one", async () => {
  const api = fakeApi({ "GET /v1/orgs": page(), "POST /v1/orgs": { id: "org_new" } });
  const user = await bootUntil("#/home", () => screen.findByRole("textbox"));
  const name = screen.getByRole("textbox");
  await user.clear(name);
  await user.type(name, "Analytical Engines");
  await user.click(screen.getAllByRole("button")[0]!);
  await waitFor(() => expect(api.to("POST", "/v1/orgs")[0]?.body).toEqual({ name: "Analytical Engines" }));
  expect(api.to("GET", "/v1/projects")).toHaveLength(0);
});

test("new terms are accepted once, before the console", async () => {
  const me = { user_id: "usr_ada", email: "ada@example.com", display_name: "Ada" };
  const api = fakeApi({
    "GET /v1/me": { ...me, terms: { version: "2026-12", url: "https://example.com/terms", accepted: false } },
    "POST /v1/me/terms": { version: "2026-12", accepted: true },
  });
  const user = await bootUntil("#/home", () => screen.findByRole("button", { name: "Accept and continue" }));
  expect(screen.getByRole("button", { name: "Accept and continue" })).toBeDisabled();
  await user.click(screen.getByRole("checkbox"));
  await user.click(screen.getByRole("button", { name: "Accept and continue" }));
  await consoleOpen();
  expect(api.to("POST", "/v1/me/terms")[0]!.body).toEqual({ version: "2026-12" });
});

test("an MCP client's sign-in goes to the Connect page and hands the code back to it", async () => {
  const api = fakeApi({
    "POST /v1/oauth/authorize": { redirect_to: "http://127.0.0.1:7777/cb?code=c", granted: 0 },
  });
  const app = `lsc_${btoa(JSON.stringify({ n: "Claude Code" }))}`;
  const q = new URLSearchParams({
    response_type: "code",
    client_id: app,
    redirect_uri: "http://127.0.0.1:7777/cb",
    code_challenge: "x".repeat(43),
    code_challenge_method: "S256",
    state: "st",
  });
  const user = await bootUntil("", () => screen.findByRole("button", { name: "Allow" }), { path: `/connect?${q}` });
  await user.click(screen.getByRole("button", { name: "Allow" }));
  await waitFor(() =>
    expect(api.to("POST", "/v1/oauth/authorize")[0]?.body).toMatchObject({
      client_id: app,
      redirect_uri: "http://127.0.0.1:7777/cb",
      state: "st",
    }),
  );
});

test("a share link opens for anyone, without signing in or loading the workspace", async () => {
  const api = fakeApi({ ...signedOut, "POST /v1/shares/check": undefined });
  await boot(`#/s/${"k".repeat(43)}`);
  await waitFor(() => expect(document.body.textContent!.length).toBeGreaterThan(20));
  expect(api.to("GET", "/v1/me")).toHaveLength(0);
  expect(api.to("GET", "/v1/orgs")).toHaveLength(0);
});

test("the password reset pages open without signing in", async () => {
  const api = fakeApi(signedOut);
  await boot("#/forgot");
  expect(await screen.findByRole("textbox")).toBeInTheDocument();
  expect(api.asked).toHaveLength(0);
  cleanup();
  await boot(`#/reset/${"r".repeat(43)}`);
  await waitFor(() => expect(within(document.body).getAllByLabelText(/password/i).length).toBeGreaterThan(0));
  expect(api.to("GET", "/v1/orgs")).toHaveLength(0);
});

/** Boots without waiting for main.tsx to end: it waits for an answer from the user on the page `ready` finds. */
async function bootUntil(hash: string, ready: () => Promise<unknown>, more?: Record<string, string>) {
  void boot(hash, more);
  await ready();
  return userEvent.setup({ pointerEventsCheck: 0 });
}

test("on a plain http address the console says to use https and asks the API nothing", async () => {
  const api = fakeApi();
  vi.stubGlobal("isSecureContext", false);
  await boot("#/home");
  expect(await screen.findByText("Open Locksmith over https")).toBeInTheDocument();
  expect(api.asked).toEqual([]);
});

test("a console that is open says so when the user's access changed, and keeps what they are writing", async () => {
  let permissions = ["projects.all", "members.view"];
  fakeApi({ "GET /v1/orgs/current/permissions": () => ({ permissions }) });
  await boot("#/home");
  await consoleOpen();
  // An open field has the cursor, so nothing reloads under them.
  const field = document.body.appendChild(document.createElement("input"));
  field.focus();
  permissions = ["members.view"];
  await vi.waitFor(
    () => {
      window.dispatchEvent(new Event("focus"));
      expect(screen.getByText("Your access in this workspace changed")).toBeInTheDocument();
    },
    { timeout: 12_000, interval: 1_000 },
  );
  expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
  expect(field).toBeInTheDocument();
});

test("signing out leaves a loader in place of the console, and no sign-in page until the browser is back", async () => {
  const api = fakeApi({ "POST /v1/auth/sign-out": () => new Promise(() => {}) });
  await boot("#/home");
  await consoleOpen();
  const { signOut } = await import("./auth");
  act(() => signOut());
  expect(await screen.findByText("Signing out")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Search/ })).toBeNull();
  expect(screen.queryByRole("button", { name: /GitHub/ })).toBeNull();
  expect(api.to("POST", "/v1/auth/sign-out")).toHaveLength(1);
});

const PENDING = "urn:locksmith:problem:account-deletion-pending";
const waiting = {
  erase_after: "2027-01-24T12:00:00Z",
  email: "ada@example.com",
  managed: false,
  undo_days: 30,
  workspaces: [],
};

test("a user who deleted their account gets the page that undoes it, and nothing of a workspace", async () => {
  const api = fakeApi({
    "GET /v1/me": () => new Refused(403, PENDING),
    "GET /v1/me/deletion": waiting,
    "DELETE /v1/me/deletion": () => new Refused(409, "about:blank", "The 30 days have passed."),
  });
  await boot("#/home");
  expect(await screen.findByRole("heading", { name: "Your account is deleted" })).toBeInTheDocument();
  expect(api.asked.map((a) => a.path)).not.toContain("/v1/orgs");
  await userEvent.click(screen.getByRole("button", { name: "Keep my account" }));
  expect(await screen.findByText("The 30 days have passed.")).toBeInTheDocument();
});

test("a deletion the workspace list finds out about opens the same page", async () => {
  fakeApi({ "GET /v1/orgs": () => new Refused(403, PENDING), "GET /v1/me/deletion": waiting });
  await boot("#/home");
  expect(await screen.findByRole("button", { name: "Keep my account" })).toBeInTheDocument();
});

test("the sign-in page says how to undo the account deletion made in this browser", async () => {
  fakeApi(signedOut);
  sessionStorage.setItem("locksmith.console.account-deleted", waiting.erase_after);
  await boot("#/home");
  expect(await screen.findByText(/Your account is deleted. To undo it, sign in before/)).toBeInTheDocument();
});

test("a user who deleted their only workspace can restore it instead of creating one", async () => {
  const api = fakeApi({
    "GET /v1/orgs": page(),
    "GET /v1/me/deleted-orgs": {
      items: [{ id: "org_5", name: "Old", deleted_at: "2026-12-25T12:00:00Z", erase_after: waiting.erase_after }],
    },
    "POST /v1/orgs/org_5/restore": () => new Refused(404, "about:blank", "It has been erased."),
  });
  await boot("#/home");
  await userEvent.click(await screen.findByRole("button", { name: "Restore Old" }));
  expect(await screen.findByText("It has been erased.")).toBeInTheDocument();
  expect(api.to("POST", "/v1/orgs/org_5/restore")).toHaveLength(1);
});
