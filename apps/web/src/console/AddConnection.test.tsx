import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { AddConnection, companyIcon } from "./AddConnection";
import { sampleProviders } from "./sampleProviders";

// A typed token is sealed in the browser (live's `sealConnectionToken`); here the seal answers with a fixed ref. An
// OAuth sign-in is started and read through live too; here GitLab has an OAuth app and each read of the flow takes the
// next answer from `oauth.reads` (the last one repeats).
type Read = { status: string; credential_ref?: string; reason?: string } | { error: number };
const sealed = vi.hoisted(() => [] as string[]);
// The install's Google Cloud trust settings (`gcpServiceAccount`): `null` is a gateway with no Google identity.
const gcp = vi.hoisted(() => ({
  setup: null as null | { available: boolean; principal: string; account_id: string },
}));
// The install's AWS trust settings (`awsRole`): `null` is an install whose gateway has no AWS identity.
const aws = vi.hoisted(() => ({
  setup: null as null | {
    available: boolean;
    principal?: string;
    external_id: string;
    template: string;
    template_url?: string;
  },
}));
const oauth = vi.hoisted(() => ({
  apps: ["gitlab"] as string[],
  appsGate: null as Promise<void> | null,
  reads: [] as Read[],
  started: [] as string[],
}));
vi.mock("./live", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./live")>()),
  send: async (call: (r: Record<string, (...a: string[]) => Promise<unknown>>) => Promise<unknown>) =>
    call({
      sealConnectionToken: async (project, value) => {
        sealed.push(`${project}:${value}`);
        return "sealed-ref";
      },
      gcpServiceAccount: async () => gcp.setup ?? { available: false, account_id: "locksmith-test" },
      awsRole: async () => aws.setup ?? { available: false, external_id: "org_test", template: "" },
      listOAuthApps: async () => {
        await oauth.appsGate;
        return oauth.apps;
      },
      startOAuthSignIn: async (project, provider) => {
        oauth.started.push(`${project}:${provider}`);
        return {
          id: "oaf_1",
          start_url: "https://gw.example/oauth/start?state=s",
          binding: "the-binding",
          expires_at: "",
        };
      },
      oauthSignIn: async () => {
        const next = (oauth.reads.length > 1 ? oauth.reads.shift() : oauth.reads[0])!;
        if ("error" in next) throw Object.assign(new Error(`HTTP ${next.error}`), { status: next.error });
        return { id: "oaf_1", provider: "gitlab", ...next };
      },
    }),
}));

beforeEach(() => {
  oauth.apps = ["gitlab"];
  oauth.appsGate = null;
  oauth.reads = [{ status: "pending" }, { status: "done", credential_ref: "oauth-ref" }];
  oauth.started = [];
  sealed.length = 0;
  aws.setup = null;
  gcp.setup = null;
});

const open = (onConnect = vi.fn(async () => {})) =>
  render(
    <AddConnection providers={sampleProviders} projects={["acme-api"]} onClose={() => {}} onConnect={onConnect} />,
  );

/** Goes from the form's first step, the connection's details, to its sign-in. */
const next = () => fireEvent.click(screen.getByRole("button", { name: "Next" }));

/** Fills in the token a form asks for, so it can be sent. */
const typeToken = (label: RegExp) => fireEvent.change(screen.getByLabelText(label), { target: { value: "token" } });
const showComing = () => fireEvent.click(screen.getByRole("radio", { name: /Coming/ }));
/** A system's row in the full list (a most-used one also has a tile above it, which comes first). */
const system = (name: RegExp) => screen.getAllByRole("button", { name }).at(-1)!;

it("puts the most used systems this build connects first, as tiles, and hides them while searching", () => {
  open();
  const row = screen.getByRole("region", { name: "Most used" });
  const tiles = within(row)
    .getAllByRole("button")
    .map((b) => b.textContent);
  // Only built ones, in the catalog's order: planned ones (Netlify in these samples) wait for their manifest.
  expect(tiles.length).toBeGreaterThan(0);
  expect(tiles).not.toContain("Netlify");
  expect(tiles.indexOf("GitHub")).toBeLessThan(tiles.indexOf("Vercel"));
  fireEvent.click(within(row).getByRole("button", { name: "Vercel" }));
  expect(screen.getByRole("dialog", { name: /Connect Vercel/ })).toBeTruthy();
});

it("leaves the most used row out while searching", () => {
  open();
  fireEvent.change(screen.getByRole("textbox", { name: "Search systems" }), { target: { value: "ver" } });
  expect(screen.queryByRole("region", { name: "Most used" })).toBeNull();
});

it("lists the systems that connect today, keeps planned ones under Coming, and searches them", () => {
  open();
  expect(system(/Vercel/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Netlify/ })).toBeNull();
  showComing();
  expect(screen.getByRole("button", { name: /Netlify.*Soon/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Vercel/ })).toBeNull();
  fireEvent.click(screen.getByRole("radio", { name: "Available" }));
  fireEvent.change(screen.getByRole("textbox", { name: "Search systems" }), { target: { value: "gitl" } });
  expect(screen.queryByRole("button", { name: /Vercel/ })).toBeNull();
  expect(system(/GitLab/)).toBeTruthy();
});

it("opens a dialog with the company's own fields", () => {
  open();
  fireEvent.click(system(/Vercel/));
  expect(screen.getByRole("dialog", { name: /Connect Vercel/ })).toBeTruthy();
  expect(screen.getByLabelText("Team ID")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
});

it("asks a project's admin which project it is for, and connects the whole workspace for an owner or admin", async () => {
  open();
  fireEvent.click(system(/Vercel/));
  expect(screen.getByRole("combobox", { name: "Project" })).toBeTruthy();
  expect(screen.getByText(/Only this project can use it/)).toBeTruthy();
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Vercel for acme-api");
  cleanup();
  const onConnect = vi.fn(async () => {});
  render(
    <AddConnection
      providers={sampleProviders}
      projects={["acme-api", "billing"]}
      workspace
      onClose={() => {}}
      onConnect={onConnect}
    />,
  );
  fireEvent.click(system(/Bitbucket/));
  typeToken(/token/i);
  expect(screen.queryByRole("combobox", { name: "Project" })).toBeNull();
  expect(screen.getByText("Every project in this workspace can use it, including new ones.")).toBeTruthy();
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Bitbucket");
  fireEvent.submit(screen.getByRole("form", { name: /Connect Bitbucket/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  // It belongs to the workspace, not to one of its projects, and so does its token.
  const [draft] = onConnect.mock.calls[0] as unknown as [{ project: string | null }];
  expect(draft.project).toBeNull();
  expect(sealed.every((s) => s.startsWith("null:"))).toBe(true);
});

it("adds a system for the project whose page it is, or for all projects when an owner or admin picks that", async () => {
  const onConnect = vi.fn(async () => {});
  const add = () => {
    render(
      <AddConnection
        providers={sampleProviders}
        projects={["acme-api"]}
        project="acme-api"
        workspace
        onClose={() => {}}
        onConnect={onConnect}
      />,
    );
    fireEvent.click(system(/Bitbucket/));
  };
  const connect = async (times: number) => {
    typeToken(/token/i);
    fireEvent.submit(screen.getByRole("form", { name: /Connect Bitbucket/ }));
    await waitFor(() => expect(onConnect).toHaveBeenCalledTimes(times));
    return (onConnect.mock.calls.at(-1) as unknown as [{ project: string | null; body: { name: string } }])[0];
  };
  add();
  expect(screen.getByText("Only this project can use it, in any of its environments.")).toBeTruthy();
  expect(await connect(1)).toMatchObject({ project: "acme-api", body: { name: "Bitbucket for acme-api" } });
  cleanup();
  add();
  fireEvent.click(screen.getByRole("combobox", { name: "Project" }));
  fireEvent.click(screen.getByRole("option", { name: "All projects" }));
  expect(screen.getByText("Every project can use it, in any environment.")).toBeTruthy();
  expect(await connect(2)).toMatchObject({ project: null, body: { name: "Bitbucket" } });
  expect(sealed).toEqual(["acme-api:token", "null:token"]);
});

it("says a planned system is not available yet", () => {
  open();
  showComing();
  fireEvent.click(system(/Netlify/));
  expect(screen.getByText(/Syncing to Netlify is not available yet/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Connect" })).toBeNull();
});

it.each(sampleProviders.map((p) => [p.id, p] as const))(
  "never asks where a sync writes when connecting %s",
  async (_, provider) => {
    const onConnect = vi.fn(async () => {});
    render(<AddConnection providers={[provider]} projects={[]} workspace onClose={() => {}} onConnect={onConnect} />);
    fireEvent.click(document.querySelector("section li button")!);
    const form = screen.getByRole("form", { name: /^Connect / });
    for (const f of provider.scope) expect(form.querySelector(`[name$=".${f.name}"]`)).toBeNull();
    expect(screen.queryByText("Settings")).toBeNull();
  },
);

it("connects GitHub on one page: a name and a sign-in", async () => {
  oauth.apps = [];
  const onConnect = vi.fn(async () => {});
  render(
    <AddConnection providers={sampleProviders} projects={[]} workspace onClose={() => {}} onConnect={onConnect} />,
  );
  fireEvent.click(system(/GitHub/));
  expect(screen.queryByRole("button", { name: "Next" })).toBeNull();
  typeToken(/access token/i);
  fireEvent.submit(screen.getByRole("form", { name: /Connect GitHub/ }));
  expect(screen.getByRole("button", { name: "Checking…" })).toBeTruthy();
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: Record<string, unknown> }];
  expect(draft.body).not.toHaveProperty("check_scope");
});

it("shows the check's answer when the sign-in is refused", async () => {
  const onConnect = vi.fn(async () => {
    throw new Error("CircleCI refused the sign-in");
  });
  open(onConnect);
  fireEvent.click(system(/CircleCI/));
  typeToken(/API token/);
  fireEvent.submit(screen.getByRole("form", { name: /Connect CircleCI/ }));
  expect(await screen.findByText("CircleCI refused the sign-in")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Connect" })).toBeTruthy();
});

it("says what is missing under the field itself, and takes it back once the field is filled in", async () => {
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/CircleCI/));
  const form = screen.getByRole("form", { name: /Connect CircleCI/ });
  // No browser bubble: it floats over the dialog, away from the field.
  expect((form as HTMLFormElement).noValidate).toBe(true);
  fireEvent.submit(form);
  expect(screen.getByRole("alert").textContent).toMatch(/is required/);
  const token = screen.getByLabelText(/API token/);
  expect(token.getAttribute("aria-invalid")).toBe("true");
  await waitFor(() => expect(document.activeElement).toBe(token));
  expect(onConnect).not.toHaveBeenCalled();
  typeToken(/API token/);
  expect(screen.queryByText(/is required/)).toBeNull();
});

it("keeps a setting with a usual value under Advanced settings, and opens it when its value is wrong", async () => {
  oauth.apps = [];
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/GitHub/));
  const advanced = screen.getByRole("button", { name: "Advanced settings" });
  expect(advanced.getAttribute("aria-expanded")).toBe("false");
  const url = screen.getByLabelText("GitHub API URL");
  fireEvent.change(url, { target: { value: "not a url" } });
  const form = screen.getByRole("form", { name: /Connect GitHub/ });
  fireEvent.submit(form);
  expect(advanced.getAttribute("aria-expanded")).toBe("true");
  expect(onConnect).not.toHaveBeenCalled();
  fireEvent.change(url, { target: { value: "https://git.acme.com/api/v3" } });
  fireEvent.click(advanced);
  next();
  typeToken(/access token/i);
  fireEvent.submit(form);
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: { config: Record<string, string> } }];
  expect(draft.body.config).toEqual({ api_url: "https://git.acme.com/api/v3" });
});

it("encrypts a typed token in the browser and sends only its ref", async () => {
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/CircleCI/));
  const token = screen.getByLabelText(/API token/);
  expect(token.getAttribute("type")).toBe("password");
  fireEvent.change(token, { target: { value: "  circle-token-for-test  " } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect CircleCI/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  expect(sealed).toEqual(["acme-api:circle-token-for-test"]);
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: { credentials: Record<string, unknown> } }];
  expect(JSON.stringify(draft.body)).not.toContain("circle-token-for-test");
  expect(Object.values(draft.body.credentials)).toEqual([{ credential_ref: "sealed-ref" }]);
});

type Popup = { closed: boolean; close: () => void; location: { href: string }; postMessage: ReturnType<typeof vi.fn> };
const fakePopup = (): Popup => ({ closed: false, close: vi.fn(), location: { href: "" }, postMessage: vi.fn() });
const fromGateway = (type: string, source: unknown) => {
  const e = new MessageEvent("message", { origin: "https://gw.example", data: { type } });
  Object.defineProperty(e, "source", { value: source });
  window.dispatchEvent(e);
};
/** Opens GitLab's form and starts the OAuth sign-in in `popup`. */
const startSignIn = async (popup: Popup, onConnect = vi.fn(async () => {})) => {
  vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  open(onConnect);
  fireEvent.click(system(/GitLab/));
  next();
  fireEvent.click(await screen.findByRole("button", { name: "Sign in with GitLab" }));
  await waitFor(() => expect(popup.location.href).toBe("https://gw.example/oauth/start?state=s"));
  return onConnect;
};

it("signs in with OAuth in a popup and sends only the sealed sign-in's ref", async () => {
  const popup = fakePopup();
  const onConnect = vi.fn(async () => {});
  vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  open(onConnect);
  fireEvent.click(system(/GitLab/));
  next();
  // Without a sign-in yet, Connect asks for one.
  fireEvent.submit(await screen.findByRole("form", { name: /Connect GitLab/ }));
  expect(await screen.findByText("Sign in with GitLab first.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Sign in with GitLab" }));
  await waitFor(() => expect(popup.location.href).toBe("https://gw.example/oauth/start?state=s"));
  expect(oauth.started).toEqual(["acme-api:gitlab"]);
  // The gateway's start page asks for the binding; only the popup this dialog opened gets it, and only once.
  fromGateway("locksmith-oauth-ready", window);
  expect(popup.postMessage).not.toHaveBeenCalled();
  fromGateway("locksmith-oauth-ready", popup);
  fromGateway("locksmith-oauth-ready", popup);
  expect(popup.postMessage.mock.calls).toEqual([
    [{ type: "locksmith-oauth-binding", binding: "the-binding" }, "https://gw.example"],
  ]);
  // The popup's last page tells the dialog to read the flow now.
  fromGateway("locksmith-oauth", popup);
  fromGateway("locksmith-oauth", popup);
  expect(await screen.findByText("Signed in to GitLab")).toBeTruthy();
  fireEvent.submit(screen.getByRole("form", { name: /Connect GitLab/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [
    { body: { auth_method: string; credentials: Record<string, unknown> } },
  ];
  expect(draft.body.auth_method).toBe("oauth2");
  expect(draft.body.credentials).toEqual({ token: { credential_ref: "oauth-ref" } });
  vi.restoreAllMocks();
});

it("says why an OAuth sign-in was turned down", async () => {
  oauth.reads = [{ status: "failed", reason: "denied" }];
  const popup = fakePopup();
  await startSignIn(popup);
  fromGateway("locksmith-oauth", popup);
  expect(await screen.findByText("The sign-in was turned down.")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Sign in with GitLab" })).toBeTruthy();
  vi.restoreAllMocks();
});

it("stops waiting when the sign-in window is closed", async () => {
  oauth.reads = [{ status: "pending" }];
  const popup = fakePopup();
  await startSignIn(popup);
  popup.closed = true;
  fromGateway("locksmith-oauth", popup);
  await waitFor(() => expect(oauth.reads).toHaveLength(1));
  fromGateway("locksmith-oauth", popup);
  expect(await screen.findByText("The sign-in window was closed. Try again.")).toBeTruthy();
  vi.restoreAllMocks();
});

it("reads the sign-in again after a server error", async () => {
  oauth.reads = [{ error: 503 }, { status: "done", credential_ref: "oauth-ref" }];
  const popup = fakePopup();
  await startSignIn(popup);
  fromGateway("locksmith-oauth", popup);
  await waitFor(() => expect(oauth.reads).toHaveLength(1));
  expect(screen.queryByText("HTTP 503")).toBeNull();
  fromGateway("locksmith-oauth", popup);
  expect(await screen.findByText("Signed in to GitLab")).toBeTruthy();
  vi.restoreAllMocks();
});

it("keeps the sign-in method the user picked when the OAuth apps answer late", async () => {
  let answer = () => {};
  oauth.appsGate = new Promise((r) => (answer = r));
  open();
  fireEvent.click(system(/GitLab/));
  next();
  expect(await screen.findByLabelText(/Project or personal access token/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText(/Project or personal access token/), { target: { value: "typed" } });
  answer();
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Sign in with" })).toBeTruthy());
  expect(screen.getByLabelText(/Project or personal access token/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Sign in with GitLab" })).toBeNull();
});

it("offers a token instead of OAuth", async () => {
  open();
  fireEvent.click(system(/GitLab/));
  next();
  fireEvent.click(await screen.findByRole("button", { name: "Use a token instead" }));
  expect(screen.getByLabelText(/Project or personal access token/)).toBeTruthy();
});

it("connects Azure Key Vault with a Microsoft sign-in, or with an app registration instead", async () => {
  oauth.apps = ["azure-key-vault"];
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/Azure Key Vault/));
  next();
  expect(await screen.findByRole("button", { name: "Sign in with Microsoft" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Use an app registration instead" }));
  fireEvent.change(screen.getByLabelText(/tenant/), { target: { value: "tenant-1" } });
  fireEvent.change(screen.getByLabelText(/client\) ID/), { target: { value: "app-1" } });
  fireEvent.change(screen.getByLabelText(/Client secret/), { target: { value: "app-secret-for-test" } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect Azure Key Vault/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [{ body: Record<string, unknown> }];
  expect(JSON.stringify(draft.body)).not.toContain("app-secret-for-test");
});

it("shows only the token sign-in when the install has no OAuth app for the provider", async () => {
  oauth.apps = [];
  open();
  fireEvent.click(system(/GitLab/));
  expect(await screen.findByLabelText(/Project or personal access token/)).toBeTruthy();
  await waitFor(() => expect(screen.queryByRole("button", { name: "Sign in with GitLab" })).toBeNull());
  expect(screen.queryByRole("button", { name: "Use a token instead" })).toBeNull();
});

it("connects GitHub by installing the GitHub App and sends only the installation's ref", async () => {
  oauth.apps = ["github"];
  oauth.reads = [{ status: "done", credential_ref: "install-ref" }];
  const popup = fakePopup();
  vi.spyOn(window, "open").mockReturnValue(popup as unknown as Window);
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/GitHub/));
  next();
  fireEvent.click(await screen.findByRole("button", { name: "Install the GitHub App" }));
  await waitFor(() => expect(popup.location.href).toBe("https://gw.example/oauth/start?state=s"));
  expect(oauth.started).toEqual(["acme-api:github"]);
  fromGateway("locksmith-oauth", popup);
  expect(await screen.findByText("Installed on GitHub")).toBeTruthy();
  fireEvent.submit(screen.getByRole("form", { name: /Connect GitHub/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [
    { body: { auth_method: string; credentials: Record<string, unknown> } },
  ];
  expect(draft.body.auth_method).toBe("github-app");
  expect(draft.body.credentials).toEqual({ token: { credential_ref: "install-ref" } });
  vi.restoreAllMocks();
});

it("connects AWS with an IAM role: shows what the role trusts and sends only the role's ARN", async () => {
  aws.setup = {
    available: true,
    principal: "arn:aws:iam::111122223333:role/locksmith-gateway",
    external_id: "org_7Hq2Lm",
    template: "AWSTemplateFormatVersion: 2010-09-09",
    template_url: "https://templates.s3.amazonaws.com/locksmith-sync-role.yaml",
  };
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/AWS Secrets Manager/));
  fireEvent.change(screen.getByLabelText("Region"), { target: { value: "eu-west-1" } });
  next();
  expect(await screen.findByLabelText("Trusted principal")).toHaveProperty(
    "value",
    "arn:aws:iam::111122223333:role/locksmith-gateway",
  );
  expect(screen.getByLabelText("External ID")).toHaveProperty("value", "org_7Hq2Lm");
  const link = screen.getByRole("link", { name: "Create the role in AWS" }).getAttribute("href")!;
  const params = new URLSearchParams(link.split("#/stacks/quickcreate?")[1]);
  expect(params.get("param_ExternalId")).toBe("org_7Hq2Lm");
  expect(params.get("param_TrustedPrincipal")).toBe("arn:aws:iam::111122223333:role/locksmith-gateway");
  expect(params.get("param_Service")).toBe("secretsmanager");
  expect(params.get("templateURL")).toBe("https://templates.s3.amazonaws.com/locksmith-sync-role.yaml");
  expect(screen.queryByLabelText(/Secret access key/)).toBeNull();
  next();
  fireEvent.change(screen.getByLabelText(/Role ARN/), {
    target: { value: "arn:aws:iam::444455556666:role/locksmith-sync" },
  });
  fireEvent.submit(screen.getByRole("form", { name: /Connect AWS Secrets Manager/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [
    { body: { auth_method: string; credentials: Record<string, unknown> } },
  ];
  expect(draft.body.auth_method).toBe("aws-role");
  expect(draft.body.credentials).toEqual({ role_arn: { text: "arn:aws:iam::444455556666:role/locksmith-sync" } });
  expect(sealed).toEqual([]);
});

it("connects Google Cloud without a key: shows the account's name and whom it trusts, and sends only its email", async () => {
  gcp.setup = {
    available: true,
    principal: "gateway@locksmith-test.iam.gserviceaccount.com",
    account_id: "locksmith-1a2b3c4d5e",
  };
  const onConnect = vi.fn(async () => {});
  open(onConnect);
  fireEvent.click(system(/Google Cloud Secret Manager/));
  next();
  expect(await screen.findByLabelText("Service account ID")).toHaveProperty("value", "locksmith-1a2b3c4d5e");
  const trust = screen.getByTestId("gcp-service-account-trust").textContent!;
  expect(trust).toContain("gcloud iam service-accounts create locksmith-1a2b3c4d5e");
  expect(trust).toContain("serviceAccount:gateway@locksmith-test.iam.gserviceaccount.com");
  expect(screen.queryByLabelText(/Service account key/)).toBeNull();
  const email = "locksmith-1a2b3c4d5e@acme-production.iam.gserviceaccount.com";
  next();
  fireEvent.change(screen.getByLabelText(/Service account email/), { target: { value: email } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect Google Cloud/ }));
  await waitFor(() => expect(onConnect).toHaveBeenCalled());
  const [draft] = onConnect.mock.calls[0] as unknown as [
    { body: { auth_method: string; credentials: Record<string, unknown> } },
  ];
  expect(draft.body.auth_method).toBe("gcp-impersonation");
  expect(draft.body.credentials).toEqual({ service_account_email: { text: email } });
  expect(sealed).toEqual([]);
});

it("offers only the key file when the gateway has no Google identity", async () => {
  open();
  fireEvent.click(system(/Google Cloud Secret Manager/));
  expect(await screen.findByLabelText(/Service account key/)).toBeTruthy();
  await waitFor(() => expect(screen.queryByLabelText("Sign in with")).toBeNull());
});

it("offers only the access key when the gateway has no AWS identity", async () => {
  open();
  fireEvent.click(system(/AWS Secrets Manager/));
  expect(await screen.findByLabelText(/Secret access key/)).toBeTruthy();
  await waitFor(() => expect(screen.queryByLabelText("Sign in with")).toBeNull());
  expect(screen.queryByLabelText("Trusted principal")).toBeNull();
});

it("a company without a mark shows its own initials in a window's header", () => {
  const { container } = render(companyIcon("aws-secrets-manager"));
  expect(container.textContent).toBe("AS");
});

it("takes back the name's message when another project fills the name in again", () => {
  render(
    <AddConnection
      providers={sampleProviders}
      projects={["acme-api", "billing"]}
      onClose={() => {}}
      onConnect={vi.fn(async () => {})}
    />,
  );
  fireEvent.click(system(/Vercel/));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "" } });
  fireEvent.submit(screen.getByRole("form", { name: /Connect Vercel/ }));
  expect(screen.getByText("Name is required.")).toBeTruthy();
  fireEvent.click(screen.getByRole("combobox", { name: "Project" }));
  fireEvent.click(screen.getByRole("option", { name: "billing" }));
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Vercel for billing");
  expect(screen.queryByText("Name is required.")).toBeNull();
});
