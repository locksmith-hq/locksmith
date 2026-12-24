import { screen, waitFor, within } from "@testing-library/react";
import { beforeAll, expect, test, vi } from "vitest";
import { fakeApi, page as listOf, Refused } from "./test-api";

// The console connected to an API: what a user does on a page has to reach the API under the API's own ids, and a
// refusal has to leave the page as it was. The WebAssembly sealer is exercised in packages/seal; here it is a stand-in.
vi.mock("@locksmith/seal", () => ({
  newBindRef: () => "bind-1",
  sealValue: vi.fn(async (i: { secretRef: string }) => ({ ciphertext: `sealed:${i.secretRef}`, wrapped_dek: "wd" })),
  newShareLink: async () => ({ key: "k".repeat(43), publicKey: "link-pk", lookup: "lookup-1" }),
  sealShare: vi.fn(async () => ({ ciphertext: "sealed-share", wrapped_dek: "wd" })),
}));

const at = "2026-11-01T00:00:00Z";
const secrets = "/v1/projects/prj_1/environments/env_dev/secrets";
let api: ReturnType<typeof fakeApi>;
let t: typeof import("./test-console");

beforeAll(async () => {
  vi.stubEnv("VITE_SEAL_VERIFYING_KEY", "vk");
  api = fakeApi({
    "GET /v1/projects/prj_1/environments/:env/seal-key": { key_ref: "key-1", environment_id: "env_dev" },
    [`POST ${secrets}`]: { id: "sec_new", name: "API_KEY", seal_ref: "seal-ref-new" },
    [`GET ${secrets}/:id`]: { id: "sec_1", name: "DB_URL", seal_ref: "seal-ref-1" },
    [`POST ${secrets}/:id/sealed-versions`]: (a: { body: unknown }) => a.body,
    [`GET ${secrets}/:id/versions`]: listOf([
      { version: 1, created_at: at },
      { version: 2, created_at: at },
    ]),
    [`GET ${secrets}/:id/usages`]: listOf(),
  });
  const { load } = await import("./live");
  const { createClient } = await import("@locksmith/control-plane-client");
  const org = { id: "org_1", name: "Acme", role: "owner", personal: false };
  await load(createClient("org_1", ""), "current", { name: "Ada", email: "ada@example.com" }, {
    orgs: [org],
    chosen: org,
  } as never);
  t = await import("./test-console");
}, 60_000);

const menuOf = (text: string) => within(t.rowOf(text)).getByRole("button", { name: /Actions/ });
const confirm = async (user: { click: (e: Element) => Promise<void> }, name: string | RegExp) => {
  const ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name }));
};

test("a new secret's value is sealed before it leaves the browser", async () => {
  const { user } = await t.openConsole("#/secrets/shop/secrets/development");
  await user.click(t.page().getByRole("button", { name: "Add secret" }));
  const form = await screen.findByRole("form", { name: "Add secret" });
  await user.type(within(form).getByLabelText("Name"), "api key");
  await user.type(form.querySelector("textarea")!, "canary-value-1234567890");
  await user.click(within(form).getByRole("button", { name: "Save secret" }));
  await waitFor(() => expect(t.rowOf("API_KEY")).toBeInTheDocument());

  expect(api.to("POST", secrets)[0]!.body).toEqual({ name: "API_KEY" });
  expect(api.to("POST", `${secrets}/sec_new/sealed-versions`)[0]!.body).toMatchObject({
    version: 1,
    key_ref: "key-1",
    ciphertext: "sealed:seal-ref-new",
  });
  expect(JSON.stringify(api.asked.map((a) => a.body))).not.toContain("canary-value");
});

test("a cloud role is added with no value and says what AWS and Google Cloud must trust", async () => {
  api.answers["GET /v1/integrations/aws-role"] = { available: true, external_id: "org_1", template: "" };
  api.answers[`POST ${secrets}`] = { id: "sec_role", name: "AWS_DEPLOY", cloud_role: true };
  api.answers[`GET ${secrets}/:id/aws-role`] = {
    available: true,
    principal: "arn:aws:iam::111122223333:role/gateway",
    external_id: "sec_role",
    template: "Resources: {}",
  };
  api.answers[`GET ${secrets}/:id/gcp-access`] = {
    available: true,
    issuer: "https://gateway.test/v1/workload/org_1",
    subject: "sec_role",
  };
  const { user } = await t.openConsole("#/secrets/shop/secrets/development");
  await user.click(await screen.findByRole("button", { name: "Add cloud role" }));
  const form = await screen.findByRole("form", { name: "Add a cloud role" });
  // A refusal is said in the form, and nothing is added.
  const made = api.answers[`POST ${secrets}`];
  api.answers[`POST ${secrets}`] = () => new Refused(403, "about:blank", "Project admins only");
  await user.type(within(form).getByLabelText("Name"), "aws deploy");
  await user.click(within(form).getByRole("button", { name: "Add role" }));
  expect(await within(form).findByText(/Project admins only/)).toBeInTheDocument();
  api.answers[`POST ${secrets}`] = made;
  await user.click(within(form).getByRole("button", { name: "Add role" }));

  expect(await screen.findByLabelText("External ID")).toHaveValue("sec_role");
  expect(screen.getByLabelText("Trusted principal")).toHaveValue("arn:aws:iam::111122223333:role/gateway");
  await user.click(screen.getByRole("radio", { name: "Google Cloud" }));
  expect(screen.getByLabelText("Issuer")).toHaveValue("https://gateway.test/v1/workload/org_1");
  expect(screen.getByTestId("gcp-access-trust")).toHaveTextContent('/subject/sec_role"');
  expect(api.to("POST", secrets).at(-1)!.body).toEqual({ name: "AWS_DEPLOY", cloud_role: true });
  expect(t.rowOf("AWS_DEPLOY")).toHaveTextContent("Cloud role");
  await user.click(menuOf("AWS_DEPLOY"));
  expect(await screen.findByRole("menuitem", { name: "Delete" })).toBeInTheDocument();
  expect(screen.queryByRole("menuitem", { name: "New version" })).toBeNull();
  expect(screen.queryByRole("menuitem", { name: "Share by link" })).toBeNull();
  await user.keyboard("{Escape}");
  api.answers[`POST ${secrets}`] = { id: "sec_new", name: "API_KEY", seal_ref: "seal-ref-new" };
});

test("a refused deletion keeps the secret on the page and says why", async () => {
  api.answers[`DELETE ${secrets}/:id`] = () => new Refused(403, "about:blank", "Only an admin may delete it");
  const { user } = await t.openConsole("#/secrets/shop/secrets/development");
  await t.pickAction(user, menuOf("DB_URL"), "Delete");
  const ask = await screen.findByRole("alertdialog");
  await user.type(within(ask).getByRole("textbox"), "DB_URL");
  await user.click(within(ask).getByRole("button", { name: "Delete secret" }));
  expect(await screen.findByText(/Only an admin may delete it/)).toBeInTheDocument();
  expect(api.to("DELETE", `${secrets}/sec_1`)).toHaveLength(1);
});

test("a new version is sealed to the secret's own reference, one number up", async () => {
  const { user } = await t.openConsole("#/secrets/shop/secrets/development");
  await t.pickAction(user, menuOf("DB_URL"), "New version");
  const form = await screen.findByRole("form", { name: "New version of DB_URL" });
  await user.type(form.querySelector("textarea")!, "canary-value-0987654321");
  await user.click(within(form).getByRole("button", { name: "Save v3" }));
  await waitFor(() => expect(t.rowOf("DB_URL").textContent).toContain("v3"));
  expect(api.to("POST", `${secrets}/sec_1/sealed-versions`)[0]!.body).toMatchObject({
    version: 3,
    ciphertext: "sealed:seal-ref-1",
  });
});

test("a service agent's access key is shown once and kept nowhere on the page", async () => {
  api.answers["POST /v1/agents/agt_1/enrollment-secret"] = { enrollment_secret: "enroll-canary-1" };
  const { user } = await t.openConsole("#/access/agents/ci");
  await user.click(await screen.findByRole("button", { name: "Reset access key" }));
  await confirm(user, "Reset access key");
  expect(await screen.findByText("Connect ci now")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "I have copied it" }));
  expect(document.body.innerHTML).not.toContain("enroll-canary-1");
});

test("a member's role changes only when the API agrees", async () => {
  api.answers["PATCH /v1/orgs/current/members/usr_bo"] = () => new Refused(403, "about:blank", "Owners only");
  const { user } = await t.openConsole("#/members");
  const role = () => within(t.rowOf("bo@")).getByRole("combobox");
  await user.click(role());
  await user.click(await screen.findByRole("option", { name: "Admin" }));
  expect(await screen.findByText(/Owners only/)).toBeInTheDocument();
  expect(role()).toHaveTextContent("Member");
  api.answers["PATCH /v1/orgs/current/members/usr_bo"] = undefined;
  await user.click(role());
  await user.click(await screen.findByRole("option", { name: "Admin" }));
  await waitFor(() => expect(role()).toHaveTextContent("Admin"));
  expect(api.to("PATCH", "/v1/orgs/current/members/usr_bo").at(-1)!.body).toEqual({ role: "admin" });
});

test("pausing the agents is the server's to say", async () => {
  api.answers["PUT /v1/orgs/current/agent-pause"] = (a: { body: unknown }) => a.body;
  const { user } = await t.openConsole("#/access/sessions");
  await user.click(t.page().getByRole("button", { name: "Pause agents" }));
  if (screen.queryByRole("alertdialog")) await confirm(user, /Pause/);
  expect(await screen.findByText("Agents paused")).toBeInTheDocument();
  expect(api.to("PUT", "/v1/orgs/current/agent-pause")[0]!.body).toEqual({ paused: true });
  await user.click(screen.getAllByRole("button", { name: "Resume agents" })[0]!);
  await waitFor(() => expect(screen.queryByText("Agents paused")).toBeNull());
});

test("a project is made with the environments the API gave it", async () => {
  api.answers["POST /v1/projects"] = { id: "prj_2", name: "mobile" };
  api.answers["GET /v1/projects/prj_2/environments"] = listOf([
    { id: "env_x", project_id: "prj_2", name: "preview", production: false },
  ]);
  const { user } = await t.openConsole("#/projects/new");
  const dialog = await screen.findByRole("dialog", { name: "New project" });
  await user.type(within(dialog).getByLabelText("Name"), "mobile");
  await user.click(within(dialog).getByRole("button", { name: "Create project" }));
  expect(await t.page().findByText(/No secrets in preview yet/)).toBeInTheDocument();
});

test("a project keeps its name when the API refuses the new one", async () => {
  api.answers["PATCH /v1/projects/prj_1"] = () => new Refused(409, "about:blank", "That name is taken");
  const { user } = await t.openConsole("#/projects/shop/settings");
  const name = await t.page().findByRole("textbox", { name: "Name" });
  await user.clear(name);
  await user.type(name, "store");
  await user.click(t.page().getAllByRole("button", { name: "Save" })[0]!);
  expect(await screen.findByText(/That name is taken/)).toBeInTheDocument();
  expect(location.hash).toBe("#/projects/shop/settings");
});
