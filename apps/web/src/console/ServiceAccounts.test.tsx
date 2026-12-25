import { act, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { changed } from "./live-updates";
import { accounts, github } from "./service-accounts-data";
import { goTo, openConsole, page, pickAction, rowOf } from "./test-console";

type User = Awaited<ReturnType<typeof openConsole>>["user"];
const choose = async (user: User, box: HTMLElement, name: string, option: string) => {
  await user.click(within(box).getByRole("combobox", { name }));
  await user.click(await screen.findByRole("option", { name: option }));
};

test("an account is made for no platform, then signs in from more than one", async () => {
  const { user } = await openConsole("#/service-accounts");
  await user.click(await page().findByRole("button", { name: "New service account" }));
  let form = await screen.findByRole("dialog");
  expect(within(form).queryByText("Platform")).toBeNull();
  await user.type(within(form).getByLabelText(/^Name/), "shop deploy");
  await choose(user, form, "Environment", "production");
  await user.click(within(form).getByRole("button", { name: "Create service account" }));

  expect(await page().findByText(/No OIDC trusts/)).toBeTruthy();
  expect(rowOf("All secrets").textContent).toContain("production");

  await user.click(page().getByRole("button", { name: "Add OIDC trust" }));
  form = await screen.findByRole("dialog");
  // Nothing is assumed about where the job runs.
  expect(within(form).queryByLabelText(/^Repository/)).toBeNull();
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  expect(within(form).getByText("Choose where the job runs.")).toBeTruthy();
  await choose(user, form, "Platform", "GitHub Actions");
  // The repository alone is not enough.
  await user.type(within(form).getByLabelText(/^Repository$|^Repository\s*\*/), "acme/shop");
  await user.type(within(form).getByLabelText(/^Repository ID/), "712345678");
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  expect(within(form).getByText(/environment, a branch or both/)).toBeTruthy();
  // The form moves to the field in error first.
  await waitFor(() => expect(document.activeElement).toBe(within(form).getByLabelText(/^GitHub environment/)));
  await user.type(within(form).getByLabelText(/^Branch/), "main");
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  const setup = await screen.findByRole("dialog", { name: "Set up acme/shop" });
  expect(setup.textContent).toContain("--env production");
  await user.click(within(setup).getByRole("button", { name: "Done" }));
  // A branch alone cannot read the production secrets this account has, and the page says so.
  expect(rowOf("acme/shop").textContent).toContain("Cannot read production secrets");

  await user.click(page().getByRole("button", { name: "Add OIDC trust" }));
  form = await screen.findByRole("dialog");
  await choose(user, form, "Platform", "Other OIDC issuer");
  await user.type(within(form).getByLabelText(/^Issuer/), "https://oidc.example.com");
  await user.type(within(form).getByLabelText(/^Subject/), "job:deploy");
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  await user.click(
    within(await screen.findByRole("dialog", { name: "Set up job:deploy" })).getByRole("button", { name: "Done" }),
  );
  expect(rowOf("job:deploy").textContent).not.toContain("Cannot read");
  expect(rowOf("acme/shop")).toBeTruthy();
});

test("a half-made account does not stay when its access is refused", async () => {
  const { user } = await openConsole("#/service-accounts");
  const give = accounts.give;
  accounts.give = () => Promise.reject(new Error("This change needs a code."));
  try {
    await user.click(await page().findByRole("button", { name: "New service account" }));
    const form = await screen.findByRole("dialog");
    await user.type(within(form).getByLabelText(/^Name/), "refused");
    await user.click(within(form).getByRole("button", { name: "Create service account" }));
    expect(await within(form).findByText("This change needs a code.")).toBeTruthy();
    expect((await accounts.list()).some((a) => a.name === "refused")).toBe(false);
  } finally {
    accounts.give = give;
  }
});

test("pause, resume, rename and delete from the list", async () => {
  const { user } = await openConsole("#/service-accounts");
  await page().findByText("nightly report");
  expect(rowOf("nightly report").textContent).toMatch(/(59|60)d ago|2 months ago/);
  expect(rowOf("nightly report").textContent).toContain("Never");
  const menu = (name: string) => page().getByRole("button", { name: `Actions for ${name}` });
  await pickAction(user, menu("nightly report"), "Resume");
  await waitFor(() => expect(rowOf("nightly report").textContent).toContain("Active"));
  await pickAction(user, menu("nightly report"), "Pause");
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Pause" }));
  await waitFor(() => expect(rowOf("nightly report").textContent).toContain("Paused"));

  await pickAction(user, menu("nightly report"), "Rename");
  const form = await screen.findByRole("dialog");
  const name = within(form).getByLabelText(/^Name/);
  await user.clear(name);
  await user.type(name, "weekly report");
  await user.click(within(form).getByRole("button", { name: "Rename" }));
  await page().findByText("weekly report");

  await pickAction(user, menu("weekly report"), "Delete");
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(page().queryByText("weekly report")).toBeNull());
});

test("an account's page adds and removes trusts and access", async () => {
  const { user } = await openConsole("#/service-accounts/svc_shop");
  await user.click(await page().findByRole("button", { name: "Add OIDC trust" }));
  let form = await screen.findByRole("dialog");
  await choose(user, form, "Platform", "GitLab CI/CD");
  await user.type(within(form).getByLabelText(/^Project ID/), "42");
  await user.type(within(form).getByLabelText(/^Branch/), "main");
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  const setup = await screen.findByRole("dialog", { name: "Set up Project 42" });
  expect(setup.textContent).toContain("id_tokens");
  await user.click(within(setup).getByRole("button", { name: "Done" }));
  await pickAction(user, page().getByRole("button", { name: "Actions for Project 42" }), "Remove");
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(page().queryByText("Project 42")).toBeNull());

  await user.click(page().getByRole("button", { name: "Give access" }));
  form = await screen.findByRole("dialog");
  await choose(user, form, "Environment", "development");
  await user.click(within(form).getByRole("switch", { name: "Include restricted secrets" }));
  await user.click(within(form).getByRole("button", { name: "Give access" }));
  await waitFor(() => expect(rowOf("development").textContent).toContain("Included"));
  await pickAction(user, page().getByRole("button", { name: /Actions for All secrets in .* development/ }), "Remove");
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(page().queryByText("Included")).toBeNull());
});

test("a Terraform workspace signs in for one phase, and its setup names the provider's setting", async () => {
  const { user } = await openConsole("#/service-accounts/svc_shop");
  await user.click(await page().findByRole("button", { name: "Add OIDC trust" }));
  const form = await screen.findByRole("dialog");
  await choose(user, form, "Platform", "HCP Terraform");
  await user.type(within(form).getByLabelText(/^Organization ID/), "acme");
  await user.type(within(form).getByLabelText(/^Workspace ID/), "ws-b2");
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  expect(within(form).getByText("Enter the ID that starts with org-.")).toBeTruthy();
  expect(within(form).getByText("Choose plan or apply.")).toBeTruthy();
  await user.clear(within(form).getByLabelText(/^Organization ID/));
  await user.type(within(form).getByLabelText(/^Organization ID/), "org-a1");
  await choose(user, form, "Run phase", "Apply");
  await user.click(within(form).getByRole("button", { name: "Add trust" }));
  const setup = await screen.findByRole("dialog", { name: "Set up ws-b2 (apply)" });
  expect(setup.textContent).toMatch(/apply_trust = "lst_/);
  expect(setup.textContent).toContain("TFC_WORKLOAD_IDENTITY_AUDIENCE");
  expect(within(setup).getByLabelText("Audience of the token")).toBeTruthy();
});

test("a repository and its environment are picked from a GitHub connection, and can still be typed", async () => {
  const { repositories, environments } = github;
  github.repositories = async () => [
    { id: "7", name: "acme/shop", connectionId: "con_1" },
    { id: "8", name: "acme/web", connectionId: "con_1" },
  ];
  github.environments = async (r) => (r.name === "acme/shop" ? ["production", "staging"] : []);
  try {
    const { user } = await openConsole("#/service-accounts/svc_shop");
    await user.click(await page().findByRole("button", { name: "Add OIDC trust" }));
    const form = await screen.findByRole("dialog");
    await choose(user, form, "Platform", "GitHub Actions");
    await within(form).findByRole("combobox", { name: "Repository" });
    await user.click(within(form).getByRole("button", { name: "Add trust" }));
    expect(within(form).getByText("Choose a repository.")).toBeTruthy();
    // A repository with no environments: the name is typed.
    await choose(user, form, "Repository", "acme/web");
    expect(within(form).getByRole("textbox", { name: /GitHub environment/ })).toBeTruthy();
    await choose(user, form, "Repository", "acme/shop");
    await within(form).findByRole("combobox", { name: "GitHub environment" });
    await choose(user, form, "GitHub environment", "staging");
    await user.click(within(form).getByRole("button", { name: "Add trust" }));
    const setup = await screen.findByRole("dialog", { name: "Set up acme/shop" });
    await user.click(within(setup).getByRole("button", { name: "Done" }));
    const trust = (await accounts.trusts("svc_shop")).at(-1)!.trusted;
    expect(trust).toMatchObject({ repository: "acme/shop", repository_id: "7", environment: "staging" });

    await user.click(page().getByRole("button", { name: "Add OIDC trust" }));
    await choose(user, await screen.findByRole("dialog"), "Platform", "GitHub Actions");
    await user.click(await screen.findByRole("button", { name: "Type it" }));
    expect(screen.getByLabelText(/^Repository ID/)).toBeTruthy();
  } finally {
    Object.assign(github, { repositories, environments });
  }
});

test("a list that comes late never hides what was typed", async () => {
  const { repositories, environments } = github;
  let repos!: (all: Awaited<ReturnType<typeof repositories>>) => void;
  let envs!: (all: string[]) => void;
  github.repositories = () => new Promise((r) => (repos = r));
  github.environments = () => new Promise((r) => (envs = r));
  const shop = { id: "7", name: "acme/shop", connectionId: "con_1" };
  try {
    const { user } = await openConsole("#/service-accounts/svc_shop");
    await user.click(await page().findByRole("button", { name: "Add OIDC trust" }));
    const form = await screen.findByRole("dialog");
    await choose(user, form, "Platform", "GitHub Actions");
    await user.type(within(form).getByLabelText(/^Repository ID/), "99");
    await act(async () => repos([shop]));
    expect(within(form).getByLabelText<HTMLInputElement>(/^Repository ID/).value).toBe("99");
    // Another platform and back starts again, with the list.
    await choose(user, form, "Platform", "GitLab CI/CD");
    await choose(user, form, "Platform", "GitHub Actions");
    await choose(user, form, "Repository", "acme/shop");
    await user.type(within(form).getByLabelText(/^GitHub environment/), "live");
    await act(async () => envs(["production"]));
    expect(within(form).getByLabelText<HTMLInputElement>(/^GitHub environment/).value).toBe("live");
  } finally {
    Object.assign(github, { repositories, environments });
  }
});

test("what another admin changes shows on the open list and page", async () => {
  await openConsole("#/service-accounts");
  await page().findByText("acme-api deploy");
  const late = { timeout: 3_000 };
  try {
    await accounts.pause("svc_shop", true);
    changed("access");
    await waitFor(() => expect(rowOf("acme-api deploy").textContent).toContain("Paused"), late);
    await goTo("#/service-accounts/svc_shop");
    await page().findByText("Paused");
    await accounts.pause("svc_shop", false);
    changed("access");
    await waitFor(() => expect(page().queryByText("Paused")).toBeNull(), late);
  } finally {
    await accounts.pause("svc_shop", false);
  }
});

test("an account that is gone says so", async () => {
  await openConsole("#/service-accounts/svc_nobody");
  expect(await page().findByText("This service account isn't here")).toBeTruthy();
  await goTo("#/home");
});
