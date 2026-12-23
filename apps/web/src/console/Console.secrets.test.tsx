import { screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, test } from "vitest";
import { openConsole, page, pickAction, rowOf } from "./test-console";

// The project opened last is remembered, and would be in scope for the next test.
beforeEach(() => localStorage.clear());

const actionsOf = (secret: string) => within(rowOf(secret)).getByRole("button", { name: /Actions/ });

test("a new secret is saved under a clean name, and its value leaves the page at once", async () => {
  const { user, container } = await openConsole("#/secrets/acme-web/secrets/staging");
  await user.click(page().getByRole("button", { name: "Add secret" }));
  const form = await screen.findByRole("form", { name: "Add secret" });
  await user.type(within(form).getByLabelText("Name"), "resend api-key");
  expect(within(form).getByText("RESEND_API_KEY")).toBeInTheDocument();
  await user.type(form.querySelector("textarea")!, "canary-value-1234567890");
  await user.click(within(form).getByRole("button", { name: "Save secret" }));

  await waitFor(() => expect(rowOf("RESEND_API_KEY").textContent).toContain("v1"));
  expect(screen.queryByRole("form", { name: "Add secret" })).toBeNull();
  expect(container.ownerDocument.body.innerHTML).not.toContain("canary-value-1234567890");
});

test("a name already used in the environment is refused before a value is typed", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/production");
  await user.click(page().getByRole("button", { name: "Add secret" }));
  const form = await screen.findByRole("form", { name: "Add secret" });
  await user.type(within(form).getByLabelText("Name"), "database_url");
  expect(form.textContent).toContain("production already has DATABASE_URL");
  expect(within(form).getByRole("button", { name: "Save secret" })).toBeDisabled();
  // The way on: a new version of the secret that has the name.
  await user.click(within(form).getByRole("button", { name: "Add a new version" }));
  expect(await screen.findByRole("form", { name: "New version of DATABASE_URL" })).toBeInTheDocument();
  expect(screen.queryByRole("form", { name: "Add secret" })).toBeNull();
});

test("a new version needs a value, then becomes the current one", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/production");
  expect(rowOf("OPENAI_API_KEY").textContent).toContain("v7");
  await pickAction(user, actionsOf("OPENAI_API_KEY"), "New version");
  const form = await screen.findByRole("form", { name: "New version of OPENAI_API_KEY" });
  await user.click(within(form).getByRole("button", { name: "Save v8" }));
  expect(form.textContent).toContain("Paste the new value first.");
  await user.type(form.querySelector("textarea")!, "canary-value-0987654321");
  await user.click(within(form).getByRole("button", { name: "Save v8" }));
  await waitFor(() => expect(rowOf("OPENAI_API_KEY").textContent).toContain("v8"));
  expect(document.body.innerHTML).not.toContain("canary-value-0987654321");
});

test("restoring an old version puts it on top as a new one", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/production");
  await user.click(within(rowOf("GITHUB_DEPLOY_TOKEN")).getByRole("button", { name: "GITHUB_DEPLOY_TOKEN" }));
  await user.click((await page().findAllByRole("button", { name: /Restore/ }))[0]!);
  const dialog = await screen.findByRole("dialog");
  expect(dialog.textContent).toContain("Restore v2 of GITHUB_DEPLOY_TOKEN");
  await user.click(within(dialog).getByRole("button", { name: "Restore as v4" }));
  await waitFor(() => expect(rowOf("GITHUB_DEPLOY_TOKEN").textContent).toContain("v4"));
});

test("a secret is deleted only after its name is typed", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/production");
  await pickAction(user, actionsOf("SENTRY_AUTH_TOKEN"), "Delete");
  const dialog = await screen.findByRole("alertdialog");
  const confirm = within(dialog).getByRole("button", { name: "Delete secret" });
  expect(confirm).toBeDisabled();
  await user.type(within(dialog).getByRole("textbox"), "SENTRY_AUTH_TOKEN");
  await user.click(confirm);
  await waitFor(() => expect(() => rowOf("SENTRY_AUTH_TOKEN")).toThrow());
});

test("a restricted secret is marked, and opens to the project again", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/staging");
  await pickAction(user, actionsOf("DATABASE_URL"), "Restrict");
  await waitFor(() => expect(within(rowOf("DATABASE_URL")).getByText("Restricted")).toBeInTheDocument());
  await pickAction(user, actionsOf("DATABASE_URL"), "Open to the project");
  await waitFor(() => expect(within(rowOf("DATABASE_URL")).queryByText("Restricted")).toBeNull());
});

test("the environment filter and the search choose the secrets shown", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/production");
  await user.click(page().getByRole("button", { name: /^Environment: production/ }));
  await user.click(await screen.findByRole("menuitem", { name: /^staging/ }));
  await waitFor(() => expect(location.hash).toBe("#/secrets/acme-api/secrets/staging"));
  await user.type(page().getByRole("searchbox"), "nothing-like-it");
  expect(page().getByText(/No secret matches/)).toBeInTheDocument();
});

test("a project opens on an environment that is not production", async () => {
  await openConsole("#/secrets/acme-api");
  expect(page().getByRole("button", { name: /^Environment: development/ })).toBeInTheDocument();
});

test("every secret the viewer can see is listed, searched by project too", async () => {
  const { user } = await openConsole("#/secrets");
  await user.type(page().getByRole("searchbox"), "billing/");
  const rows = page().getAllByRole("row").slice(1);
  expect(rows.length).toBeGreaterThan(0);
  for (const r of rows) expect(r.textContent).toContain("billing");
  await pickAction(user, within(rows[0]!).getByRole("button", { name: /Actions/ }), "Open");
  await waitFor(() => expect(location.hash).toContain("#/secrets/billing/secrets/"));
});

test("a project's Access page finds a grant and revokes it", async () => {
  const { user } = await openConsole("#/secrets/acme-api/access");
  await user.type(page().getByRole("searchbox"), "review-bot");
  const row = rowOf("review-bot");
  await pickAction(user, within(row).getByRole("button", { name: /Actions/ }), "Revoke");
  const dialog = await screen.findByRole("alertdialog");
  expect(dialog.textContent).toContain("Revoke review-bot's access to OPENAI_API_KEY?");
  await user.click(within(dialog).getByRole("button", { name: "Revoke" }));
  await page().findByText("No access matches these filters");
  await user.click(page().getByRole("button", { name: "Clear filters" }));
  expect(rowOf("ci-deploy")).toBeInTheDocument();
});

test("a project that does not exist says so instead of showing another one", async () => {
  await openConsole("#/secrets/no-such-project");
  expect(page().getByText(/There is no project named no-such-project/)).toBeInTheDocument();
});
