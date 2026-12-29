import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { Page, useCount } from "./index";

const environment = (id: string, name: string) => ({
  id,
  name,
  production: false,
});
const secret = (id: string, name: string, environment_id = "env_dev", project_id = "prj_api", decoy = false) => ({
  id,
  name,
  environment_id,
  project_id,
  decoy,
});
let answers: Record<string, unknown>;

beforeEach(() => {
  answers = {
    "/v1/projects": {
      items: [
        { id: "prj_empty", name: "empty" },
        { id: "prj_api", name: "acme-api" },
        { id: "prj_web", name: "acme-web" },
      ],
    },
    "/v1/projects/prj_empty/environments": { items: [environment("env_e", "development")] },
    "/v1/projects/prj_api/environments": {
      items: [environment("env_dev", "development"), environment("env_prod", "production")],
    },
    "/v1/projects/prj_web/environments": { items: [environment("env_web", "preview")] },
    "/v1/secrets": {
      items: [
        secret("sec_1", "STRIPE_KEY"),
        secret("sec_2", "GITHUB_TOKEN"),
        secret("sec_3", "DATABASE_URL", "env_prod"),
        secret("sec_4", "OLD_TOKEN"),
        secret("sec_5", "AWS_DECOY", "env_dev", "prj_api", true),
        secret("sec_6", "SENTRY_TOKEN", "env_web", "prj_web"),
      ],
    },
  };
  mockIPC(
    (_, args) => {
      const body = answers[(args as { path: string }).path.split("?")[0]!];
      return body
        ? { status: 200, body: JSON.stringify(body) }
        : { status: 503, body: JSON.stringify({ title: "Locksmith is starting" }) };
    },
    { shouldMockEvents: true },
  );
});
afterEach(async () => {
  cleanup();
  await new Promise((r) => setTimeout(r)); // listeners are taken off a moment after unmount
  clearMocks();
});

const rows = async (name: string) =>
  within(await screen.findByRole("region", { name }))
    .getAllByRole("listitem")
    .map((r) => r.textContent);

test("lists the names of the secrets by environment, and nothing else about them", async () => {
  render(<Page />);
  // A decoy is not listed.
  expect(await rows("development")).toEqual(["GITHUB_TOKEN", "OLD_TOKEN", "STRIPE_KEY"]);
  expect(await rows("production")).toEqual(["DATABASE_URL"]);
});

test("search finds a secret by part of its name, or says there is none", async () => {
  render(<Page />);
  const search = await screen.findByRole("searchbox", { name: "Search secrets" });
  await userEvent.type(search, "github");
  expect(await rows("development")).toEqual(["GITHUB_TOKEN"]);
  expect(screen.queryByRole("region", { name: "production" })).toBeNull();
  await userEvent.type(search, "xyz");
  expect(await screen.findByText("No secret has that name")).toBeVisible();
});

test("opens on a project with secrets, and shows another", async () => {
  render(<Page />);
  const project = await screen.findByRole("combobox", { name: "Project" });
  expect(project).toHaveTextContent("acme-api");
  await userEvent.click(project);
  await userEvent.click(await screen.findByRole("option", { name: "acme-web" }));
  expect(await rows("preview")).toEqual(["SENTRY_TOKEN"]);
  await userEvent.click(project);
  await userEvent.click(await screen.findByRole("option", { name: "empty" }));
  expect(await screen.findByText("No secrets in this project")).toBeVisible();
});

test("shows one environment of the project, and all of them again in another project", async () => {
  render(<Page />);
  await rows("development");
  const pick = async (what: string, name: string) => {
    await userEvent.click(screen.getByRole("combobox", { name: what }));
    await userEvent.click(await screen.findByRole("option", { name }));
  };
  const environment = screen.getByRole("combobox", { name: "Environment" });
  expect(environment).toHaveTextContent("All environments");
  await pick("Environment", "production");
  expect(await rows("production")).toEqual(["DATABASE_URL"]);
  expect(screen.queryByRole("region", { name: "development" })).toBeNull();
  await userEvent.type(screen.getByRole("searchbox"), "github");
  expect(await screen.findByText("No secret has that name")).toBeVisible();
  await userEvent.clear(screen.getByRole("searchbox"));

  await pick("Project", "empty");
  expect(await screen.findByText("No secrets in this project")).toBeVisible();
  expect(environment).toHaveTextContent("All environments");
  await pick("Environment", "development");
  expect(await screen.findByText("No secrets in this environment")).toBeVisible();
});

test("a workspace without a project says so", async () => {
  answers["/v1/projects"] = { items: [] };
  render(<Page />);
  expect(await screen.findByText("No secrets yet")).toBeVisible();
});

test.each(["/v1/secrets", "/v1/projects/prj_api/environments"])("says why when %s cannot be read", async (path) => {
  delete answers[path];
  render(<Page />);
  expect(await screen.findByText("Locksmith is starting")).toBeVisible();
});

test("has no number beside its name", () => {
  expect(useCount()).toBeUndefined();
});
