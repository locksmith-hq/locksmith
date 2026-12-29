import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, expect, test } from "vitest";
import { Page, useCount } from "./index";

const PAST = "2020-01-01T00:00:00Z";
const environment = (id: string, name: string, limits: object | null = null) => ({
  id,
  name,
  production: false,
  agent_limits: { agent_identities: false, limits },
});
const secret = (id: string, name: string, environment_id = "env_dev", project_id = "prj_api", decoy = false) => ({
  id,
  name,
  environment_id,
  project_id,
  decoy,
});
const agent = (id: string, name: string, owner_user_id = "usr_dana", expires_at: string | null = null) => ({
  id,
  name,
  owner_user_id,
  expires_at,
});
const grant = (
  agent_id: string,
  secret_id: string,
  limits: object | null = null,
  expires_at: string | null = null,
) => ({
  agent_id,
  secret_id,
  limits,
  expires_at,
});

let answers: Record<string, unknown>;

beforeEach(() => {
  answers = {
    "/v1/me": { user_id: "usr_dana" },
    "/v1/agents": {
      items: [
        agent("agt_1", "Claude Code"),
        agent("agt_2", "Codex"),
        agent("agt_3", "Cursor", "usr_other"),
        agent("agt_4", "Gemini CLI", "usr_dana", PAST),
      ],
    },
    "/v1/projects": {
      items: [
        { id: "prj_empty", name: "empty" },
        { id: "prj_api", name: "acme-api" },
        { id: "prj_web", name: "acme-web" },
      ],
    },
    "/v1/projects/prj_empty/environments": { items: [environment("env_e", "development")] },
    "/v1/projects/prj_api/environments": {
      items: [
        environment("env_dev", "development"),
        environment("env_prod", "production", { rules: [], git: "approve_push" }),
      ],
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
    "/v1/agent-grants": {
      items: [
        grant("agt_1", "sec_1", { rules: [{ effect: "approve" }] }),
        grant("agt_2", "sec_1"),
        grant("agt_3", "sec_1"),
        grant("agt_1", "sec_2"),
        grant("agt_1", "sec_3"),
        grant("agt_1", "sec_4", null, PAST),
        grant("agt_4", "sec_4"),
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

test("each secret says which of the user's own agents may use it, and which ask first", async () => {
  render(<Page />);
  // Another user's agent, an agent that has ended and a grant that has ended may use nothing; a decoy is not listed.
  expect(await rows("development")).toEqual([
    "GITHUB_TOKENClaude Code",
    "OLD_TOKENNone of your agents",
    "STRIPE_KEYClaude Code (asks first for some calls), Codex",
  ]);
  // The environment's own limits ask first.
  expect(await rows("production")).toEqual(["DATABASE_URLClaude Code (asks first for some calls)"]);
});

test("an agent signed in twice is named once, and asks first only when both do", async () => {
  answers["/v1/agents"] = { items: [agent("agt_1", "Claude Code"), agent("agt_2", "Claude Code")] };
  render(<Page />);
  expect(await rows("development")).toContain("STRIPE_KEYClaude Code");
});

test("search finds a secret by part of its name, or says there is none", async () => {
  render(<Page />);
  const search = await screen.findByRole("searchbox", { name: "Search secrets" });
  await userEvent.type(search, "github");
  expect(await rows("development")).toEqual(["GITHUB_TOKENClaude Code"]);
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
  expect(await rows("preview")).toEqual(["SENTRY_TOKENNone of your agents"]);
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
  expect(await rows("production")).toEqual(["DATABASE_URLClaude Code (asks first for some calls)"]);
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

test.each(["/v1/agent-grants", "/v1/projects/prj_api/environments"])(
  "says why when %s cannot be read",
  async (path) => {
    delete answers[path];
    render(<Page />);
    expect(await screen.findByText("Locksmith is starting")).toBeVisible();
  },
);

test("has no number beside its name", () => {
  expect(useCount()).toBeUndefined();
});
