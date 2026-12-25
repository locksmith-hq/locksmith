import { afterEach, expect, test, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { compareRows, CompareEnvironments } from "./CompareEnvironments";
import * as seed from "./data";
import { send, write } from "./live";
import { openConsole, page, pickAction, rowOf } from "./test-console";

vi.mock(import("./live"), async (actual) => {
  const live = await actual();
  return { ...live, send: vi.fn(live.send) as typeof live.send, write: vi.fn(live.write) as typeof live.write };
});

const cellsOf = (name: string) =>
  within(rowOf(name))
    .getAllByRole("cell")
    .slice(1)
    .map((c) => c.textContent);
const names = () =>
  page()
    .getAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("cell")[0]!.textContent);

const secret = (over: Partial<seed.Secret>) =>
  ({ id: "s", project: "web", env: "dev", name: "KEY", version: 1, updated: 0, grants: [], ...over }) as seed.Secret;

test("a secret without a value is not set, one that never has a value is, and a decoy is left out", () => {
  const rows = compareRows(
    "web",
    ["dev", "prod"],
    [
      secret({ name: "NO_VALUE", version: 0 }),
      secret({ name: "ROLE", version: 0, cloudRole: true }),
      secret({ name: "LEASED", version: 0, dynamic: true }),
      secret({ name: "BAIT", decoy: true }),
      secret({ name: "ELSEWHERE", project: "other" }),
      secret({ name: "LEFT_OUT", env: "sandbox" }),
    ],
    // It has LEASED all the same, so the mark says nothing there.
    { leftOut: ["sandbox"], notNeeded: { prod: ["ROLE"], dev: ["LEASED"] } },
  );
  expect(rows).toEqual([
    { name: "LEASED", cells: { dev: "set", prod: "missing" } },
    { name: "NO_VALUE", cells: { dev: "empty", prod: "missing" } },
    { name: "ROLE", cells: { dev: "set", prod: "unneeded" } },
  ]);
});

test("Compare shows what differs, and a secret not needed in an environment stops being a difference", async () => {
  const { user } = await openConsole("#/secrets/acme-api/compare");
  await waitFor(() => expect(cellsOf("STRIPE_SECRET_KEY")).toEqual(["Missing", "Set", "Set"]));
  // In every environment, or not needed where it is not: no difference.
  expect(names()).not.toContain("DATABASE_URL");
  expect(names()).not.toContain("GITHUB_DEPLOY_TOKEN");

  await user.click(page().getByRole("button", { name: "STRIPE_SECRET_KEY in development: Missing" }));
  await user.click(await screen.findByRole("menuitem", { name: "Not needed in development" }));
  await waitFor(() => expect(names()).not.toContain("STRIPE_SECRET_KEY"));

  await user.click(page().getByRole("combobox", { name: "Show" }));
  await user.click(await screen.findByRole("option", { name: "All secrets" }));
  expect(cellsOf("STRIPE_SECRET_KEY")).toEqual(["Not needed", "Set", "Set"]);
  expect(cellsOf("DATABASE_URL")).toEqual(["Set", "Set", "Set"]);
  await user.click(page().getByRole("button", { name: "STRIPE_SECRET_KEY in development: Not needed" }));
  await user.click(await screen.findByRole("menuitem", { name: "Needed in development" }));
  await waitFor(() => expect(cellsOf("STRIPE_SECRET_KEY")[0]).toBe("Missing"));

  await user.click(page().getByRole("combobox", { name: "Show" }));
  await user.click(await screen.findByRole("option", { name: "Missing in staging" }));
  expect(names()).toContain("OPENAI_API_KEY");
  expect(names()).not.toContain("STRIPE_SECRET_KEY");
  await user.type(page().getByRole("searchbox", { name: "Find a secret" }), "nothing");
  expect(page().getByText("No secret here matches “nothing”")).toBeTruthy();
});

test("Add opens the environment's form with the name filled in, once", async () => {
  const { user } = await openConsole("#/secrets/acme-api/compare");
  await user.click(await page().findByRole("button", { name: "OPENAI_API_KEY in staging: Missing" }));
  await user.click(await screen.findByRole("menuitem", { name: "Add to staging" }));
  const form = await screen.findByRole("form", { name: "Add secret" });
  expect(within(form).getByText("Add a secret to staging")).toBeTruthy();
  expect(within(form).getByDisplayValue("OPENAI_API_KEY")).toBeTruthy();
  expect(location.hash).toBe("#/secrets/acme-api/secrets/staging");
});

test("an environment with secrets of its own is left out, and compared again", async () => {
  const { user } = await openConsole("#/secrets/acme-web/compare");
  await waitFor(() => expect(cellsOf("MAPBOX_TOKEN")).toEqual(["Set", "Missing"]));
  await pickAction(
    user,
    page().getByRole("button", { name: "Actions for development" }),
    "Leave out of the comparison",
  );
  expect(await page().findByText("Fewer than two environments are compared")).toBeTruthy();
  await user.click(page().getByRole("button", { name: "Compare development" }));
  await waitFor(() => expect(cellsOf("MAPBOX_TOKEN")).toEqual(["Set", "Missing"]));
});

const project = { id: "web", description: "", envs: ["dev", "prod"], prod: ["prod"] } as seed.Project;
const only = (over: Partial<Parameters<typeof CompareEnvironments>[0]> = {}) =>
  render(<CompareEnvironments p={project} secrets={[secret({})]} canAdd={() => false} canManage={false} {...over} />);

test("whoever cannot add a secret reads the difference and changes nothing", () => {
  only();
  expect(screen.getByText("Missing")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

test("one environment, no secrets and no differences each say so", async () => {
  const { unmount } = only({ p: { ...project, envs: ["dev"] } });
  expect(screen.getByText("web needs two environments to compare")).toBeTruthy();
  unmount();
  const none = only({ secrets: [] });
  expect(screen.getByText("No secrets in web yet")).toBeTruthy();
  none.unmount();
  only({ secrets: [secret({}), secret({ id: "t", env: "prod" })] });
  expect(screen.getByText("No differences")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Show all secrets" }));
  expect(screen.getAllByText("Set")).toHaveLength(2);
});

afterEach(() => {
  seed.live.on = false;
});

test("with an API the marks are read first, and a failure is said instead of guessed around", async () => {
  seed.live.on = true;
  const read = vi.mocked(send);
  read.mockResolvedValueOnce({ leftOut: [], notNeeded: { prod: ["KEY"] } });
  const { unmount } = only();
  expect(screen.queryByText("Missing")).toBeNull();
  expect(await screen.findByText("No differences")).toBeTruthy();
  unmount();
  read.mockRejectedValueOnce(new Error("The API is not reachable"));
  only();
  expect(await screen.findByText("The API is not reachable")).toBeTruthy();
});

test("saves that overlap keep each other's change", async () => {
  const answers: (() => void)[] = [];
  const later = (_: unknown, done: () => void) => void answers.push(done);
  vi.mocked(write).mockImplementationOnce(later).mockImplementationOnce(later).mockImplementationOnce(later);
  only({ p: { ...project, envs: ["dev", "qa", "staging", "prod"] }, canAdd: () => true, canManage: true });
  const user = userEvent.setup();
  for (const env of ["qa", "staging"])
    await pickAction(user, screen.getByRole("button", { name: `Actions for ${env}` }), "Leave out of the comparison");
  await user.click(screen.getByRole("button", { name: "KEY in prod: Missing" }));
  await user.click(await screen.findByRole("menuitem", { name: "Not needed in prod" }));
  expect(answers).toHaveLength(3);
  // The mark is answered first, then the two environments.
  act(() => answers.reverse().forEach((answer) => answer()));
  expect(screen.getByRole("button", { name: "Compare qa" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Compare staging" })).toBeTruthy();
  expect(screen.getByText("No differences")).toBeTruthy();
});
