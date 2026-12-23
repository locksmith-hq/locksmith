import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import type { Project, Secret } from "./data";
import { setPermissions } from "./permissions";
import { ProjectOverview } from "./ProjectOverview";
import { NOW } from "./time";

const secret = (over: Partial<Secret>) =>
  ({ id: "s", project: "Web App", env: "production", name: "KEY", updated: NOW, grants: [], ...over }) as Secret;
const project = { id: "Web App", description: "The shop", envs: ["staging", "production"], prod: ["production"] };

test("a project's overview counts its own secrets and agents, and each environment opens its secrets", () => {
  render(
    <ProjectOverview
      p={project as Project}
      sessions={2}
      secrets={[
        secret({ id: "a", grants: [{ agent: "ci" }] as Secret["grants"] }),
        secret({ id: "b", grants: [{ agent: "ci" }] as Secret["grants"] }),
        secret({ id: "c", project: "other" }),
      ]}
    />,
  );
  const [, staging, production] = within(screen.getByRole("table", { name: "Environments" })).getAllByRole("row");
  expect(within(staging!).getByRole("link").getAttribute("href")).toBe("#/secrets/Web%20App/secrets/staging");
  expect(staging!.textContent).toContain("Never");
  // Two secrets, and one agent however many of them it reaches.
  expect(
    within(production!)
      .getAllByRole("cell")
      .slice(0, 3)
      .map((c) => c.textContent),
  ).toEqual(["productionProduction", "2", "1"]);
  expect(screen.getByText("The shop")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Open secrets" }).getAttribute("href")).toBe("#/secrets/Web%20App");
});

test("a project with no environment says so, and points at its settings", () => {
  render(<ProjectOverview p={{ ...project, envs: [], prod: [] } as unknown as Project} sessions={0} secrets={[]} />);
  expect(screen.getByRole("link", { name: "Add an environment" }).getAttribute("href")).toBe(
    "#/projects/Web%20App/settings",
  );
});

afterEach(() => setPermissions(null));

test("whoever manages the project edits a one-line description in place; a longer one is edited in Settings", async () => {
  const p = { ...project } as Project;
  const view = (over: Partial<Project> = {}) => (
    <ProjectOverview p={Object.assign(p, over)} sessions={0} secrets={[]} />
  );
  const { unmount } = render(view());
  fireEvent.click(screen.getByRole("button", { name: "The shop. Edit description" }));
  fireEvent.change(screen.getByRole("textbox", { name: "Description" }), { target: { value: "The new shop" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("button", { name: "The new shop. Edit description" })).toBeTruthy();
  expect(p.description).toBe("The new shop");
  unmount();
  const long = render(view({ description: "One\nTwo" }));
  expect(screen.queryByRole("button", { name: /Edit description/ })).toBeNull();
  long.unmount();
  setPermissions([]);
  render(view({ description: "The shop" }));
  expect(screen.queryByRole("button", { name: /Edit description/ })).toBeNull();
});
