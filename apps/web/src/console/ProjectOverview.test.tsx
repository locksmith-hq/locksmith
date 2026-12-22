import { render, screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import type { Project, Secret } from "./data";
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
