import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { toast } from "sonner";
import { afterEach, expect, test, vi } from "vitest";
import * as seed from "./data";
import * as live from "./live";
import { ProjectEnvironments, ProjectProductionAccess } from "./ProjectEnvironments";

const project = (): seed.Project => ({
  ...seed.projects[0]!,
  id: "shop",
  envs: ["development", "production"],
  prod: ["production"],
});
const setup = () => userEvent.setup({ pointerEventsCheck: 0 });
type User = ReturnType<typeof setup>;
async function pick(user: User, env: string, action: string) {
  const row = screen.getByRole("link", { name: env }).closest("li")!;
  await user.click(within(row).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: action }));
}
/** The console connected to an API whose methods are `api`. */
function connect(api: Record<string, unknown>) {
  seed.live.on = true;
  vi.spyOn(live, "write").mockImplementation((call, done, failed) => {
    void Promise.resolve()
      .then(() => call(api as never))
      .then(done as never, (e: Error) => failed?.(e.message));
  });
}

afterEach(() => {
  seed.live.on = false;
  vi.restoreAllMocks();
});

test("an environment is added under a tidy name, once", async () => {
  const user = setup();
  const p = project();
  const warned = vi.spyOn(toast, "error");
  render(<ProjectEnvironments p={p} />);
  await user.type(screen.getByLabelText("New environment name"), "preview{Enter}");
  expect(p.envs).toEqual(["development", "production", "preview"]);
  expect(screen.getByRole("link", { name: "preview" })).toHaveAttribute("href", "#/secrets/shop/secrets/preview");
  await user.type(screen.getByLabelText("New environment name"), "preview");
  await user.click(screen.getByRole("button", { name: "Add environment" }));
  expect(p.envs).toHaveLength(3);
  expect(warned.mock.calls.flat().join(" ")).toContain("shop already has preview");
});

test("the production tag goes on at once and comes off only after a question", async () => {
  const user = setup();
  const p = project();
  render(<ProjectEnvironments p={p} embedded />);
  await pick(user, "development", "Tag as production");
  expect(p.prod).toEqual(["production", "development"]);
  await pick(user, "production", "Remove production tag");
  const ask = await screen.findByRole("alertdialog", { name: "Remove the production tag from production?" });
  expect(p.prod).toContain("production");
  await user.click(within(ask).getByRole("button", { name: "Remove tag" }));
  await waitFor(() => expect(p.prod).toEqual(["development"]));
});

test("an environment is removed after a question, and the last one cannot be", async () => {
  const user = setup();
  const p = project();
  render(<ProjectEnvironments p={p} />);
  await pick(user, "production", "Remove");
  await user.click(await screen.findByRole("button", { name: "Remove production" }));
  await waitFor(() => expect(p.envs).toEqual(["development"]));
  expect(p.prod).toEqual([]);
  await user.click(screen.getByRole("button", { name: /development/ }));
  await screen.findByRole("menuitem", { name: "Open secrets" });
  expect(screen.queryByRole("menuitem", { name: "Remove" })).toBeNull();
});

test("a user who may not give production access is offered neither the tag nor removing production", async () => {
  connect({ productionAccess: async () => ({ canManage: false, items: [] }) });
  const user = setup();
  render(<ProjectEnvironments p={project()} />);
  const row = screen.getByRole("link", { name: "production" }).closest("li")!;
  await user.click(within(row).getByRole("button"));
  await screen.findByRole("menuitem", { name: "Open secrets" });
  expect(screen.getAllByRole("menuitem")).toHaveLength(1);
});

test("production access is given to a member and taken away", async () => {
  const member = seed.members.find((m) => m.role === "Member" && m.email)!;
  const grant = { id: "pa_1", who: member.email, group: false, expires: null } as unknown as seed.ProductionGrant;
  const give = vi.fn(async () => ({ canManage: true, items: [grant] }));
  const remove = vi.fn(async () => ({ canManage: true, items: [] }));
  connect({
    productionAccess: async () => ({ canManage: true, items: [] }),
    giveProductionAccess: give,
    removeProductionAccess: remove,
  });
  const user = setup();
  render(<ProjectProductionAccess p={project()} />);
  expect(await screen.findByText("Nobody beyond the managers.")).toBeInTheDocument();
  await user.click(screen.getByRole("combobox", { name: "Member" }));
  await user.click(await screen.findByRole("option", { name: member.email }));
  await user.click(screen.getByRole("button", { name: "Give production access" }));
  expect(give).toHaveBeenCalledWith("shop", member.email);
  const row = (await screen.findByText(member.email)).closest("li")!;
  await user.click(within(row).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: "Remove production access" }));
  expect(remove).toHaveBeenCalledWith("shop", "pa_1");
  expect(await screen.findByText("Nobody beyond the managers.")).toBeInTheDocument();
});

test("a project with no production environment says where to tag one", () => {
  render(<ProjectProductionAccess p={{ ...project(), prod: [] }} />);
  expect(screen.getByText("shop has no production environment")).toBeInTheDocument();
});
