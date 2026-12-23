// Default environments as an owner works with them: order, production mark, add, remove, link projects and delete. The
// sample keeps each change for the rest of the file.
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import * as seed from "./data";
import { Environments } from "./Environments";

let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  cleanup();
  location.hash = "";
  user = userEvent.setup({ pointerEventsCheck: 0 });
});
const names = () => seed.defaults.envs.map((e) => e.name);
const act = async (env: string, action: string) => {
  const row = screen.getAllByRole("row").find((r) => within(r).queryByRole("link", { name: env }))!;
  await user.click(within(row).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: action }));
};

test("the order, the production mark and the list itself are saved", async () => {
  const [first, second, ...rest] = names();
  render(<Environments secrets={seed.secrets} />);
  await act(first!, "Move down");
  await waitFor(() => expect(names()).toEqual([second, first, ...rest]));
  await act(first!, "Move up");
  await waitFor(() => expect(names()).toEqual([first, second, ...rest]));
  const mark = () => seed.defaults.envs.find((e) => e.name === first)!.production;
  expect(mark()).toBe(false);
  await act(first!, "Tag as production");
  await waitFor(() => expect(mark()).toBe(true));
  await act(first!, "Remove production tag");
  await waitFor(() => expect(mark()).toBe(false));
});

test("an added environment joins the list, and removing it leaves the projects alone", async () => {
  render(<Environments secrets={seed.secrets} />);
  await user.click(screen.getByRole("button", { name: "Add environment" }));
  const dialog = screen.getByRole("dialog", { name: "Add an environment" });
  const add = within(dialog).getByRole("button", { name: "Add environment" });
  await user.click(add);
  expect(within(dialog).getByText("Enter a name.")).toBeInTheDocument();
  await user.type(within(dialog).getByLabelText("Name"), "Load Test");
  await user.click(add);
  await waitFor(() => expect(names()).toContain("load-test"));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  const had = seed.projects.map((p) => [...p.envs]);
  await act("load-test", "Remove from defaults");
  await user.click(await screen.findByRole("button", { name: "Remove load-test" }));
  await waitFor(() => expect(names()).not.toContain("load-test"));
  expect(seed.projects.map((p) => p.envs)).toEqual(had);
});

test("linking a project gives it the environment with its production mark", async () => {
  seed.defaults.envs = [...seed.defaults.envs, { name: "dr-site", production: true }];
  render(<Environments env="dr-site" secrets={seed.secrets} />);
  expect(screen.getByText("No project has this environment yet")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Link projects" }));
  const dialog = screen.getByRole("dialog", { name: "Link projects to dr-site" });
  const id = seed.projects[0]!.id;
  await user.click(within(dialog).getByRole("checkbox", { name: new RegExp(id) }));
  await user.click(within(dialog).getByRole("button", { name: /^Link/ }));
  await waitFor(() => expect(seed.projects[0]!.envs).toContain("dr-site"));
  expect(seed.projects[0]!.prod).toContain("dr-site");
  expect(seed.projects[1]!.envs).not.toContain("dr-site");
  expect(await screen.findByRole("link", { name: id })).toBeInTheDocument();
});

test("deleting asks for the name, then takes the environment and its secrets out of every project", async () => {
  const setSecrets = vi.fn();
  render(<Environments env="dr-site" tab="settings" secrets={seed.secrets} setSecrets={setSecrets} />);
  await user.click(screen.getByRole("button", { name: "Delete environment" }));
  const confirm = await screen.findByRole("button", { name: "Delete dr-site" });
  expect(confirm).toBeDisabled();
  await user.type(within(screen.getByRole("alertdialog")).getByRole("textbox"), "dr-site");
  await user.click(confirm);
  await waitFor(() => expect(location.hash).toBe("#/environments"));
  expect(names()).not.toContain("dr-site");
  expect(seed.projects.some((p) => p.envs.includes("dr-site") || p.prod.includes("dr-site"))).toBe(false);
  const keep = setSecrets.mock.calls[0]![0] as (s: seed.Secret[]) => seed.Secret[];
  const own = { ...seed.secrets[0]!, project: seed.projects[0]!.id, env: "dr-site" };
  expect(keep([own, seed.secrets[0]!])).toEqual([seed.secrets[0]]);
});

test("the settings form refuses a name in use and puts back what was saved", async () => {
  const [first, second] = names();
  render(<Environments env={first!} tab="settings" secrets={seed.secrets} />);
  const name = screen.getByLabelText("Name");
  await user.clear(name);
  await user.type(name, second!);
  expect(screen.getByText(`${second} already exists.`)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Discard" }));
  expect(name).toHaveValue(first);
});
