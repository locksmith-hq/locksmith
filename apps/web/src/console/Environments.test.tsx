import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, it } from "vitest";
import * as seed from "./data";
import { Environments, envName } from "./Environments";

it("normalizes a typed name", () => {
  expect(envName("  QA Staging ")).toBe("qa-staging");
  expect(envName("--prod--")).toBe("prod");
});

it("lists the defaults in a table with the add button in the header", () => {
  render(<Environments secrets={seed.secrets} />);
  expect(screen.getByRole("heading", { name: "Environments" })).toBeTruthy();
  const rows = screen.getAllByRole("row");
  expect(rows.length).toBe(seed.defaults.envs.length + 1);
  expect(within(rows[1]!).getByRole("link", { name: seed.defaults.envs[0]!.name })).toBeTruthy();
});

it("adds an environment from a dialog and refuses a name already in the list", () => {
  render(<Environments secrets={seed.secrets} />);
  fireEvent.click(screen.getByRole("button", { name: "Add environment" }));
  const dialog = screen.getByRole("dialog", { name: "Add an environment" });
  fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: seed.defaults.envs[0]!.name } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Add environment" }));
  expect(within(dialog).getByText(/already in the list/)).toBeTruthy();
});

it("shows one environment's projects with counts", () => {
  const env = seed.defaults.envs[0]!.name;
  render(<Environments env={env} secrets={seed.secrets} />);
  expect(screen.getByRole("heading", { name: env })).toBeTruthy();
  for (const p of seed.projects.filter((x) => x.envs.includes(env)))
    expect(screen.getByRole("link", { name: p.id })).toBeTruthy();
});

it("saves a new name and production mark from the Settings tab", async () => {
  const env = "staging";
  const before = seed.projects.filter((p) => p.envs.includes(env)).map((p) => p.id);
  render(<Environments env={env} tab="settings" secrets={seed.secrets} />);
  expect(screen.getByRole("link", { name: "Settings" }).getAttribute("aria-current")).toBeTruthy();
  const save = screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement;
  expect(save.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Pre Prod" } });
  fireEvent.click(screen.getByRole("switch", { name: "Production" }));
  fireEvent.click(save);
  await waitFor(() => expect(seed.defaults.envs.some((e) => e.name === "pre-prod" && e.production)).toBe(true));
  for (const id of before) {
    const p = seed.projects.find((x) => x.id === id)!;
    expect(p.envs).toContain("pre-prod");
    expect(p.prod).toContain("pre-prod");
  }
});

it("keeps Link projects on the Projects tab only", () => {
  render(<Environments env="production" tab="settings" secrets={seed.secrets} />);
  expect(screen.queryByRole("button", { name: "Link projects" })).toBeNull();
  expect(screen.getByRole("button", { name: "Delete environment" })).toBeTruthy();
});

it("links projects that lack the environment", () => {
  seed.projects.push({ id: "lonely", description: "", envs: ["development"], prod: [] });
  render(<Environments env="production" secrets={seed.secrets} />);
  fireEvent.click(screen.getByRole("button", { name: "Link projects" }));
  const dialog = screen.getByRole("dialog", { name: "Link projects to production" });
  fireEvent.click(within(dialog).getByRole("checkbox"));
  fireEvent.click(within(dialog).getByRole("button", { name: "Link 1 project" }));
  expect(seed.projects.find((p) => p.id === "lonely")!.envs).toContain("production");
});

it("keeps the add dialog open when the save is refused", () => {
  render(<Environments secrets={seed.secrets} />);
  fireEvent.click(screen.getByRole("button", { name: "Add environment" }));
  const dialog = screen.getByRole("dialog", { name: "Add an environment" });
  fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "x".repeat(201) } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Add environment" }));
  expect(within(dialog).getByText(/at most 200 characters/)).toBeTruthy();
});
