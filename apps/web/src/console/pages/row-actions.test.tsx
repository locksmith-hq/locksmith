// A destructive action on a row sits in the row's ⋮ menu and asks first: no red Revoke or Remove link on each row, and
// red only on the confirm button.
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ComponentType } from "react";
import { expect, test, vi } from "vitest";
import type { PageProps } from "../kit";
import { pages as access } from "./access";
import { pages as broker } from "./broker";
import { pages as lifecycle } from "./lifecycle";
import { pages as security } from "./security";

/** Opens the ⋮ menu named `Actions for <name>` and chooses `item`. */
async function choose(name: RegExp, item: string) {
  const kebab = (await screen.findAllByRole("button", { name }))[0]!;
  fireEvent.keyDown(kebab, { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: item }));
}

/** No row shows a bare Revoke or Remove button. */
const noRowLinks = () => {
  for (const row of screen.queryAllByRole("row"))
    expect(within(row).queryByRole("button", { name: /^(Revoke|Remove)\b/ })).toBeNull();
  for (const item of screen.queryAllByRole("listitem"))
    expect(within(item).queryByRole("button", { name: /^(Revoke|Remove)\b/ })).toBeNull();
};

const page = (P: ComponentType<PageProps> | undefined, project?: string) => {
  const say = vi.fn();
  render(P ? <P project={project} say={say} /> : <></>);
  return say;
};

test("a machine is revoked from its row's menu, after a confirmation", async () => {
  const say = page(access["secrets/machines"], "acme-api");
  noRowLinks();
  const rows = screen.getAllByRole("row").length;
  await choose(/^Actions for /, "Revoke");
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByText(/next request fails/)).toBeTruthy();
  fireEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(rows - 1));
  expect(say).toHaveBeenCalledWith(expect.stringMatching(/^Revoked /));
});

test("a scan source is removed from its row's menu, after a confirmation", async () => {
  const say = page(security["scan/sources"]);
  noRowLinks();
  await choose(/^Actions for /, "Remove");
  const dialog = await screen.findByRole("alertdialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith(expect.stringMatching(/^Removed /)));
});

test("a sync is removed from its row's menu, after a confirmation", async () => {
  const say = page(lifecycle["secrets/syncs"], "acme-api");
  noRowLinks();
  await choose(/^Actions for the sync of /, "Remove");
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByText(/does not delete it/)).toBeTruthy();
  fireEvent.click(within(dialog).getByRole("button", { name: "Remove sync" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Removed the sync"));
});

test("a broker resource is removed from its row's menu, after a confirmation", async () => {
  const say = page(broker["broker/resources"]);
  noRowLinks();
  await choose(/^Actions for /, "Remove");
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByText(/Past recordings are kept/)).toBeTruthy();
  fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith(expect.stringMatching(/^Removed /)));
});
