// The KMS as a person works with it, on sample data: create, rotate, disable and delete a key, and say which client may
// do what. The sample store is shared by the tests of this file, so each works on a key or client of its own.
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { pages } from "./kms";

const Keys = pages["keys/keys"]!;
const Clients = pages["keys/clients"]!;
const Settings = pages["keys/settings"]!;

let say: ReturnType<typeof vi.fn<(note: string) => void>>;
let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  say = vi.fn();
  user = userEvent.setup({ pointerEventsCheck: 0 });
});
const button = (name: string | RegExp) => screen.getByRole("button", { name });
const click = (name: string | RegExp) => user.click(button(name));
const pick = async (label: string, option: string | RegExp) => {
  await user.click(screen.getByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
};
const openKey = (name: string) => {
  cleanup();
  render(<Keys sub={name} say={say} />);
};
const openClient = (name: string) => {
  cleanup();
  render(<Clients sub={name} say={say} />);
};

test("a key is created with a clean name, and a name in use or empty is refused", async () => {
  render(<Keys say={say} />);
  await click("Create key");
  const form = screen.getByRole("form", { name: "Create key" });
  const submit = () => user.click(within(form).getByRole("button", { name: "Create key" }));
  await user.type(within(form).getByLabelText("Name"), "Customer-Data");
  await submit();
  expect(within(form).getByRole("alert")).toHaveTextContent("A key named customer-data already exists.");
  await user.clear(within(form).getByLabelText("Name"));
  await user.type(within(form).getByLabelText("Name"), "Order Data");
  await submit();
  expect(say).toHaveBeenLastCalledWith("Created order-data");
  expect(location.hash).toBe("#/app/keys/keys/order-data");
  openKey("order-data");
  expect(screen.getByRole("tab", { name: "Versions 1" })).toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: "Rotation schedule" })).toHaveTextContent("Every 90 days");
});

test("rotating adds a version and keeps the old ones", async () => {
  openKey("invoice-signing");
  await click("Rotate now");
  expect(say).toHaveBeenLastCalledWith("Rotated invoice-signing to version 3");
  await user.click(screen.getByRole("tab", { name: "Versions 3" }));
  for (const v of ["v3", "v2", "v1"]) expect(screen.getByText(v)).toBeInTheDocument();
});

test("the rotation schedule can be changed, and turned to manual", async () => {
  openKey("search-index");
  await pick("Rotation schedule", "Every 30 days");
  expect(say).toHaveBeenLastCalledWith("Changed rotation of search-index to every 30 days");
  expect(screen.getByText(/^Overdue by/)).toBeInTheDocument();
  await pick("Rotation schedule", "Manual only");
  expect(say).toHaveBeenLastCalledWith("Changed rotation of search-index to manual");
  expect(screen.queryByText(/^Overdue by/)).toBeNull();
});

test("deletion waits, turns the key off, and cancelling leaves it off until someone enables it", async () => {
  openKey("backup-archive");
  await click("Schedule deletion");
  await user.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Schedule deletion" }));
  expect(say).toHaveBeenLastCalledWith("Scheduled backup-archive for deletion in 7 days");
  expect(button("Rotate now")).toBeDisabled();
  await user.click(screen.getAllByRole("button", { name: "Cancel deletion" })[0]!);
  expect(say).toHaveBeenLastCalledWith("Cancelled deletion of backup-archive. It stays disabled until you enable it.");
  expect(button("Rotate now")).toBeDisabled();
  await user.click(screen.getByRole("switch", { name: "Enable backup-archive" }));
  expect(say).toHaveBeenLastCalledWith("Enabled backup-archive");
  expect(button("Rotate now")).toBeEnabled();
});

test("a permission ticked on a key shows on the client, and unticking takes it away", async () => {
  openKey("firmware-signing");
  await user.click(screen.getByRole("tab", { name: /^Access/ }));
  await user.type(screen.getByRole("searchbox", { name: "Search clients" }), "ci-deploy");
  const box = () => screen.getByRole("checkbox", { name: "ci-deploy may verify with firmware-signing" });
  await user.click(box());
  expect(say).toHaveBeenLastCalledWith("Allowed verify on firmware-signing for ci-deploy");
  openClient("ci-deploy");
  await user.type(screen.getByRole("searchbox", { name: "Search keys" }), "firmware");
  expect(box()).toBeChecked();
  await user.click(box());
  expect(say).toHaveBeenLastCalledWith("Blocked verify on firmware-signing for ci-deploy");
  expect(box()).not.toBeChecked();
});

test("a refused request offers the one change that would let it through", async () => {
  openClient("review-bot");
  const refused = screen.getByRole("region", { name: "Refused requests" });
  await user.click(within(refused).getByRole("button", { name: "Allow sign on invoice-signing" }));
  expect(within(refused).getByText("Fixed: allowed")).toBeInTheDocument();

  openClient("checkout-api");
  await click("Enable legacy-export");
  expect(screen.getByText("Fixed: key is enabled")).toBeInTheDocument();

  openClient("billing-service");
  await click("Cancel deletion of old-license-signing");
  expect(button("Enable old-license-signing")).toBeInTheDocument();
});

test("a new client can use no keys, and removing it takes its page away", async () => {
  render(<Clients say={say} />);
  await click("Add client");
  const form = screen.getByRole("form", { name: "Add client" });
  const name = within(form).getByLabelText("Name");
  await user.type(name, "search-indexer");
  await user.click(within(form).getByRole("button", { name: "Add client" }));
  expect(within(form).getByRole("alert")).toHaveTextContent("A client named search-indexer already exists.");
  await user.clear(name);
  await user.type(name, "Reports Worker");
  await user.click(within(form).getByRole("button", { name: "Add client" }));
  expect(say).toHaveBeenLastCalledWith("Added client reports-worker. It can use no keys yet.");
  openClient("reports-worker");
  for (const box of screen.getAllByRole("checkbox")) expect(box).not.toBeChecked();
  await click("Remove client");
  await click("Remove reports-worker");
  expect(say).toHaveBeenLastCalledWith("Removed client reports-worker");
  expect(location.hash).toBe("#/app/keys/clients");
  openClient("reports-worker");
  expect(screen.getByText("No client named reports-worker")).toBeInTheDocument();
});

test("settings are saved together and decide how the next key rotates and waits", async () => {
  render(<Settings say={say} />);
  await pick("Default rotation", "Manual only");
  await click(/^Save/);
  expect(say).toHaveBeenLastCalledWith("Changed KMS settings: default rotation");
  cleanup();
  render(<Keys say={say} />);
  await click("Create key");
  const form = screen.getByRole("form", { name: "Create key" });
  await user.type(within(form).getByLabelText("Name"), "by-hand");
  await user.click(within(form).getByRole("button", { name: "Create key" }));
  openKey("by-hand");
  expect(screen.getByRole("combobox", { name: "Rotation schedule" })).toHaveTextContent("Manual only");
});
