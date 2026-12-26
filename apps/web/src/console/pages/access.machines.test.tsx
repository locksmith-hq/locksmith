// Machine identities on sample data: adding one per way of proving who it is, the token shown once, and revoking.
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { pages } from "./access";

const Machines = pages["secrets/machines"]!;
let say: ReturnType<typeof vi.fn<(note: string) => void>>;
let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  say = vi.fn();
  user = userEvent.setup({ pointerEventsCheck: 0 });
  render(<Machines project="acme-api" say={say} />);
});
const row = (name: string) => screen.getAllByRole("row").find((r) => r.textContent!.startsWith(name));
const form = async (kind?: string) => {
  await user.click(screen.getByRole("button", { name: "Add machine identity" }));
  const f = screen.getByRole("form", { name: "Add machine identity" });
  if (kind) {
    await user.click(within(f).getByRole("combobox", { name: "Proves who it is with" }));
    await user.click(await screen.findByRole("option", { name: kind }));
  }
  /** Goes to the second step, which says what proves it. */
  const next = () => user.click(within(f).getByRole("button", { name: "Next" }));
  return { f, next, submit: () => user.click(within(f).getByRole("button", { name: "Add machine identity" })) };
};

test("a GitHub job is tied to its repository and branch, and does not get production by default", async () => {
  const { f, next, submit } = await form();
  await user.type(within(f).getByLabelText("Name"), "Release Job");
  await next();
  expect(within(f).getByRole("checkbox", { name: "production" })).not.toBeChecked();
  await user.type(within(f).getByLabelText("Repository"), "acme/release");
  await submit();
  expect(say).toHaveBeenCalledWith("Added machine identity release-job");
  expect(row("release-job")).toHaveTextContent("Repository acme/release, Branch main");
  expect(row("release-job")).not.toHaveTextContent("production");
});

test("a token is shown once, until the person says it is copied", async () => {
  const { f, next, submit } = await form("Token");
  expect(f).toHaveTextContent("A token is the weakest choice");
  await user.type(within(f).getByLabelText("Name"), "old-cron");
  await next();
  await submit();
  expect(screen.getByText("Copy the token for old-cron now")).toBeInTheDocument();
  expect(row("old-cron")).toHaveTextContent("Weakest");
  await user.click(screen.getByRole("button", { name: "I have copied it" }));
  expect(screen.queryByText("Copy the token for old-cron now")).toBeNull();
});

test("a machine needs an environment, and a name of its own", async () => {
  const { f, next, submit } = await form("Kubernetes");
  await user.type(within(f).getByLabelText("Name"), "api-workers");
  await next();
  await user.type(within(f).getByLabelText("Service account"), "prod/api-workers");
  await submit();
  expect(say).toHaveBeenLastCalledWith("A machine identity called api-workers already exists");
  await user.click(within(f).getByRole("button", { name: "Back" }));
  await user.type(within(f).getByLabelText("Name"), "-2");
  await next();
  for (const box of within(f).getAllByRole("checkbox")) if (box.ariaChecked === "true") await user.click(box);
  await submit();
  expect(say).toHaveBeenLastCalledWith("Pick at least one environment");
  await user.click(within(f).getByRole("button", { name: "Back" }));
  await user.click(within(f).getByRole("button", { name: "Cancel" }));
  expect(row("api-workers-2")).toBeUndefined();
});

test("revoking asks first, then takes the machine away", async () => {
  await user.click(within(row("nightly-export")!).getByRole("button"));
  await user.click(await screen.findByRole("menuitem", { name: "Revoke" }));
  await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Revoke" }));
  expect(say).toHaveBeenCalledWith("Revoked nightly-export");
  expect(row("nightly-export")).toBeUndefined();
});
