import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { pages } from "./lifecycle";

// Each test uses its own project: they share one store.
const open = (page: "history" | "syncs", project: string) => {
  const Page = pages[`secrets/${page}`]!;
  const say = vi.fn();
  render(<Page project={project} say={say} />);
  return { say, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};

test("rolling a secret back undoes the later changes to it and is itself recorded", async () => {
  const { user, say } = open("history", "acme-api");
  const changes = () => screen.getAllByRole("listitem").filter((r) => r.textContent!.includes("STRIPE_SECRET_KEY"));
  const before = changes().length;
  await user.click(screen.getByRole("button", { name: /new version of STRIPE_SECRET_KEY in production$/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Roll back to here" }));
  const ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name: /Roll back/ }));
  expect(say).toHaveBeenCalledWith("Rolled back STRIPE_SECRET_KEY in production");
  await waitFor(() => expect(changes()).toHaveLength(before + 1));
  expect(changes()[0]).toHaveTextContent(/Rolled back.*undid 1 change/);
  expect(changes()[1]).toHaveTextContent("Undone");
});

test("history is narrowed by environment and name, and the filters clear in one press", async () => {
  const { user } = open("history", "billing");
  const all = screen.getAllByRole("listitem").length;
  await user.click(screen.getByRole("radio", { name: /^staging/ }));
  expect(screen.getAllByRole("listitem")).toHaveLength(2);
  await user.type(screen.getByRole("searchbox"), "nothing-like-this");
  expect(screen.getByText("Nothing matches these filters.")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Clear filters" }));
  expect(screen.getAllByRole("listitem")).toHaveLength(all);
});

test("a sync runs, pauses, and says why it keeps failing", async () => {
  const { user, say } = open("syncs", "billing");
  await user.click(screen.getByRole("button", { name: "Sync production to /acme/billing/production now" }));
  expect(say).toHaveBeenLastCalledWith("Still failing: AWS rate limit, will retry on the next change");
  const staging = "Keep staging synced to /acme/billing/staging";
  await user.click(screen.getByRole("switch", { name: staging }));
  expect(say).toHaveBeenLastCalledWith("Sync paused. Nothing is pushed until you resume");
  expect(screen.getByRole("button", { name: "Sync staging to /acme/billing/staging now" })).toBeDisabled();
  await user.click(screen.getByRole("switch", { name: staging }));
  await user.click(screen.getByRole("button", { name: "Sync staging to /acme/billing/staging now" }));
  expect(say).toHaveBeenLastCalledWith(expect.stringMatching(/^Synced 1 secret to /));
});

test("a sync is added to a connection and removed after a question", async () => {
  const { user, say } = open("syncs", "acme-web");
  await user.click(screen.getByRole("button", { name: "Add sync" }));
  const form = await screen.findByRole("form", { name: "Add sync" });
  await user.type(within(form).getByLabelText("Target"), "acme/new-site");
  await user.click(within(form).getByRole("button", { name: "Add and sync" }));
  expect(say).toHaveBeenLastCalledWith(expect.stringMatching(/^Added a sync to /));
  const row = (await screen.findByText("acme/new-site")).closest("li")!;
  expect(row).toHaveTextContent("In sync");
  await user.click(within(row).getByRole("button", { name: /^(?!Sync).*to acme\/new-site$/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }));
  const ask = await screen.findByRole("alertdialog");
  expect(ask).toHaveTextContent("What is already there stays and goes stale");
  await user.click(within(ask).getByRole("button", { name: "Remove sync" }));
  await waitFor(() => expect(screen.queryByText("acme/new-site")).toBeNull());
});

test("a project with no syncs says what one is for", () => {
  open("syncs", "no-such-project");
  expect(screen.getByText(/Add one to push an environment/)).toBeInTheDocument();
});
