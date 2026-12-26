// Deleting your own account: what stands in the way, what is said before it, and getting an account or a workspace back.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { AccountDeletionView } from "./live";

const { api, warn, signOut, state } = vi.hoisted(() => ({
  api: {
    myDeletion: vi.fn(),
    deleteMyAccount: vi.fn(),
    myDeletedWorkspaces: vi.fn(),
    restoreWorkspace: vi.fn(),
    openWorkspaceAt: vi.fn(),
    rememberOrg: vi.fn(),
  },
  warn: vi.fn(),
  signOut: vi.fn(),
  state: { live: true },
}));
vi.mock("./live", () => ({ ...api, isLive: () => state.live }));
vi.mock("./auth", async (original) => ({ ...(await original<typeof import("./auth")>()), signOut }));
vi.mock("./kit", async () => ({ warn, plural: (await import("./time")).plural }));
vi.mock("./stepUp", () => ({ withFreshCode: (change: () => Promise<unknown>) => change() }));
const { DeleteAccount, DeletedWorkspaceList, DeletedWorkspaces, KeepAccountPage } = await import("./AccountDeletion");
const { longDay, takeDeletedNotice } = await import("./auth");

const mine: AccountDeletionView = {
  email: "ada@example.com",
  managed: false,
  undo_days: 30,
  workspaces: [
    { id: "org_1", name: "Acme", outcome: "left", other_members: 4, secret_count: 9 },
    { id: "org_2", name: "Side project", outcome: "deleted", other_members: 0, secret_count: 1 },
  ],
};
const ERASED = "2027-01-24T12:00:00Z";
const user = userEvent.setup({ pointerEventsCheck: 0 });
const say = vi.fn();
const button = (name: string) => screen.findByRole("button", { name });
const confirm = async (typed: string) => {
  await waitFor(async () => expect(await button("Delete account")).toBeEnabled());
  await user.click(await button("Delete account"));
  const dialog = within(await screen.findByRole("alertdialog"));
  expect(dialog.getByRole("button", { name: "Delete account" })).toBeDisabled();
  await user.type(dialog.getByRole("textbox"), typed);
  return dialog;
};

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  state.live = true;
  api.myDeletion.mockResolvedValue(mine);
  api.deleteMyAccount.mockResolvedValue({ erase_after: ERASED });
  api.myDeletedWorkspaces.mockResolvedValue([]);
});

test("the last owner of a shared workspace cannot delete their account, and is taken to where they can fix it", async () => {
  api.myDeletion.mockResolvedValue({
    ...mine,
    workspaces: [{ id: "org_9", name: "Shared", outcome: "needs_owner", other_members: 1, secret_count: 2 }],
  });
  render(<DeleteAccount say={say} />);
  expect(await screen.findByText("You are its only owner. 1 other user would lose it.")).toBeInTheDocument();
  expect(await button("Delete account")).toBeDisabled();
  await user.click(await button("Make someone an owner"));
  expect(api.openWorkspaceAt).toHaveBeenLastCalledWith("org_9", "#/members");
  await user.click(await button("Delete workspace"));
  expect(api.openWorkspaceAt).toHaveBeenLastCalledWith("org_9", "#/settings/general");
});

test("a self-hosted server's only owner can hand it over but not delete it", async () => {
  api.myDeletion.mockResolvedValue({
    ...mine,
    workspaces: [{ id: "org_9", name: "Server", outcome: "install", other_members: 0, secret_count: 2 }],
  });
  render(<DeleteAccount say={say} />);
  await button("Make someone an owner");
  expect(screen.queryByRole("button", { name: "Delete workspace" })).toBeNull();
  expect(await button("Delete account")).toBeDisabled();
});

test("a workspace that cannot be deleted now says why and stops the deletion", async () => {
  api.myDeletion.mockResolvedValue({
    ...mine,
    workspaces: [
      { id: "org_9", name: "Acme", outcome: "kept", reason: "Delete X first.", other_members: 0, secret_count: 2 },
    ],
  });
  render(<DeleteAccount say={say} />);
  expect(await screen.findByText("Delete X first.")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "This workspace must be sorted out first" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Delete workspace" })).toBeNull();
  expect(await button("Delete account")).toBeDisabled();
});

test("an account a company manages has no button", async () => {
  api.myDeletion.mockResolvedValue({ ...mine, managed: true });
  render(<DeleteAccount say={say} />);
  await screen.findByText(/Your company manages this account/);
  expect(screen.queryByRole("button", { name: "Delete account" })).toBeNull();
});

test("the email is typed before the account is deleted, and the sign-in page then says how to undo it", async () => {
  render(<DeleteAccount say={say} />);
  const dialog = await confirm("ada@example.com");
  expect(dialog.getByText("Side project (1 secret)")).toBeInTheDocument();
  expect(dialog.getByText("Acme")).toBeInTheDocument();
  await user.click(dialog.getByRole("button", { name: "Delete account" }));
  await waitFor(() => expect(signOut).toHaveBeenCalled());
  expect(api.deleteMyAccount).toHaveBeenCalledWith("ada@example.com");
  expect(takeDeletedNotice()).toBe(`Your account is deleted. To undo it, sign in before ${longDay(ERASED)}.`);
  expect(takeDeletedNotice()).toBeUndefined();
});

test("a refused deletion says why, keeps the user signed in and reads the workspaces again", async () => {
  api.deleteMyAccount.mockRejectedValue(new Error("Make someone else an owner of Acme first."));
  render(<DeleteAccount say={say} />);
  const dialog = await confirm("ada@example.com");
  await user.click(dialog.getByRole("button", { name: "Delete account" }));
  await waitFor(() => expect(warn).toHaveBeenCalledWith("Make someone else an owner of Acme first."));
  expect(signOut).not.toHaveBeenCalled();
  expect(api.myDeletion).toHaveBeenCalledTimes(2);
});

test("a card that does not load can be tried again, and one the API does not have is not shown", async () => {
  api.myDeletion.mockRejectedValueOnce(new Error("Unavailable"));
  const { unmount } = render(<DeleteAccount say={say} />);
  await screen.findByText("Unavailable");
  await user.click(await button("Try again"));
  await waitFor(async () => expect(await button("Delete account")).toBeEnabled());
  unmount();
  api.myDeletion.mockRejectedValueOnce(Object.assign(new Error("Not found"), { status: 404 }));
  const { container } = render(<DeleteAccount say={say} />);
  await waitFor(() => expect(container.innerHTML).toBe(""));
});

test("on sample data nothing is deleted", async () => {
  state.live = false;
  render(<DeleteAccount say={say} />);
  const dialog = await confirm("you@acme.example");
  await user.click(dialog.getByRole("button", { name: "Delete account" }));
  await waitFor(() => expect(say).toHaveBeenCalled());
  expect(api.deleteMyAccount).not.toHaveBeenCalled();
});

const gone = { id: "org_5", name: "Old", deleted_at: "2026-12-25T12:00:00Z", erase_after: ERASED };

test("deleted workspaces show only when there is one, with the day it is erased", async () => {
  const { container, unmount } = render(<DeletedWorkspaces />);
  await waitFor(() => expect(api.myDeletedWorkspaces).toHaveBeenCalled());
  expect(container.innerHTML).toBe("");
  unmount();
  api.myDeletedWorkspaces.mockResolvedValue([gone]);
  api.restoreWorkspace.mockRejectedValue(new Error("You have reached your limit of workspaces."));
  render(<DeletedWorkspaces />);
  expect(await screen.findByText(`Erased on ${longDay(ERASED)}`)).toBeInTheDocument();
  await user.click(await button("Restore Old"));
  expect(await screen.findByText("You have reached your limit of workspaces.")).toBeInTheDocument();
  expect(api.restoreWorkspace).toHaveBeenCalledWith("org_5");
  expect(api.rememberOrg).not.toHaveBeenCalled();
});

test("one restore runs at a time", async () => {
  const restore = vi.fn(() => new Promise<void>(() => undefined));
  render(<DeletedWorkspaceList items={[gone, { ...gone, id: "org_6", name: "Older" }]} restore={restore} />);
  await user.click(await button("Restore Old"));
  expect(await button("Restore Older")).toBeDisabled();
  expect(restore).toHaveBeenCalledTimes(1);
});

test("a user whose account waits to be erased keeps it, or signs out", async () => {
  const keep = vi.fn().mockRejectedValueOnce(new Error("The 30 days have passed.")).mockResolvedValue(undefined);
  const leave = vi.fn();
  render(<KeepAccountPage read={async () => ({ ...mine, erase_after: ERASED })} keep={keep} signOut={leave} />);
  await screen.findByText(new RegExp(`erased for good on ${longDay(ERASED)}`));
  await user.click(await button("Keep my account"));
  await screen.findByText("The 30 days have passed.");
  await user.click(await button("Keep my account"));
  expect(keep).toHaveBeenCalledTimes(2);
  await user.click(await button("Sign out"));
  expect(leave).toHaveBeenCalled();
});
