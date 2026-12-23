import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { NOW } from "../kit";
import { Notifications } from "./platformNotify";
import { useNotices } from "./platform-store";

const sampleNotices = useNotices.get();

afterEach(cleanup);

test("a notice that needs action never folds under repeats that do not", () => {
  const sample = useNotices.get()[0]!;
  const blocked = (id: string, level: "info" | "action", body: string, at: number) => ({
    ...sample,
    id,
    level,
    title: "bot was blocked from using qa / PAY_KEY",
    body,
    at: NOW - at,
    read: false,
  });
  useNotices.set([
    blocked("n1", "info", "It used up its requests.", 1),
    blocked("n2", "info", "It used up its requests.", 2),
    blocked("n3", "action", "The host is not the one this secret is bound to.", 3),
  ]);
  render(<Notifications project="" say={vi.fn()} />);
  const rows = screen.getAllByRole("listitem").filter((r) => within(r).queryByText(/was blocked from using/));
  expect(rows).toHaveLength(2);
  expect(within(rows[0]!).getByText("2 times")).toBeTruthy();
  expect(within(rows[1]!).getByText("Needs action")).toBeTruthy();
});

const open = (sub?: string) => {
  const say = vi.fn();
  render(<Notifications sub={sub} project="" say={say} />);
  return { say, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};
const notices = () => {
  const sample = sampleNotices[0]!;
  return [
    { ...sample, id: "a1", title: "Key found in a repository", level: "urgent" as const, read: false, at: NOW - 60 },
    { ...sample, id: "a2", title: "New sign-in", level: "info" as const, read: false, at: NOW - 86400 * 1.2 },
    { ...sample, id: "a3", title: "Old news", level: "info" as const, read: true, at: NOW - 86400 * 20 },
  ];
};

test("reading a notice moves it from the inbox to Read, and it can come back", async () => {
  useNotices.set(notices());
  const { user } = open();
  await user.click(screen.getByRole("button", { name: "Mark read: New sign-in" }));
  await waitFor(() => expect(screen.queryByText("New sign-in")).toBeNull());
  await user.click(screen.getByRole("radio", { name: /^Read/ }));
  expect(screen.getByText("Old news")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Move back to the inbox: New sign-in" }));
  await waitFor(() => expect(screen.queryByText("New sign-in")).toBeNull());
  expect(useNotices.get().find((n) => n.id === "a2")!.read).toBe(false);
});

test("needs action leaves out what is only for information, and all is read in one press", async () => {
  useNotices.set(notices());
  const { user, say } = open();
  await user.click(screen.getByRole("radio", { name: /^Needs action/ }));
  expect(screen.getByText("Key found in a repository")).toBeInTheDocument();
  expect(screen.queryByText("New sign-in")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Mark all read" }));
  expect(say).toHaveBeenCalledWith("Marked everything read");
  expect(screen.getByText("All caught up.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Mark all read" })).toBeDisabled();
});

test("repeats of one notice open to every one of them and are read together", async () => {
  const [first] = notices();
  useNotices.set([first!, { ...first!, id: "a9", at: NOW - 120 }]);
  const { user } = open();
  await user.click(screen.getByRole("button", { name: "Show all 2" }));
  expect(screen.getAllByRole("link", { name: "Key found in a repository" })).toHaveLength(2);
  const group = screen.getAllByRole("listitem").find((r) => within(r).queryByText("2 times"))!;
  await user.click(within(group).getByRole("button", { name: "Mark all read" }));
  await waitFor(() => expect(useNotices.get().every((n) => n.read)).toBe(true));
});

test("a notice's page says who was told and marks it read", async () => {
  useNotices.set(sampleNotices);
  const { user, say } = open("n1");
  expect(screen.getByRole("heading", { name: "Who was told" })).toBeInTheDocument();
  expect(screen.getAllByText("Unread").length).toBeGreaterThan(0);
  await user.click(screen.getByRole("button", { name: "Mark read" }));
  expect(say).toHaveBeenCalledWith("Marked read");
  expect(screen.queryByRole("button", { name: "Mark read" })).toBeNull();
});

test("an address of no notice leads back to the inbox", () => {
  open("n404");
  expect(screen.getByRole("link", { name: "Back to the inbox" })).toHaveAttribute("href", "#/notifications");
});

test("a rule says who is told on which channel; the inbox cannot be turned off", async () => {
  const { user } = open("rules");
  const boxes = screen.getAllByRole("checkbox");
  const inbox = boxes.filter((b) => b.getAttribute("aria-label")!.endsWith("(always on)"));
  expect(inbox.length).toBeGreaterThan(0);
  inbox.forEach((b) => expect(b).toBeDisabled());
  const other = boxes.find((b) => !b.hasAttribute("disabled"))!;
  const was = other.getAttribute("aria-checked");
  await user.click(other);
  expect(other.getAttribute("aria-checked")).not.toBe(was);
  const who = screen.getAllByRole("combobox")[0]!;
  await user.click(who);
  const option = (await screen.findAllByRole("option")).find((o) => o.getAttribute("aria-selected") !== "true")!;
  const name = option.textContent!;
  await user.click(option);
  expect(who).toHaveTextContent(name);
});
