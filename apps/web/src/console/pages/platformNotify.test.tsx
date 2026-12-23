import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { NOW } from "../kit";
import { Notifications } from "./platformNotify";
import { useNotices } from "./platform-store";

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
