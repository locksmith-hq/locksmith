import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { Appears, Unfolds } from "./moving";

/** Whether the user asked the system for less motion. */
let still = false;
vi.mock("motion/react", async (real) => ({
  ...(await real<typeof import("motion/react")>()),
  useReducedMotion: () => still,
}));
afterEach(() => {
  cleanup();
  still = false;
});

test("a line that is closed takes what it held away", async () => {
  const { rerender } = render(<Unfolds open>held</Unfolds>);
  expect(screen.getByText("held")).toBeInTheDocument();
  rerender(<Unfolds open={false}>held</Unfolds>);
  await waitFor(() => expect(screen.queryByText("held")).not.toBeInTheDocument());
});

test("what is opened fades in, and is there at once for one who asked for less motion", async () => {
  render(<Appears>opened</Appears>);
  expect(screen.getByText("opened")).not.toHaveStyle({ opacity: "1" });
  await waitFor(() => expect(screen.getByText("opened")).toHaveStyle({ opacity: "1" }));
  cleanup();
  still = true;
  render(<Appears>opened</Appears>);
  expect(screen.getByText("opened")).toHaveStyle({ opacity: "1" });
});
