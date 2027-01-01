import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { TestedPage } from "./TestedPage";

afterEach(cleanup);

test("a test sign-in says how it went and where the details are", () => {
  const close = vi.fn();
  const { rerender } = render(<TestedPage worked close={close} />);
  expect(screen.getByRole("heading", { name: "The test sign-in worked" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Close this window" }));
  expect(close).toHaveBeenCalledOnce();
  rerender(<TestedPage worked={false} close={close} />);
  expect(screen.getByRole("heading", { name: "The test sign-in failed" })).toBeTruthy();
  expect(screen.getByText(/to see why/)).toBeTruthy();
});
