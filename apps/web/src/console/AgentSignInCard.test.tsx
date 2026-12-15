import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { AgentSignInCard } from "./AgentSignInCard";

afterEach(cleanup);

test("owners and admins see the length and change it in a modal; Save stays off until a new length is picked", async () => {
  const say = vi.fn();
  render(createElement(AgentSignInCard, { canManage: true, say }));
  expect(screen.getByTestId("agent-sign-in-days").textContent).toBe("90 days");
  fireEvent.click(screen.getByRole("button", { name: "Change" }));
  const dialog = await screen.findByRole("dialog");
  expect(dialog.textContent).toContain("90 days is the default.");
  // Both paragraphs wrap plainly to the modal's width, not as balanced lines of different widths.
  const notes = [...dialog.querySelectorAll('[data-slot="field-description"]')];
  expect(notes).toHaveLength(2);
  for (const n of notes) expect(n.className).not.toContain("text-balance");
  // All five lengths sit on one row of equal columns, so none wraps onto a line of its own.
  const lengths = screen.getAllByRole("radio")[0]!.parentElement!;
  expect(lengths.style.gridTemplateColumns).toMatch(/^repeat\(5, minmax\(0(px)?, 1fr\)\)$/);
  expect(screen.getAllByRole("radio").map((r) => r.textContent)).toEqual([
    "30 days",
    "60 days",
    "90 days",
    "180 days",
    "365 days",
  ]);
  const save = screen.getByRole("button", {
    name: "Save",
  }) as HTMLButtonElement;
  expect(save.disabled).toBe(true);
  fireEvent.click(screen.getByRole("radio", { name: "180 days" }));
  expect(save.disabled).toBe(false);
  fireEvent.click(save);
  await vi.waitFor(() => expect(say).toHaveBeenCalledWith("Agent sign-ins now last 180 days"));
  expect(screen.getByTestId("agent-sign-in-days").textContent).toBe("180 days");
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("members read the length and get no Change button", () => {
  render(createElement(AgentSignInCard, { canManage: false, say: () => {} }));
  expect(screen.getByTestId("agent-sign-in-days").textContent).toBe("90 days");
  expect(screen.queryByRole("button", { name: "Change" })).toBeNull();
  expect(screen.getByText("Only owners and admins change the agent sign-in length.")).toBeTruthy();
});
