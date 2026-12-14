// Behaviour the demos alone do not prove: the states a component moves through after a click.
import { act, cleanup, fireEvent, render } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { RelayPath } from "@locksmith-hq/ui/relay-path";
import { StepList, StepListItem } from "@locksmith-hq/ui/step-list";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("CopyButton says it failed when the clipboard refuses, and shows no tick", async () => {
  vi.stubGlobal("navigator", { clipboard: { writeText: () => Promise.reject(new Error("blocked")) } });
  const { getByRole } = render(<CopyButton value="sk_live" label="key" />);
  const button = getByRole("button", { name: "Copy key" });
  await act(async () => fireEvent.click(button));
  expect(button.hasAttribute("data-fail")).toBe(true);
  expect(button.classList.contains("ls-done")).toBe(false);
  expect(getByRole("status").textContent).not.toBe("");
});

test("an indeterminate Checkbox draws a minus instead of a tick", () => {
  const { getByRole } = render(<Checkbox checked="indeterminate" aria-label="All" />);
  const box = getByRole("checkbox");
  expect(box.getAttribute("aria-checked")).toBe("mixed");
  expect(box.querySelector(".lucide-minus")).not.toBeNull();
});

test("StepListItem takes the heading level it is given", () => {
  const { getByRole } = render(
    <StepList>
      <StepListItem title="Sign in" level={2} />
    </StepList>,
  );
  expect(getByRole("heading", { level: 2, name: "Sign in" })).toBeTruthy();
});

test("RelayPath's Pause button stops the loop and Play starts it, even with focus on the button", () => {
  const { getByRole } = render(<RelayPath />);
  const pause = getByRole("button", { name: "Pause" });
  pause.focus();
  fireEvent.click(pause);
  const play = getByRole("button", { name: "Play" });
  fireEvent.click(play);
  expect(getByRole("button", { name: "Pause" })).toBe(play);
});
