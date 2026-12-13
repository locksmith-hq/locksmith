import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it } from "vitest";
import type { SetupStep } from "./Dashboard";
import { Onboarding, onboardingState } from "./Onboarding";

const step = (id: string, done: boolean): SetupStep => ({
  id,
  title: `Step ${id}`,
  text: `About ${id}`,
  href: `#/${id}`,
  action: `Do ${id}`,
  done,
});
const steps = [step("a", true), step("b", false), step("c", false)];

// jsdom plays no animations, so the panel is told the user asked for reduced motion and changes at once.
beforeEach(() => {
  localStorage.clear();
  window.matchMedia = ((q: string) => ({
    matches: q.includes("reduce"),
    media: q,
  })) as unknown as typeof window.matchMedia;
});

it("shows the steps with the next one's action first", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.getByRole("heading", { name: "Onboarding to Locksmith" })).toBeTruthy();
  expect(screen.getByRole("progressbar", { name: "1 of 3 onboarding steps done" })).toBeTruthy();
  expect(screen.getByText("About b")).toBeTruthy();
  expect(screen.queryByText("About c")).toBeNull();
  expect(screen.getByRole("link", { name: "Do b" }).getAttribute("href")).toBe("#/b");
});

it("folds into the ring and opens again", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Fold onboarding" }));
  const pill = screen.getByRole("button", { name: /Open onboarding to Locksmith/ });
  expect(onboardingState("acme")).toBe("folded");
  fireEvent.click(pill);
  expect(screen.getByRole("heading", { name: "Onboarding to Locksmith" })).toBeTruthy();
});

it("turns off for good after a confirm", () => {
  const { unmount } = render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Turn off onboarding" }));
  fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
  expect(screen.queryByRole("heading", { name: "Onboarding to Locksmith" })).toBeNull();
  unmount();
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.queryByRole("heading", { name: "Onboarding to Locksmith" })).toBeNull();
  expect(onboardingState("other")).toBe("open");
});
