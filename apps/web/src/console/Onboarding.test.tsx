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

it("shows each step in a few words with its action", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.getByRole("heading", { name: "Locksmith Onboard" })).toBeTruthy();
  expect(screen.getByRole("progressbar", { name: "1 of 3 onboarding steps done" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Do b" }).getAttribute("href")).toBe("#/b");
  expect(screen.queryByText("About b")).toBeNull();
});

it("closes into the ring and opens again", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Onboard" }));
  const pill = screen.getByRole("button", { name: /Open Locksmith Onboard/ });
  expect(onboardingState("acme")).toBe("folded");
  fireEvent.click(pill);
  expect(screen.getByRole("heading", { name: "Locksmith Onboard" })).toBeTruthy();
});

it("goes for good when closed with Don't show again ticked", () => {
  const { unmount } = render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("checkbox", { name: "Don't show again" }));
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Onboard for good" }));
  expect(screen.queryByRole("heading", { name: "Locksmith Onboard" })).toBeNull();
  unmount();
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.queryByRole("heading", { name: "Locksmith Onboard" })).toBeNull();
  expect(onboardingState("other")).toBe("open");
});
