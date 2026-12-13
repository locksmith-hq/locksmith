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

let reduced = true;
// jsdom plays no animations: with reduced motion the panel changes at once, without it a test ends the animation.
beforeEach(() => {
  localStorage.clear();
  reduced = true;
  window.matchMedia = ((q: string) => ({
    matches: reduced && q.includes("reduce"),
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

it("closes into the ring once its animation ends", () => {
  reduced = false;
  render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Onboard" }));
  expect(screen.getByRole("heading", { name: "Locksmith Onboard" })).toBeTruthy();
  // jsdom has no AnimationEvent, so React listens for the prefixed name there; send both.
  const panel = document.querySelector(".onb")!;
  fireEvent.animationEnd(panel);
  fireEvent(panel, new Event("webkitAnimationEnd", { bubbles: true }));
  expect(screen.getByRole("button", { name: /Open Locksmith Onboard/ })).toBeTruthy();
});

it("ticks a step done since the last visit, also in a workspace that started with none done", () => {
  const none = steps.map((s) => ({ ...s, done: false }));
  const { rerender } = render(<Onboarding workspace="fresh" steps={none} />);
  expect(document.querySelector("[data-fresh]")).toBeNull();
  rerender(<Onboarding workspace="fresh" steps={[{ ...none[0]!, done: true }, ...none.slice(1)]} />);
  expect(document.querySelector("[data-fresh]")?.textContent).toContain("Step a");
});
