import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it } from "vitest";
import type { SetupStep } from "./Dashboard";

// The panel is titled by its open chapter.
const CHAPTER_TITLE = /^(Getting started|Connect your agents|Run it as a team|All set)$/;
import { Onboarding, onboardingState } from "./Onboarding";

const step = (id: string, done: boolean): SetupStep => ({
  id,
  title: `Step ${id}`,
  href: `#/${id}`,
  action: `Do ${id}`,
  done,
});
const steps = [
  step("project", true),
  step("environments", false),
  step("secret", false),
  step("connect", false),
  step("access", false),
];

let reduced = true;
// jsdom plays no animations: with reduced motion the panel changes at once, without it a test ends the animation.
beforeEach(() => {
  localStorage.clear();
  location.hash = "";
  reduced = true;
  window.matchMedia = ((q: string) => ({
    matches: reduced && q.includes("reduce"),
    media: q,
  })) as unknown as typeof window.matchMedia;
});

it("shows only the open chapter's steps, and a step's button opens its page", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.getByRole("heading", { name: CHAPTER_TITLE })).toBeTruthy();
  expect(screen.getByText("Getting started")).toBeTruthy();
  expect(screen.queryByText("Step connect")).toBeNull();
  expect(screen.getByRole("progressbar", { name: "1 of 3 steps of Getting started done" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Do environments: Step environments" }));
  expect(location.hash).toBe("#/environments");
});

it("stands open on Home only, and on another page opens when asked, there alone", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  const move = (hash: string) => {
    location.hash = hash;
    fireEvent(window, new HashChangeEvent("hashchange"));
  };
  move("#/secrets?q=a");
  expect(screen.queryByRole("heading", { name: CHAPTER_TITLE })).toBeNull();
  // Folding by itself is not the viewer's choice, so it is not kept as one.
  expect(onboardingState("acme")).toBe("open");
  fireEvent.click(screen.getByRole("button", { name: /Open Locksmith Setup/ }));
  move("#/secrets?q=b");
  expect(screen.getByRole("heading", { name: CHAPTER_TITLE })).toBeTruthy();
  move("#/agents");
  expect(screen.queryByRole("heading", { name: CHAPTER_TITLE })).toBeNull();
  move("#/home");
  expect(screen.getByRole("heading", { name: CHAPTER_TITLE })).toBeTruthy();
});

it("closes into the ring and opens again", () => {
  render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Setup" }));
  const pill = screen.getByRole("button", { name: /Open Locksmith Setup/ });
  expect(onboardingState("acme")).toBe("folded");
  fireEvent.click(pill);
  expect(screen.getByRole("heading", { name: CHAPTER_TITLE })).toBeTruthy();
});

it("starts as its pill on a phone, without storing that, and opens on a tap", () => {
  window.matchMedia = ((q: string) => ({
    matches: q.includes("max-width"),
    media: q,
  })) as unknown as typeof window.matchMedia;
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.queryByRole("heading", { name: CHAPTER_TITLE })).toBeNull();
  expect(onboardingState("acme")).toBe("open");
  fireEvent.click(screen.getByRole("button", { name: /Open Locksmith Setup/ }));
  expect(screen.getByRole("heading", { name: CHAPTER_TITLE })).toBeTruthy();
});

it("goes for good when closed with Don't show again ticked", () => {
  const { unmount } = render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("checkbox", { name: "Don't show again" }));
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Setup for good" }));
  expect(screen.queryByRole("heading", { name: CHAPTER_TITLE })).toBeNull();
  unmount();
  render(<Onboarding workspace="acme" steps={steps} />);
  expect(screen.queryByRole("heading", { name: CHAPTER_TITLE })).toBeNull();
  expect(onboardingState("other")).toBe("open");
});

it("closes into the ring once its animation ends", () => {
  reduced = false;
  render(<Onboarding workspace="acme" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Setup" }));
  expect(screen.getByRole("heading", { name: CHAPTER_TITLE })).toBeTruthy();
  // jsdom has no AnimationEvent, so React listens for the prefixed name there; send both.
  const panel = document.querySelector(".onb")!;
  fireEvent.animationEnd(panel);
  fireEvent(panel, new Event("webkitAnimationEnd", { bubbles: true }));
  expect(screen.getByRole("button", { name: /Open Locksmith Setup/ })).toBeTruthy();
});

it("ticks a step done since the last visit, also in a workspace that started with none done", () => {
  const none = steps.map((s) => ({ ...s, done: false }));
  const { rerender } = render(<Onboarding workspace="fresh" steps={none} />);
  expect(document.querySelector("[data-fresh]")).toBeNull();
  rerender(<Onboarding workspace="fresh" steps={[{ ...none[0]!, done: true }, ...none.slice(1)]} />);
  expect(document.querySelector("[data-fresh]")?.textContent).toContain("Step project");
});

it("ends a chapter with its own moment, then moves on to the next one", () => {
  const first = steps.map((s) => ({ ...s, done: ["project", "environments"].includes(s.id) }));
  const { rerender } = render(<Onboarding workspace="acme" steps={first} />);
  rerender(<Onboarding workspace="acme" steps={first.map((s) => (s.id === "secret" ? { ...s, done: true } : s))} />);
  expect(screen.getByText("Getting started done")).toBeTruthy();
  expect(screen.getByText("Next: Connect your agents")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(screen.getByText("Connect your agents")).toBeTruthy();
  expect(screen.getByText("Step connect")).toBeTruthy();
  expect(screen.queryByText("Step project")).toBeNull();
});
