import { render, screen } from "@testing-library/react";
import { beforeEach, expect, it } from "vitest";
import { memberSetupOf, Onboarding, type MemberSetupInput } from "./Onboarding";

const base: MemberSetupInput = {
  write: true,
  secrets: 0,
  agents: 0,
  sessions: 0,
  twoFactor: false,
  canTwoFactor: true,
  visited: () => false,
};
const ids = (i: Partial<MemberSetupInput>) => memberSetupOf({ ...base, ...i }).map((s) => s.id);

beforeEach(() => {
  localStorage.clear();
  window.matchMedia = ((q: string) => ({ matches: q.includes("reduce"), media: q })) as typeof window.matchMedia;
});

it("gives a member who can write their own first steps", () => {
  expect(ids({})).toEqual(["projects", "secret", "connect", "call", "two-factor", "sessions-seen"]);
});

it("gives a member who can only view the short track", () => {
  expect(ids({ write: false })).toEqual(["projects", "secrets-seen", "two-factor"]);
});

it("leaves out 2FA when there is no way to turn it on", () => {
  expect(ids({ write: false, canTwoFactor: false })).toEqual(["projects", "secrets-seen"]);
});

it("ticks a step from what the member did", () => {
  const steps = memberSetupOf({ ...base, secrets: 2, twoFactor: true, visited: (id) => id === "projects" });
  const done = steps.filter((s) => s.done).map((s) => s.id);
  expect(done).toEqual(["projects", "secret", "two-factor"]);
});

it("shows a member's chapters, with Stay secure last", () => {
  const steps = memberSetupOf({ ...base, secrets: 1, agents: 1, sessions: 1, visited: (id) => id === "projects" });
  render(<Onboarding workspace="acme:member" track="member" steps={steps} />);
  expect(screen.getByRole("heading", { name: "Stay secure" })).toBeTruthy();
  expect(screen.getByText("Turn on 2FA")).toBeTruthy();
});

it("shows a viewer one chapter", () => {
  const steps = memberSetupOf({ ...base, write: false });
  render(<Onboarding workspace="acme:viewer" track="viewer" steps={steps} />);
  expect(screen.getByRole("heading", { name: "Getting started" })).toBeTruthy();
  expect(screen.getByText("See the secrets you can use")).toBeTruthy();
  expect(screen.getByText(/chapter 1 of 1/)).toBeTruthy();
});
