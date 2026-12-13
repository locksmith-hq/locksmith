import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import type { SetupStep } from "./Dashboard";
import { Onboarding, onboardingState } from "./Onboarding";
import { connectSetup, type SetupPatch, type SetupProgress } from "./setup-sync";

const step = (id: string, done: boolean): SetupStep => ({
  id,
  title: `Step ${id}`,
  href: `#/${id}`,
  action: `Do ${id}`,
  done,
});
const steps = [step("project", true), step("environments", false), step("secret", false), step("connect", false)];
const blank: SetupProgress = {
  track: "workspace",
  panel: "open",
  chapter: 0,
  celebrated: [],
  tours: [],
  audit_opened_at: null,
};

let sent: SetupPatch[];
beforeEach(() => {
  localStorage.clear();
  sent = [];
  window.matchMedia = ((q: string) => ({ matches: q.includes("reduce"), media: q })) as typeof window.matchMedia;
});
const connect = (read: SetupProgress | null) =>
  connectSetup(
    vi.fn(async (p: SetupPatch) => void sent.push(p)),
    read,
  );

it("takes the server's progress over this browser's", () => {
  connect({ ...blank, panel: "folded", celebrated: ["project"] });
  render(<Onboarding workspace="server-wins" steps={steps} />);
  expect(onboardingState("server-wins")).toBe("folded");
  expect(screen.getByRole("button", { name: /Open Locksmith Setup/ })).toBeTruthy();
  // The step the server already celebrated does not celebrate again.
  expect(sent.some((p) => p.celebrated)).toBe(false);
});

it("sends this browser's progress up when the server has none, and every change after", () => {
  localStorage.setItem("locksmith.console.onboarding", JSON.stringify({ "from-browser": "folded" }));
  connect(blank);
  render(<Onboarding workspace="from-browser" steps={steps} />);
  expect(sent[0]).toMatchObject({ panel: "folded", chapter: 0 });
  fireEvent.click(screen.getByRole("button", { name: /Open Locksmith Setup/ }));
  expect(sent).toContainEqual({ panel: "open" });
});

it("keeps to this browser on sample data", () => {
  connect(null);
  render(<Onboarding workspace="sample" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Setup" }));
  expect(onboardingState("sample")).toBe("folded");
});
