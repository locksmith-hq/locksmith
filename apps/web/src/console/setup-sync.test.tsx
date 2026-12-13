import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import type { SetupStep } from "./Dashboard";
import { Onboarding, onboardingState } from "./Onboarding";
import { connectSetup, mergePatch, saveSetup, serverSetup, type SetupPatch, type SetupProgress } from "./setup-sync";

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
  failing = false;
  window.matchMedia = ((q: string) => ({ matches: q.includes("reduce"), media: q })) as typeof window.matchMedia;
});
let failing = false;
const connect = (read: SetupProgress | null, org = "org_1") =>
  connectSetup(
    vi.fn(async (p: SetupPatch) => {
      sent.push(p);
      if (failing) throw new Error("hold");
    }),
    org,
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
  expect(sent.at(-1)).toMatchObject({ panel: "open" });
});

it("keeps to this browser on sample data", () => {
  connect(null);
  render(<Onboarding workspace="sample" steps={steps} />);
  fireEvent.click(screen.getByRole("button", { name: "Close Locksmith Setup" }));
  expect(onboardingState("sample")).toBe("folded");
});

it("sends a failed save again with the next one, and at the next load it stands over the server's copy", async () => {
  connect(blank, "org_hold");
  failing = true;
  saveSetup({ panel: "off" });
  await Promise.resolve();
  saveSetup({ celebrated: ["project"] });
  expect(sent.at(-1)).toEqual({ panel: "off", celebrated: ["project"] });
  // The next page load: the server still has the old copy.
  sent = [];
  failing = false;
  connect({ ...blank, celebrated: ["secret"] }, "org_hold");
  expect(serverSetup()).toMatchObject({ panel: "off", celebrated: ["secret", "project"] });
  expect(sent).toEqual([{ panel: "off", celebrated: ["project"] }]);
  await new Promise((r) => setTimeout(r));
  // Saved: nothing is sent again.
  saveSetup({ chapter: 1 });
  expect(sent.at(-1)).toEqual({ chapter: 1 });
});

it("adds ids up and keeps the later panel", () => {
  expect(mergePatch({ panel: "off", tours: ["a"] }, { panel: "open", tours: ["b"], audit_opened: true })).toEqual({
    panel: "open",
    tours: ["a", "b"],
    audit_opened: true,
  });
});

it("sends a step that got done after the panel opened", () => {
  connect({ ...blank, celebrated: ["project"] }, "org_tick");
  const { rerender } = render(<Onboarding workspace="ticks" steps={steps} />);
  const now = steps.map((s) => (s.id === "environments" ? { ...s, done: true } : s));
  rerender(<Onboarding workspace="ticks" steps={now} />);
  expect(sent).toContainEqual({ celebrated: ["environments"] });
});
