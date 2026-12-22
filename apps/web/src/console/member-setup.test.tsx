import { act, render, renderHook, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { memberSetupOf, memberTrackOf, Onboarding, ownWork, useMemberSteps, type MemberSetupInput } from "./Onboarding";
import { connectSetup, type SetupPatch } from "./setup-sync";
import type { Agent, Event, Session } from "./data";

const base: MemberSetupInput = {
  write: true,
  wroteSecret: false,
  agents: 0,
  sessions: 0,
  twoFactor: false,
  canTwoFactor: true,
  visited: () => false,
};
const ids = (i: Partial<MemberSetupInput>) => memberSetupOf({ ...base, ...i }).map((s) => s.id);

beforeEach(() => {
  localStorage.clear();
  location.hash = "";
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
  const steps = memberSetupOf({ ...base, wroteSecret: true, twoFactor: true, visited: (id) => id === "projects" });
  const done = steps.filter((s) => s.done).map((s) => s.id);
  expect(done).toEqual(["projects", "secret", "two-factor"]);
});

it("shows a member's chapters, with Stay secure last", () => {
  const steps = memberSetupOf({
    ...base,
    wroteSecret: true,
    agents: 1,
    sessions: 1,
    visited: (id) => id === "projects",
  });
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

it("puts anyone who can write, or has no project yet, on the member track", () => {
  expect(memberTrackOf(["Viewer", "Developer"])).toBe("member");
  expect(memberTrackOf([undefined, undefined])).toBe("member");
  expect(memberTrackOf(["Viewer", undefined])).toBe("viewer");
});

it("counts only the member's own agents, their sessions and their own secret saves", () => {
  const agent = (name: string, email?: string) =>
    ({ name, profile: email ? { person: { email } } : undefined }) as unknown as Agent;
  const own = ownWork({
    email: "sam@acme.example",
    agents: [agent("mine", "sam@acme.example"), agent("theirs", "lea@acme.example")],
    sessions: [{ agent: "mine" }, { agent: "theirs" }, { agent: "theirs" }] as Session[],
    events: [
      { label: "secret.version_created", actor: "user:lea" },
      { label: "secret.read", actor: "user:sam" },
    ] as Event[],
    nameOf: (ref) => (ref === "user:sam" ? "sam@acme.example" : "lea@acme.example"),
  });
  expect(own).toEqual({ agents: 1, sessions: 1, wroteSecret: false });
});

it("ticks Open your projects when the member opens the page", () => {
  location.hash = "#/home";
  const { result } = renderHook(() => useMemberSteps({ ...base, write: false, workspace: "visits:viewer" }));
  expect(result.current[0]).toMatchObject({ id: "projects", done: false });
  act(() => {
    location.hash = "#/projects";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
  expect(result.current[0]).toMatchObject({ id: "projects", done: true });
});

it("keeps a viewer's progress off the server, which does not keep a viewer track yet", () => {
  const sent: SetupPatch[] = [];
  connectSetup(
    vi.fn(async (p: SetupPatch) => void sent.push(p)),
    "org_v",
    { track: "member", panel: "off", chapter: 0, celebrated: [], tours: [], audit_opened_at: null },
  );
  const steps = memberSetupOf({ ...base, write: false });
  render(<Onboarding workspace="org_v:viewer" track="viewer" steps={steps} />);
  // The member track's "off" does not hide the viewer's panel, and nothing the viewer does is sent.
  expect(screen.getByRole("heading", { name: "Getting started" })).toBeTruthy();
  expect(sent).toEqual([]);
});
