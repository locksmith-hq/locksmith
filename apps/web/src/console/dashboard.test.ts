import { expect, test } from "vitest";
import { dashboardOf, setupOf, type DashboardInput, type SetupInput } from "./Dashboard";
import type { Agent, Member, Secret, Session } from "./data";

const now = 1_800_000_000;
const h = 3600;
const d = 24 * h;
const session = (agent: string, started: number, state: Session["state"] = "active"): Session => ({
  id: `${agent}-${started}`,
  agent,
  project: "p",
  env: "prod",
  secrets: [],
  started,
  expires: started + 900,
  state,
});
const secret = (project: string, updated: number, lastUsed: number | null, grants: Secret["grants"] = []): Secret => ({
  id: `${project}-${updated}`,
  project,
  env: "prod",
  name: "K",
  version: 1,
  updated,
  lastUsed,
  grants,
});
const member = (role: string, seen: number) => ({ name: role, email: `${role}@x`, role, team: "", seen }) as Member;

const input: DashboardInput = {
  now,
  paused: false,
  events: [
    { at: now - h, outcome: "denied" },
    { at: now - 2 * d, outcome: "ok" },
    { at: now - 8 * d, outcome: "denied" },
  ],
  agents: [{ name: "a", block: null } as Agent, { name: "b", block: { until: null } } as Agent],
  members: [member("Owner", now - h), member("Member", now - 3 * d), member("Member", now - 60)],
  sessions: [session("a", now - 60), session("a", now - 2 * h, "expired"), session("b", now - 30 * d, "revoked")],
  secrets: [
    secret("api", now - 2 * d, now - h, [
      { agent: "a", expires: now + 2 * h },
      { agent: "b", expires: null },
    ]),
    secret("api", now - 40 * d, null, [{ agent: "a", expires: now + 3 * d }]),
    secret("web", now - 100 * d, now - 31 * d),
  ],
};
const data = dashboardOf(input);

test("counts what is live, idle and who is active", () => {
  expect(data.live).toBe(1);
  expect(data.agentsLive).toBe(1);
  expect(data.users).toBe(3);
  expect(data.usersToday).toBe(2);
  expect(data.secrets).toBe(3);
  expect(data.projects).toBe(2);
  expect(data.grants).toBe(3);
  expect(data.expiringSoon).toBe(1);
  expect(data.idle).toBe(2);
  expect(data.refused).toBe("1");
  expect(data.withheld).toBe("0");
  expect(dashboardOf({ ...input, capped: true }).refused).toBe("1+");
});

test("sessions per day and by hour cover only their window, today last", () => {
  expect(data.perDay).toHaveLength(14);
  expect(data.perDay.reduce((n, x) => n + x.count, 0)).toBe(2);
  expect(data.heat).toHaveLength(7);
  expect(data.heat.every((r) => r.hours.length === 24)).toBe(true);
  expect(data.heat.flatMap((r) => r.hours).reduce((n, x) => n + x, 0)).toBe(2);
});

test("ranked and aged series", () => {
  expect(data.byProject).toEqual([
    { name: "api", count: 2 },
    { name: "web", count: 1 },
  ]);
  expect(data.byAgent).toEqual([
    { name: "a", count: 2 },
    { name: "b", count: 1 },
  ]);
  expect(data.byRole).toEqual([
    { name: "Member", count: 2 },
    { name: "Owner", count: 1 },
  ]);
  expect(data.ages.map((a) => a.count)).toEqual([1, 0, 1, 1]);
});

test("banners: red when agents are paused, amber for what needs someone soon, none when all is well", () => {
  expect(data.banners.map((b) => [b.tone, b.title])).toEqual([
    ["warning", "1 grant expires within a day"],
    ["warning", "1 agent is blocked"],
    ["warning", "1 secret unchanged for 90 days or more"],
  ]);
  expect(dashboardOf({ ...input, paused: true }).banners[0]?.tone).toBe("danger");
  const withheld = dashboardOf({ ...input, events: [{ at: now - h, outcome: "redaction_failed" }] }).banners[0];
  expect([withheld?.tone, withheld?.title]).toEqual(["danger", "1 response withheld this week: redaction failed"]);
  expect(dashboardOf({ ...input, agents: [], secrets: [] }).banners).toEqual([]);
});

test("a secret made this week and never used is not idle yet", () => {
  expect(dashboardOf({ ...input, secrets: [secret("api", now - 60, null)] }).idle).toBe(0);
});

test("a decoy is not counted as one of the workspace's secrets", () => {
  const decoy = { ...secret("api", now - 200 * d, null), decoy: true };
  const with_ = dashboardOf({ ...input, secrets: [...input.secrets, decoy] });
  expect(with_.secrets).toBe(3);
  expect(with_.idle).toBe(dashboardOf(input).idle);
});

test("an old AWS role is a secret, but has no value to rotate", () => {
  const role = { ...secret("api", now - 200 * d, null), cloudRole: true };
  const with_ = dashboardOf({ ...input, secrets: [...input.secrets, role] });
  expect(with_.secrets).toBe(4);
  expect(with_.ages).toEqual(data.ages);
  expect(with_.banners).toEqual(data.banners);
  expect(dashboardOf({ ...input, secrets: [role] }).charts.ages).toBe(false);
});

test("a new workspace draws no empty chart", () => {
  const empty = dashboardOf({ ...input, sessions: [], secrets: [], members: [member("Owner", now)] });
  expect(empty.charts).toEqual({ sessions: false, ages: false, roles: false, projects: false, agents: false });
  expect(Object.values(data.charts).every(Boolean)).toBe(true);
});

const fresh: SetupInput = {
  projects: [],
  secrets: [],
  agents: [],
  clients: 0,
  sessions: 0,
  connections: 0,
  members: [member("Owner", now)],
  scopeGrants: 0,
  requireCode: false,
  canSend: true,
  sso: false,
  ssoLogin: false,
  auditSeen: false,
};
const ticked = (i: SetupInput) => Object.fromEntries(setupOf(i).map((s) => [s.id, s.done]));
const ids = (i: SetupInput) => setupOf(i).map((s) => s.id);

test("setup: a new workspace has ten steps to do, each with its page", () => {
  const steps = setupOf(fresh);
  expect(steps.map((s) => [s.id, s.done, s.href])).toEqual([
    ["project", false, "#/projects"],
    ["environments", false, "#/environments"],
    ["secret", false, "#/secrets"],
    ["connect", false, "#/mcp"],
    ["access", false, "#/access/grants"],
    ["call", false, "#/access/sessions"],
    ["sync", false, "#/integrations"],
    ["invite", false, "#/members"],
    ["sign-in", false, "#/settings/sign-in"],
    ["audit", false, "#/activity"],
  ]);
  expect(steps.find((s) => s.id === "sign-in")?.title).toBe("Require 2FA");
  expect(setupOf({ ...fresh, sso: true }).find((s) => s.id === "sign-in")?.title).toBe("Require 2FA or set up SSO");
});

test("setup: each step ticks itself from what the workspace holds", () => {
  const all = ticked({
    ...fresh,
    projects: [{ prod: ["production"] }],
    secrets: input.secrets,
    clients: 1,
    sessions: 1,
    connections: 1,
    members: input.members,
    requireCode: true,
    auditSeen: true,
  });
  expect(Object.values(all).every(Boolean)).toBe(true);
  // A project with no production environment is made, but production is not marked yet.
  expect(ticked({ ...fresh, projects: [{ prod: [] }] })).toMatchObject({ project: true, environments: false });
  // An enrolled agent counts as a connected tool; a whole-environment grant counts as access.
  expect(ticked({ ...fresh, agents: input.agents, scopeGrants: 1 })).toMatchObject({ connect: true, access: true });
  // Signing in through the company's provider means single sign-on is set up.
  expect(ticked({ ...fresh, ssoLogin: true })["sign-in"]).toBe(true);
});

test("setup: a decoy is not a first secret, and a secret with no grant is not access", () => {
  const decoy = { ...secret("api", now, null, [{ agent: "a", expires: null }]), decoy: true };
  expect(ticked({ ...fresh, secrets: [decoy] })).toMatchObject({ secret: false, connect: false, access: false });
  expect(ticked({ ...fresh, secrets: [secret("api", now, null)] })).toMatchObject({
    secret: true,
    connect: false,
    access: false,
  });
});

test("setup: without email the sign-in step is single sign-on only, or left out when the plan has none", () => {
  const sso = setupOf({ ...fresh, canSend: false, sso: true }).find((s) => s.id === "sign-in");
  expect([sso?.title, sso?.href]).toEqual(["Set up SSO", "#/settings/sso"]);
  expect(ids({ ...fresh, canSend: false })).not.toContain("sign-in");
});
