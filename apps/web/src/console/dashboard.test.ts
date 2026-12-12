import { expect, test } from "vitest";
import { dashboardOf, type DashboardInput } from "./Dashboard";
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
