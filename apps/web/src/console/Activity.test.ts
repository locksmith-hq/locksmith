import { describe, expect, test } from "vitest";
import type { Agent, Event, Member, Secret } from "./data";
import { createElement } from "react";
import { render, screen } from "@testing-library/react";
import * as seed from "./data";
import { recordedOf } from "./live";
import { ActivityLog, runsOf } from "./Activity";
import { eventLabel } from "./Activity";
import { auditFilterOf, matchesSample, type Lookup } from "./activityFilter";

const agent = (name: string, type: "person" | "agent_identity", email?: string, product?: string): Agent => ({
  name,
  description: "",
  icon: type === "person" ? "s_claude" : "run",
  machine: "",
  enrolled: 0,
  lastSeen: 0,
  profile: {
    type,
    credential: "oauth",
    ...(product ? { product } : {}),
    ...(email ? { person: { email } } : {}),
  } as Agent["profile"],
});
const member = (email: string): Member => ({ name: email, email, role: "Member", team: "", seen: 0 });
const secret = (id: string, project: string, env: string, name: string): Secret => ({
  id,
  project,
  env,
  name,
  version: 1,
  updated: 0,
  lastUsed: null,
  grants: [],
});

const l: Lookup = {
  agents: [
    agent("Claude Code", "person", "dana@acme.example", "Claude Code"),
    agent("Cursor", "person", "ravi@acme.example", "Cursor"),
    agent("ci-deploy", "agent_identity"),
  ],
  members: [member("dana@acme.example"), member("ravi@acme.example")],
  secrets: [
    secret("s1", "pay", "production", "STRIPE_KEY"),
    secret("s2", "web", "production", "STRIPE_KEY"),
    secret("s3", "pay", "staging", "OPENAI_KEY"),
  ],
  agentIds: (n) => ({ "Claude Code": ["a1"], Cursor: ["a2"], "ci-deploy": ["a3"] })[n] ?? [],
  memberIds: (e) => ({ "dana@acme.example": ["u1"], "ravi@acme.example": ["u2"] })[e] ?? [],
  projectIds: (p) => ({ pay: ["p1"], web: ["p2"] })[p] ?? [],
  envIds: (name, projects) =>
    [
      ["pay", "production", "e1"],
      ["pay", "staging", "e2"],
      ["web", "production", "e3"],
    ]
      .filter(([p, e]) => e === name && (!projects.length || projects.includes(p!)))
      .map(([, , id]) => id!),
};

describe("auditFilterOf", () => {
  test("no picks filter nothing", () => {
    expect(auditFilterOf({ f: {}, q: "  " }, l)).toEqual({});
  });

  test("a person is the person and the agents they connected", () => {
    expect(auditFilterOf({ f: { person: ["dana@acme.example"] }, q: "" }, l)).toEqual({
      actor: ["agent:a1", "user:u1"],
    });
  });

  test("filters on who acted combine with AND, and an empty overlap matches nothing", () => {
    expect(auditFilterOf({ f: { agentType: ["User's agent"], client: ["Cursor"] }, q: "" }, l)).toEqual({
      actor: ["agent:a2"],
    });
    expect(auditFilterOf({ f: { person: ["dana@acme.example"], agent: ["Cursor"] }, q: "" }, l)).toBeNull();
  });

  test("events, outcomes, actors, places, secrets, window and search", () => {
    const now = Date.parse("2026-12-04T12:00:00Z") / 1000;
    const f = auditFilterOf(
      {
        f: {
          event: ["Grants", "Secret use by agents"],
          outcome: ["Refused or failed"],
          by: ["Agents", "Service accounts"],
          project: ["pay"],
          env: ["production"],
          secret: ["STRIPE_KEY"],
          when: ["Last 24 hours"],
        },
        q: " stripe ",
      },
      l,
      now,
    );
    expect(f).toEqual({
      kind: ["relay.*", "credential.*", "git.*", "aws.*", "gcp.*", "ssh.*", "db.*", "lease.*", "grant.*"],
      result: ["failed"],
      actor_type: ["agent", "serviceaccount"],
      project: ["p1"],
      environment: ["e1"],
      target: ["secret:s1"],
      from: "2026-12-03T12:00:00.000Z",
      q: "stripe",
    });
  });

  test("a page asks the server for its area's events only", () => {
    expect(auditFilterOf({ f: {}, q: "", area: "secrets", scope: ["pay"] }, l)).toEqual({
      category: ["secrets"],
      project: ["p1"],
    });
    expect(auditFilterOf({ f: { event: ["Bindings"] }, q: "", area: "gateway" }, l)).toEqual({
      category: ["gateway"],
      kind: ["binding.*"],
    });
  });

  test("a page limited to projects asks for those projects, and a pick outside them matches nothing", () => {
    expect(auditFilterOf({ f: {}, q: "", scope: ["web"] }, l)).toEqual({ project: ["p2"] });
    expect(auditFilterOf({ f: { project: ["pay"] }, q: "", scope: ["web"] }, l)).toBeNull();
    expect(auditFilterOf({ f: { env: ["staging"] }, q: "", scope: ["web"] }, l)).toBeNull();
  });
});

describe("eventLabel", () => {
  test("a relay outcome reads as used only when the call went out", () => {
    expect(eventLabel("relay.outcome", "ok")).toBe("Secret used");
    expect(eventLabel("relay.outcome", "denied")).toBe("Secret use refused");
    expect(eventLabel("relay.outcome", "no_grant")).toBe("Secret use refused");
    expect(eventLabel("relay.outcome", "upstream_timeout")).toBe("Secret use failed");
    expect(eventLabel("relay.denied", "no_grant")).toBe("Secret use refused");
    expect(eventLabel("something.new", "ok")).toBe("something.new");
    for (const kind of ["mcp.rule_added", "sso.connection_added", "scim.user.provisioned", "licence.uploaded"])
      expect(eventLabel(kind, "ok")).not.toBe(kind);
    expect(eventLabel("decoy.created", "ok")).toBe("Decoy secret made");
    expect(eventLabel("org.domain_verified", "ok")).toBe("Domain verified");
    expect(eventLabel("recording.secret_read", "ok")).toBe("Secrets read by an agent");
    expect(eventLabel("recording.secret_read", "denied")).toBe("Agent refused a file with secrets");
  });
});

describe("matchesSample", () => {
  const ev = (over: Partial<Event>): Event => ({
    seq: 1,
    at: 1000,
    label: "Secret used",
    target: "pay/production/STRIPE_KEY → api.stripe.com",
    actor: "ci-deploy",
    outcome: "ok",
    digest: "",
    ...over,
  });

  test("applies the same picks to sample events", () => {
    const e = ev({});
    expect(matchesSample(e, { f: {}, q: "" }, l, 1000)).toBe(true);
    expect(matchesSample(e, { f: { project: ["pay"], env: ["production"] }, q: "" }, l, 1000)).toBe(true);
    expect(matchesSample(e, { f: { project: ["web"] }, q: "" }, l, 1000)).toBe(false);
    expect(matchesSample(e, { f: { secret: ["STRIPE_KEY"], agentType: ["Agent identity"] }, q: "" }, l, 1000)).toBe(
      true,
    );
    expect(matchesSample(e, { f: { outcome: ["Refused or failed"] }, q: "" }, l, 1000)).toBe(false);
    expect(matchesSample(e, { f: { event: ["Grants"] }, q: "" }, l, 1000)).toBe(false);
    expect(matchesSample(e, { f: { when: ["Last hour"] }, q: "" }, l, 1000 + 7200)).toBe(false);
    expect(matchesSample(e, { f: {}, q: "API.STRIPE" }, l, 1000)).toBe(true);
    expect(matchesSample(e, { f: {}, q: "", scope: ["web"] }, l, 1000)).toBe(false);
    expect(matchesSample(ev({ actor: "dana" }), { f: { by: ["Users"] }, q: "" }, l, 1000)).toBe(true);
  });

  test("Secret Management's Activity shows no agent or binding events, the gateway's no secret changes", () => {
    const used = ev({});
    const saved = ev({ label: "Version added", target: "pay/production/STRIPE_KEY v6", actor: "dana" });
    const enrolled = ev({ label: "Agent enrolled", target: "ci-deploy", actor: "dana" });
    expect(matchesSample(used, { f: {}, q: "", area: "secrets" }, l, 1000)).toBe(false);
    expect(matchesSample(enrolled, { f: {}, q: "", area: "secrets" }, l, 1000)).toBe(false);
    expect(matchesSample(saved, { f: {}, q: "", area: "secrets" }, l, 1000)).toBe(true);
    expect(matchesSample(used, { f: {}, q: "", area: "gateway" }, l, 1000)).toBe(true);
    expect(matchesSample(saved, { f: {}, q: "", area: "gateway" }, l, 1000)).toBe(false);
  });
});

describe("an empty ledger", () => {
  test("says what will show up there, with no filters to narrow nothing", () => {
    const kept = seed.events.splice(0);
    try {
      render(createElement(ActivityLog, { area: "gateway" }));
      expect(screen.getByText("No agent activity yet")).toBeTruthy();
      expect(screen.queryByRole("searchbox", { name: "Search activity" })).toBeNull();
      expect(screen.queryByRole("list", { name: "Activity" })).toBeNull();
    } finally {
      seed.events.push(...kept);
    }
  });

  test("keeps the filters while some are picked", () => {
    render(createElement(ActivityLog, { area: "gateway", start: { outcome: ["In progress"], by: ["Users"] } }));
    expect(screen.getByText("No activity matches")).toBeTruthy();
    expect(screen.getByRole("searchbox", { name: "Search activity" })).toBeTruthy();
  });
});

test("three or more of the same event in a row are one run, and no event is lost", () => {
  const at = new Date(2026, 11, 12, 12).getTime() / 1000;
  const e = (seq: number, over: Partial<seed.Event> = {}): seed.Event => ({
    seq,
    at: at - seq,
    label: "relay.denied",
    target: "secret:s1",
    actor: "agent:a1",
    outcome: "denied",
    digest: "",
    ...over,
  });
  const list = [e(1), e(2), e(3), e(4, { actor: "agent:a2" }), e(5), e(6), e(7, { outcome: "ok" })];
  expect(runsOf(list).map((r) => r.map((x) => x.seq))).toEqual([[1, 2, 3], [4], [5], [6], [7]]);
  // The same thing a day earlier is another run.
  expect(runsOf([e(1), e(2), e(3, { at: at - 86_400 })])).toHaveLength(3);
  // A call that went through records its start and its end, so repeats of it alternate and stay as they are; a refused
  // one records a single event, so a caller that keeps trying is one run.
  const sent = [1, 2, 3, 4, 5, 6].map((n) =>
    n % 2 ? e(n, { label: "relay.outcome", outcome: "ok" }) : e(n, { label: "relay.attempt", outcome: "pending" }),
  );
  expect(runsOf(sent)).toHaveLength(6);
});

test("secrets that an agent read name the file and the computer, and open the recording", () => {
  const attrs = { file: { text: "/p/.env" }, computer: { text: "dana-laptop" }, recording_id: { text: "rcd_12ab" } };
  expect(recordedOf(attrs)).toEqual({ about: "/p/.env on dana-laptop", recording: "rcd_12ab" });
  expect(recordedOf({ computer: { text: "ci" }, recording_id: { text: "../account" } })).toEqual({ about: "ci" });
  expect(recordedOf(null)).toEqual({});
  const event = (seq: number, label: string): seed.Event => ({
    seq,
    at: Date.now() / 1000 - seq,
    label,
    target: "org:o1",
    actor: "service:recorder",
    outcome: "ok",
    digest: "0",
    ...recordedOf(attrs),
  });
  const had = seed.events.splice(0);
  // The same file again and again: each one keeps its link.
  seed.events.push(...[1, 2, 3].map((n) => event(n, "recording.secret_read")));
  seed.events.push(event(4, "recording.changed"), event(5, "recording.cut"), event(6, "recording.expired"));
  render(createElement(ActivityLog, { framed: true }));
  const links = screen.getAllByRole("link", { name: "/p/.env on dana-laptop" });
  expect(links.map((l) => l.getAttribute("href"))).toEqual(Array(6).fill("#/access/recordings/rcd_12ab"));
  expect(links.map((l) => l.closest("li")!.dataset.kind)).toEqual([...Array(5).fill("revoked"), "allowed"]);
  seed.events.splice(0, seed.events.length, ...had);
});

test("the framed log shows a run of refusals as one row that counts them", () => {
  const keep = [...seed.events];
  const at = Math.floor(Date.now() / 1000);
  const refused = [1, 2, 3].map((n) => ({
    ...keep[0]!,
    seq: 9000 - n,
    at: at - n,
    label: "relay.denied",
    target: "",
    host: undefined,
    outcome: "denied" as const,
  }));
  seed.events.splice(0, Infinity, ...(refused as seed.Event[]));
  try {
    render(createElement(ActivityLog, { framed: true }));
    expect(screen.getByText("3 refused")).toBeTruthy();
    expect(screen.getAllByRole("button", { expanded: false }).some((b) => b.textContent?.includes("3 times"))).toBe(
      true,
    );
  } finally {
    seed.events.splice(0, Infinity, ...keep);
  }
});
