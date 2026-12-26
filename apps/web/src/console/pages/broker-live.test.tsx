// @vitest-environment jsdom
// The Access Broker's Sessions page on a workspace connected to the API: what the ledger's events read as, and ending one.
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { AuditEvent } from "@locksmith/control-plane-client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

const fake = vi.hoisted(() => ({
  databaseSessionEvents: vi.fn(),
  sessions: vi.fn(),
  revokeSessions: vi.fn(),
}));
vi.mock("../live", async (load) => ({
  ...(await load<typeof import("../live")>()),
  isLive: () => true,
  refName: (ref: string) => ({ "agent:a1": "codex", "agent:a2": "bot", "secret:s1": "SHOP_DB" })[ref] ?? ref,
  send: async (call: (r: typeof fake) => unknown) => call(fake),
}));
const { pages } = await import("./broker");
const { databaseSessions, LONGEST, mergeEvents } = await import("./broker-live-data");
const { changed } = await import("../live-updates");
const { useBindings } = await import("./bindings-data");
const Page = pages["broker/sessions"]!;

/** The events happened in the last minute. */
const T = Math.floor(Date.now() / 1000) - 60;
const event = (seq: number, kind: string, attrs: Record<string, unknown> = {}, more: Partial<AuditEvent> = {}) =>
  ({
    seq,
    id: `evt_${seq}`,
    at: new Date((T + seq) * 1000).toISOString(),
    kind: `db.session.${kind}`,
    category: "gateway",
    actor: "agent:a1",
    target: "secret:s1",
    outcome: "ok",
    attrs: { host: { host: "db.example.com" }, port: { int: 5432 }, session_id: { id: "ses_1" }, ...attrs },
    prev_digest: "",
    digest: "",
    ...more,
  }) as AuditEvent;
const opened = event(10, "opened");
const closed = event(
  20,
  "closed",
  {
    attempt_id: { id: "evt_10" },
    reason: { code: "client_closed" },
    duration_ms: { int: 10_000 },
    bytes_in: { int: 5 },
    bytes_out: { int: 2048 },
  },
  {},
);
const refused = event(30, "denied", { session_id: { id: "ses_2" } }, { actor: "agent:a2", outcome: "no_grant" });

beforeEach(() => {
  fake.databaseSessionEvents.mockReset().mockResolvedValue({ events: [refused, opened], next: null });
  fake.sessions.mockReset().mockResolvedValue([{ id: "ses_1", state: "active" }]);
  fake.revokeSessions.mockReset().mockResolvedValue([]);
  useBindings.set([{ id: "b", kind: "pg", name: "x", spec: { secret_id: "s1", database: "shop" } }]);
});
afterEach(cleanup);

test("an end is matched to its start", () => {
  const states = new Map([["ses_1", "active"]]);
  expect(databaseSessions([closed, opened], states, T + 60)).toMatchObject([
    { id: "evt_10", status: "ended", how: "Finished", lasted: 10, received: 2048, started: T + 10 },
  ]);
  expect(databaseSessions([refused, opened], states, T + 60).map((s) => s.status)).toEqual(["open", "refused"]);
  expect(mergeEvents([opened, closed], [closed, refused]).map((e) => e.seq)).toEqual([10, 20, 30]);
});

test("a session with no end is open, ending or over by its agent's session and its age", () => {
  const one = (state: string | null, now = T + 60) =>
    databaseSessions([opened], new Map(state ? [["ses_1", state]] : []), now)[0];
  expect(one("active")).toMatchObject({ status: "open", canEnd: true });
  // Another user's agent: a member does not see its session, so nothing says it is over, and it is not theirs to end.
  expect(one(null)).toMatchObject({ status: "open", canEnd: false });
  for (const state of ["revoked", "blocked"]) expect(one(state)).toMatchObject({ status: "ending" });
  // The agent signed on, the gateway that ran the session did not: no longer open, nor something to end.
  const late = one("active", T + 10 + LONGEST + 1);
  expect(late).toMatchObject({ status: "ended", how: "End not recorded" });
  expect(late?.canEnd).toBeUndefined();
});

test("a refused session says why and cannot be ended", async () => {
  render(<Page say={vi.fn()} />);
  const row = (await screen.findByText("Refused: The agent has no access")).closest("tr")!;
  expect(within(row).getByText("bot")).toBeTruthy();
  expect(within(row).queryByRole("button", { name: /^End / })).toBeNull();
});

test("ending an open session asks first, then revokes the agent's session", async () => {
  const say = vi.fn();
  render(<Page say={say} />);
  await userEvent.click(await screen.findByRole("button", { name: "End codex's session on shop" }));
  expect(fake.revokeSessions).not.toHaveBeenCalled();
  fake.sessions.mockResolvedValue([{ id: "ses_1", state: "revoked" }]);
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "End session" }));
  await waitFor(() => expect(fake.revokeSessions).toHaveBeenCalledWith(["ses_1"], false));
  expect(say).toHaveBeenCalledWith("Ended codex's session. Its queries stop within 10 seconds.");
  expect(await screen.findByText("Ending…")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^End codex/ })).toBeNull();
  // The gateway writes the end a few seconds later, and the server says sessions changed.
  const end = event(40, "closed", {
    attempt_id: { id: "evt_10" },
    reason: { code: "revoked" },
    duration_ms: { int: 3000 },
  });
  fake.databaseSessionEvents.mockResolvedValue({ events: [end, refused, opened], next: null });
  act(() => changed("sessions"));
  expect(await screen.findByText("Stopped: ended by a user, or access removed", {}, { timeout: 5000 })).toBeTruthy();
});

test("a refresh reads back to the events it has, so none is skipped", async () => {
  render(<Page say={vi.fn()} />);
  await screen.findByText("Open");
  fake.databaseSessionEvents.mockImplementation(async (cursor: string | null) =>
    cursor ? { events: [closed, opened], next: null } : { events: [event(50, "opened")], next: "c1" },
  );
  act(() => changed("sessions"));
  expect(await screen.findByText("Finished", {}, { timeout: 5000 })).toBeTruthy();
  expect(screen.getByText("Open")).toBeTruthy();
});

test("a refusal of the API is shown, and the session stays", async () => {
  fake.revokeSessions.mockRejectedValue(new Error("You cannot stop this agent."));
  render(<Page say={vi.fn()} />);
  await userEvent.click(await screen.findByRole("button", { name: /^End codex/ }));
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "End session" }));
  expect(await screen.findByText("You cannot stop this agent.")).toBeTruthy();
  expect(screen.getByRole("button", { name: /^End codex/, hidden: true })).toBeTruthy();
  // A refresh that works does not take the reason away.
  const reads = fake.databaseSessionEvents.mock.calls.length;
  act(() => changed("sessions"));
  await waitFor(() => expect(fake.databaseSessionEvents.mock.calls.length).toBeGreaterThan(reads), { timeout: 5000 });
  expect(screen.getByText("You cannot stop this agent.")).toBeTruthy();
});

test("older sessions load on request, and a workspace with none says how to get one", async () => {
  fake.databaseSessionEvents.mockImplementation(async (cursor: string | null) =>
    cursor ? { events: [closed, opened], next: null } : { events: [refused], next: "c1" },
  );
  render(<Page say={vi.fn()} />);
  await userEvent.click(await screen.findByRole("button", { name: "Load older" }));
  expect(await screen.findByText("Finished")).toBeTruthy();
  expect(screen.getByText("2.0 KB")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
  cleanup();
  fake.databaseSessionEvents.mockResolvedValue({ events: [], next: null });
  render(<Page say={vi.fn()} />);
  expect(await screen.findByText("No database sessions yet")).toBeTruthy();
});

test("a list that cannot be read says so", async () => {
  fake.databaseSessionEvents.mockRejectedValue(new Error("No answer from Locksmith."));
  render(<Page say={vi.fn()} />);
  expect(await screen.findByText("No answer from Locksmith.")).toBeTruthy();
  expect(screen.queryByText("No database sessions yet")).toBeNull();
});
