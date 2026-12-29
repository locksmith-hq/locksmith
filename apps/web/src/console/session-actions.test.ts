import { describe, expect, it, test } from "vitest";
import type { AuditEvent } from "@locksmith/control-plane-client";
import {
  actionFilterOf,
  extraOf,
  filterSample,
  foldAttempts,
  endOf,
  resultOf,
  sampleActions,
  titleOf,
  toAction,
  toneOf,
} from "./session-actions";

type Ev = Omit<Partial<AuditEvent>, "attrs"> &
  Pick<AuditEvent, "kind" | "outcome"> & { attrs?: Record<string, unknown> };
/** A ledger event as the API returns it; attributes are tagged (`{"host": {"host": "..."}}`). */
const event = ({ attrs = {}, ...e }: Ev): AuditEvent =>
  ({
    seq: 1,
    id: "e1",
    at: "2026-12-05T10:00:00Z",
    actor: "agent:a1",
    prev_digest: "0".repeat(64),
    digest: "ab".repeat(32),
    ...e,
    attrs,
  }) as AuditEvent;

describe("session actions", () => {
  it("reads a relay call as its method, host and status, never more", () => {
    const a = toAction(
      event({
        kind: "relay.outcome",
        outcome: "ok",
        target: "secret:s1",
        attrs: {
          method: { code: "post" },
          host: { host: "api.stripe.com" },
          status: { int: 201 },
          attempt_id: { id: "e0" },
        },
      }),
    );
    expect(a).toMatchObject({ method: "POST", host: "api.stripe.com", status: 201, secret: "secret:s1" });
    expect(titleOf(a)).toBe("POST api.stripe.com");
    expect(resultOf(a)).toBe("Answered 201");
    expect(toneOf(a)).toBeUndefined();
  });

  it("folds an attempt into its outcome, and keeps one with no outcome", () => {
    const attempt = toAction(event({ id: "e0", kind: "relay.attempt", outcome: "pending" }));
    const outcome = toAction(
      event({ id: "e1", kind: "relay.outcome", outcome: "ok", attrs: { attempt_id: { id: "e0" } } }),
    );
    const lone = toAction(event({ id: "e2", kind: "relay.attempt", outcome: "pending" }));
    expect(foldAttempts([lone, outcome, attempt]).map((a) => a.id)).toEqual(["e2", "e1"]);
    expect(resultOf(lone)).toBe("Sent, no answer recorded");
    expect(toneOf(lone)).toBe("warning");
  });

  it("names refusals with their reason", () => {
    const paused = toAction(
      event({ kind: "agent.refused", outcome: "denied", attrs: { reason: { code: "agents_paused" } } }),
    );
    expect(titleOf(paused)).toBe("Request refused");
    expect(resultOf(paused)).toBe("Denied: Agents paused");
    expect(toneOf(paused)).toBe("danger");
    const noGrant = toAction(event({ kind: "git.denied", outcome: "no_grant", attrs: { method: { code: "get" } } }));
    expect(resultOf(noGrant)).toBe("No grant");
    const tool = toAction(
      event({
        kind: "mcp.upstream_call",
        outcome: "denied",
        attrs: {
          upstream: { text: "linear" },
          tool: { text: "delete_issue" },
          decision: { code: "deny" },
          reason: { code: "deny" },
        },
      }),
    );
    expect(titleOf(tool)).toBe("linear MCP tool delete_issue");
    expect(resultOf(tool)).toBe("Refused: a deny rule covers the tool");
    expect(extraOf(tool)).toEqual([]);
    const hidden = toAction(
      event({
        kind: "mcp.upstream_call",
        outcome: "denied",
        attrs: { tool: { text: "drop_table" }, decision: { code: "hide" }, reason: { code: "hide" } },
      }),
    );
    expect(resultOf(hidden)).toBe("Refused: no rule lets this agent see the tool");
    const held = toAction(
      event({
        kind: "mcp.upstream_call",
        outcome: "denied",
        attrs: { tool: { text: "merge" }, decision: { code: "hold" }, reason: { code: "hold" } },
      }),
    );
    expect(resultOf(held)).toBe("Held, not run: the tool changed since its review, or a rule asks for approval");
    expect(toneOf(held)).toBe("warning");
    const failed = toAction(
      event({ kind: "mcp.upstream_outcome", outcome: "error", attrs: { reason: { code: "upstream_unreachable" } } }),
    );
    expect(resultOf(failed)).toBe("Failed: the server could not be reached");
  });

  it("reads a relayed question and its answer", () => {
    const asked = toAction(
      event({
        kind: "mcp.input_required",
        outcome: "ok",
        attrs: { upstream: { text: "docs" }, tool: { text: "pick" }, round: { int: 1 } },
      }),
    );
    expect(titleOf(asked)).toBe("docs MCP tool pick asked the user");
    expect(resultOf(asked)).toBe("Question passed to the user");
    const declined = toAction(
      event({
        kind: "mcp.input_answered",
        outcome: "ok",
        attrs: { tool: { text: "pick" }, action: { code: "decline" } },
      }),
    );
    expect(resultOf(declined)).toBe("Declined");
    const secret = toAction(
      event({ kind: "mcp.input_required", outcome: "denied", attrs: { reason: { code: "input_asks_for_secret" } } }),
    );
    expect(resultOf(secret)).toBe("Refused: the server's form asked for a credential");
  });

  it("reads a skill file refused for holding the credential", () => {
    const read = toAction(
      event({
        kind: "mcp.skill_file_read",
        outcome: "denied",
        attrs: {
          upstream: { text: "docs" },
          tool: { text: "skill.deploy" },
          reason: { code: "skill_contains_secret" },
        },
      }),
    );
    expect(titleOf(read)).toBe("docs MCP skill deploy file");
    expect(resultOf(read)).toBe("Refused: the skill's file holds the server's stored credential");
  });

  it("turns the picked types and results into a server filter", () => {
    expect(actionFilterOf([], [])).toEqual({});
    expect(actionFilterOf(["Git", "MCP tools"], ["Refused or failed"])).toEqual({
      kind: ["git.*", "mcp.*"],
      result: ["failed"],
    });
  });
});

test("sample actions follow the session: its secrets' hosts, newest first, and filter like the server", () => {
  const s = {
    id: "tok_1",
    secrets: ["STRIPE_SECRET_KEY"],
    started: 1000,
    lastSeen: 1600,
    expires: 2000,
    calls: 4,
    kind: "http",
  };
  const actions = sampleActions(s, (n) => `secret:${n}`);
  expect(actions).toHaveLength(4);
  expect(actions[0]!.at).toBe(1600);
  expect(actions.every((a, i) => i === 0 || a.at < actions[i - 1]!.at)).toBe(true);
  expect(actions.every((a) => a.host === "api.stripe.com" && a.secret === "secret:STRIPE_SECRET_KEY")).toBe(true);
  expect(filterSample(actions, { kind: ["relay.*"] })).toHaveLength(4);
  expect(filterSample(actions, { kind: ["git.*"] })).toHaveLength(0);
  expect(filterSample(actions, { result: ["failed"] })).toHaveLength(0);
});

test.each([
  ["relay.outcome", "ok", { status: 200 }, "done", undefined],
  ["relay.outcome", "ok", { status: 500 }, "failed", "warning"],
  ["relay.outcome", "ok", { status: 401 }, "failed", "warning"],
  ["db.session.closed", "ok", { reason: "client_closed" }, "neutral", undefined],
  ["db.session.closed", "ok", { reason: "error" }, "failed", "warning"],
  ["db.session.closed", "ok", { reason: "revoked" }, "failed", "warning"],
  ["mcp.input_answered", "ok", { action: "accept" }, "done", undefined],
  ["mcp.input_answered", "ok", { action: "decline" }, "neutral", undefined],
  ["relay.denied", "denied", { reason: "no_grant" }, "failed", "danger"],
  ["relay.attempt", "pending", {}, "waiting", "warning"],
])("%s that is %s with %j ends as %s", (kind, outcome, attrs, end, tone) => {
  const a = toAction(event({ kind, outcome, attrs }));
  expect([endOf(a), toneOf(a)]).toEqual([end, tone]);
});
