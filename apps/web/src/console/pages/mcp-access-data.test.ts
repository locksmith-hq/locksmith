import type { AuditEvent } from "@locksmith/control-plane-client";
import { expect, test } from "vitest";
import {
  callReason,
  callResult,
  cellText,
  cellTone,
  filterCalls,
  mapTotals,
  sampleAgentAccess,
  sampleCallEvents,
  sampleMap,
  sampleRulesNaming,
  toCalls,
} from "./mcp-access-data";
import { sampleState } from "./mcp-servers-data";

const NOW = Date.parse("2026-12-12T10:00:00Z");

test("one agent on every sample server: read tools allowed, the denied and unreviewed ones hidden", () => {
  const a = sampleAgentAccess(sampleState(), "claude-laptop", NOW);
  expect(a.servers).toHaveLength(1);
  const gh = a.servers[0]!;
  expect(gh.server).toEqual({
    server_id: "srv-github",
    slug: "github",
    display_name: "GitHub",
    catalog_key: "github",
    icon: null,
    serving: true,
  });
  expect(gh.reachable).toBe(true);
  const by = Object.fromEntries(gh.tools.map((t) => [t.name, t.decision]));
  expect(by).toMatchObject({
    get_issue: "allow",
    list_pull_requests: "allow",
    delete_repository: "hide",
    run_workflow: "hide",
  });
});

test("a server turned off reaches no agent, and the map says so", () => {
  const rows = sampleState();
  rows.servers[0]!.enabled = false;
  const m = sampleMap(rows, ["a", "b"], NOW);
  expect(m.cells.map((c) => [c.agent_id, c.reachable, c.allow])).toEqual([
    ["a", false, 0],
    ["b", false, 0],
  ]);
  expect(mapTotals(m)).toEqual({ reaching: 0, none: 2 });
  expect(cellText(m.cells[0]!)).toBe("No access");
});

test("a cell reads its counts, and its tone says whether anything is called freely", () => {
  expect(cellText({ reachable: true, allow: 2, approve: 1 })).toBe("2 allowed, 1 need approval");
  expect(cellText({ reachable: true, allow: 0, approve: 1 })).toBe("1 need approval");
  expect(cellTone({ reachable: true, allow: 0, approve: 1 })).toBe("approve");
  expect(cellTone({ reachable: true, allow: 3, approve: 0 })).toBe("allow");
  expect(cellTone({ reachable: true, allow: 0, approve: 0 })).toBe("none");
  const m = sampleMap(sampleState(), ["a", "b"], NOW);
  expect(mapTotals(m)).toEqual({ reaching: 2, none: 0 });
  expect(m.cells[0]).toMatchObject({ agent_id: "a", server_id: "srv-github", allow: 2, approve: 0, hidden: 4 });
});

test("rules naming a project, or the viewer and their agents", () => {
  const rows = sampleState();
  const base = rows.rules["srv-github"]![0]!;
  rows.rules["srv-github"]!.push(
    { ...base, id: "p", subject_kind: "project", subject_id: "acme-api" },
    { ...base, id: "u", subject_kind: "user", subject_id: "me@acme.example" },
    { ...base, id: "g", subject_kind: "agent", subject_id: "bot" },
    { ...base, id: "x", subject_kind: "agent", subject_id: "someone-elses" },
  );
  expect(sampleRulesNaming(rows, { projectId: "acme-api" }).map((r) => r.id)).toEqual(["p"]);
  expect(sampleRulesNaming(rows, { mine: ["me@acme.example", "bot"] }).map((r) => r.id)).toEqual(["u", "g"]);
});

const ev = (id: string, kind: string, at: string, outcome: string, attrs: Record<string, string>): AuditEvent => ({
  id,
  seq: 1,
  at,
  kind,
  actor: "agent:ag1",
  outcome,
  category: "gateway",
  target: null,
  digest: "",
  prev_digest: "",
  attrs: attrs as AuditEvent["attrs"],
});

test("each call is joined with its outcome by attempt, newest first", () => {
  const calls = toCalls([
    ev("e3", "mcp.upstream_outcome", "2026-12-12T09:00:02Z", "error", { attempt_id: "e1", reason: "upstream_error" }),
    ev("e2", "mcp.upstream_call", "2026-12-12T09:05:00Z", "denied", {
      upstream: "github",
      tool: "x",
      decision: "deny",
      reason: "deny",
      rule_id: "r2",
    }),
    ev("e1", "mcp.upstream_call", "2026-12-12T09:00:00Z", "pending", {
      upstream: "github",
      tool: "get_issue",
      decision: "allow",
    }),
    ev("e4", "mcp.upstream_call", "2026-12-12T09:06:00Z", "pending", {
      upstream: "linear",
      tool: "list",
      decision: "allow",
    }),
  ]);
  expect(calls.map((c) => [c.id, c.agent, c.server, c.tool, callResult(c).label, c.reason])).toEqual([
    ["e4", "ag1", "linear", "list", "Running", null],
    ["e2", "ag1", "github", "x", "Refused", "deny"],
    ["e1", "ag1", "github", "get_issue", "Failed", "upstream_error"],
  ]);
  expect(calls[1]!.ruleId).toBe("r2");
  expect(callReason("deny")).toBe("A deny rule covers the tool.");
  expect(callReason("something_new")).toBe("something_new");
  expect(callReason(null)).toBe("");
  expect(callReason("hide", "mcr_1")).toBe("A rule hides the tool from this agent.");
  expect(callReason("hide", null)).toBe("No rule lets this agent see the tool.");
});

test("typed ledger attributes read as text and an allowed call takes its outcome", () => {
  // As `GET /v1/audit/events` returns them: every value tagged with its type, ids as public ids.
  const typed = (attrs: Record<string, Record<string, string>>) => attrs as unknown as Record<string, string>;
  const calls = toCalls([
    ev(
      "evt_out",
      "mcp.upstream_outcome",
      "2026-12-12T09:00:02Z",
      "ok",
      typed({
        upstream: { text: "tools" },
        tool: { text: "search" },
        decision: { code: "allow" },
        attempt_id: { id: "evt_call" },
      }),
    ),
    ev(
      "evt_call",
      "mcp.upstream_call",
      "2026-12-12T09:00:00Z",
      "pending",
      typed({ upstream: { text: "tools" }, tool: { text: "search" }, decision: { code: "allow" } }),
    ),
    ev(
      "evt_hide",
      "mcp.upstream_call",
      "2026-12-12T09:01:00Z",
      "denied",
      typed({
        upstream: { text: "tools" },
        tool: { text: "drop_table" },
        decision: { code: "hide" },
        reason: { code: "hide" },
        rule_id: { id: "unknown" },
      }),
    ),
  ]);
  expect(calls.map((c) => [c.id, c.server, c.tool, callResult(c).label, c.reason])).toEqual([
    ["evt_hide", "tools", "drop_table", "Refused", "hide"],
    ["evt_call", "tools", "search", "Done", null],
  ]);
  expect(JSON.stringify(calls)).not.toContain("[object Object]");
});

test("calls filter by agent, server and what became of them", () => {
  const calls = toCalls(sampleCallEvents(NOW));
  expect(calls).toHaveLength(6);
  expect(callResult(calls.find((c) => c.tool === "merge_pull_request")!).label).toBe("Held");
  expect(filterCalls(calls, { result: "held" }).map((c) => c.tool)).toEqual(["merge_pull_request"]);
  expect(filterCalls(calls, { result: "refused" }).map((c) => c.tool)).toEqual(["delete_repository", "create_issue"]);
  expect(filterCalls(calls, { result: "done" })).toHaveLength(3);
  expect(filterCalls(calls, { agent: "claude-laptop" })).toHaveLength(3);
  expect(filterCalls(calls, { server: "linear" })).toHaveLength(0);
});
