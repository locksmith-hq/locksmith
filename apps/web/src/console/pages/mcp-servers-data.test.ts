import type { McpRule, McpServer, McpServerTool } from "@locksmith/control-plane-client";
import { expect, test } from "vitest";
import {
  blankRule,
  HOLD_ALL,
  changedSinceReview,
  changesSinceReview,
  hintChanges,
  holdsChanges,
  policyWith,
  policyWithout,
  endOfLocalDay,
  formFromCatalog,
  formFromServer,
  formProblems,
  hintsAbove,
  isSkill,
  localDay,
  newRuleBody,
  newServerBody,
  operationOf,
  ruleLabel,
  ruleProblems,
  rulesBySubject,
  SAMPLE_CATALOG,
  sampleCheck,
  sampleState,
  serverPatch,
  signInChoices,
  skillName,
  skillNotices,
  slugify,
  subjectLabel,
  SUGGESTED_DEFAULTS,
  toolNotices,
  toolsInReviewOrder,
  toolsLabel,
} from "./mcp-servers-data";

const rule = (p: Partial<McpRule>): McpRule => ({
  id: "r",
  server_id: "s",
  subject_kind: "everyone",
  subject_id: null,
  tools: "all",
  risk_max: null,
  tool_names: [],
  effect: "allow",
  expires_at: null,
  reason: null,
  created_by: null,
  created_at: "2026-12-01T00:00:00Z",
  request_id: null,
  ...p,
  guardrail: p.guardrail ?? p.effect === "deny",
});

test("rules group by subject, most specific first, deny first within a subject", () => {
  const groups = rulesBySubject([
    rule({ id: "1", subject_kind: "everyone" }),
    rule({ id: "2", subject_kind: "agent", subject_id: "a1", effect: "allow" }),
    rule({ id: "3", subject_kind: "agent", subject_id: "a1", effect: "deny" }),
    rule({ id: "4", subject_kind: "project", subject_id: "billing" }),
  ]);
  expect(groups.map((g) => g.key)).toEqual(["agent:a1", "project:billing", "everyone:"]);
  expect(groups[0]!.rules.map((r) => r.id)).toEqual(["3", "2"]);
});

test("a rule reads in plain words", () => {
  expect(ruleLabel(rule({ effect: "approve" }))).toBe("Needs approval: all tools");
  expect(toolsLabel(rule({ tools: "risk", risk_max: "write" }))).toBe("Queries and mutations");
  expect(toolsLabel(rule({ tools: "named", tool_names: ["a", "b", "c", "d"] }))).toBe("a, b and 2 more");
  expect(subjectLabel(rule({ subject_kind: "agent", subject_id: "id1" }), (_, id) => `name-${id}`)).toBe(
    "Agent name-id1",
  );
  expect(subjectLabel(rule({ subject_kind: "user_agents" }))).toBe("All users' agents");
});

test("the rule body names the subject by its API id and sends only the fields its kind needs", () => {
  const f = { ...blankRule(), subjectKind: "agent" as const, subjectId: "claude-laptop", expires: "2027-01-31" };
  expect(newRuleBody(f, (_, k) => `id-of-${k}`)).toEqual({
    subject_kind: "agent",
    subject_id: "id-of-claude-laptop",
    tools: "risk",
    risk_max: "read",
    effect: "allow",
    expires_at: new Date(2027, 0, 31, 23, 59, 59).toISOString(),
  });
  expect(newRuleBody({ ...blankRule(), subjectKind: "everyone", tools: "named", toolNames: ["x"] })).toEqual({
    subject_kind: "everyone",
    tools: "named",
    tool_names: ["x"],
    effect: "allow",
  });
  expect(ruleProblems({ ...blankRule(), subjectId: "" })).toHaveProperty("subject");
  expect(ruleProblems({ ...blankRule(), subjectKind: "everyone", tools: "named" })).toHaveProperty("tools");
  expect(ruleProblems({ ...blankRule(), subjectId: "a", expires: "2026-01-01" }, "2026-12-11")).toHaveProperty(
    "expires",
  );
});

test("a catalog server sends its key and no URL; a custom one needs an https URL", () => {
  const f = {
    ...formFromCatalog(
      SAMPLE_CATALOG.find((e) => e.catalog_key === "github")!,
      ["github"],
    ),
    secretId: "sec1",
    secretVersion: 3,
  };
  expect(f.slug).toBe("github-2");
  expect(formProblems(f)).toEqual({});
  expect(newServerBody(f)).toEqual({
    slug: "github-2",
    display_name: "GitHub",
    catalog_key: "github",
    credential: {
      auth: "secret_header",
      secret_id: "sec1",
      secret_version: 3,
      header: "Authorization",
      template: "Bearer {secret}",
    },
    project_grant_max: "read",
    default_access: SUGGESTED_DEFAULTS,
  });
  const custom = { ...formFromCatalog(null), displayName: "Docs", slug: "docs", url: "http://x.example/mcp" };
  expect(custom.auth).toBe("oauth");
  expect(formProblems(custom)).toMatchObject({ url: expect.any(String), signIn: expect.any(String) });
  expect(formProblems({ ...custom, auth: "secret_header" })).toMatchObject({ secret: expect.any(String) });
  expect(formProblems({ ...custom, url: "https://x.example/mcp?k=1", auth: "none" })).toEqual({
    url: "Leave out the part after ? or #.",
  });
  expect(
    formProblems({
      ...custom,
      auth: "secret_header",
      url: "https://x.example/mcp",
      secretId: "s",
      template: "{secret}{secret}",
    }),
  ).toEqual({ template: "Use {secret} only once." });
});

test("a patch holds only what changed, and the credential whole", () => {
  const s = sampleState("sec1").servers[0]!;
  expect(serverPatch(s, formFromServer(s))).toEqual({});
  expect(serverPatch(s, { ...formFromServer(s), displayName: "GitHub org" })).toEqual({ display_name: "GitHub org" });
  expect(serverPatch(s, { ...formFromServer(s), secretId: "sec2", secretVersion: 1 })).toEqual({
    credential: {
      auth: "secret_header",
      secret_id: "sec2",
      secret_version: 1,
      header: "Authorization",
      template: "Bearer {secret}",
    },
  });
  // A catalog server's address is the catalog's.
  expect(serverPatch(s, { ...formFromServer(s), url: "https://elsewhere.example" })).toEqual({});
});

test("links need hosts, and the hosts go as typed, cleaned", () => {
  const s = sampleState("sec1").servers[0]!;
  const f = formFromServer(s);
  expect(f).toMatchObject({ forms: true, links: false, linkHosts: "" });
  expect(formProblems({ ...f, links: true })).toEqual({ linkHosts: "Name the hosts links may open." });
  expect(formProblems({ ...f, links: true, linkHosts: "https://auth.vendor.io" })).toEqual({
    linkHosts: "https://auth.vendor.io is not a host name like example.com or *.example.com.",
  });
  expect(formProblems({ ...f, links: true, linkHosts: "xn--80ak6aa92e.com" })).toHaveProperty("linkHosts");
  const typed = { ...f, links: true, linkHosts: " *.Vendor.io,\nauth.example.com\n*.vendor.io " };
  expect(formProblems(typed)).toEqual({});
  expect(serverPatch(s, typed)).toEqual({
    user_input: { forms: true, links: true, link_domains: ["*.vendor.io", "auth.example.com"], dynamic_skills: false },
  });
  expect(serverPatch(s, { ...f, forms: false })).toEqual({
    user_input: { forms: false, links: false, link_domains: [], dynamic_skills: false },
  });
});

test("a tool's operation is its review's, else what the server's hints point to", () => {
  const op = (
    read_only_hint: boolean | null,
    destructive_hint: boolean | null,
    risk: McpServerTool["risk"] = "unreviewed",
  ) => operationOf({ risk, read_only_hint, destructive_hint });
  expect(op(true, null)).toBe("read");
  expect(op(true, false)).toBe("read");
  // MCP takes a tool that is not read-only as possibly destructive unless told otherwise, so nothing is suggested.
  expect(op(false, null)).toBeNull();
  expect(op(false, false)).toBe("write");
  expect(op(null, true)).toBe("destructive");
  // A server that says both is taken at its more dangerous word, and one that says nothing gets no guess.
  expect(op(true, true)).toBe("destructive");
  expect(op(null, null)).toBeNull();
  // A review wins over any hint.
  expect(op(true, null, "write")).toBe("write");
});

test("hints that are more dangerous than the review stand out, others do not", () => {
  const above = (risk: McpServerTool["risk"], read_only_hint: boolean | null, destructive_hint: boolean | null) =>
    hintsAbove({ risk, read_only_hint, destructive_hint });
  expect(above("read", null, true)).toBe("destructive");
  expect(above("read", false, false)).toBe("write");
  expect(above("destructive", null, true)).toBeNull();
  expect(above("write", true, null)).toBeNull();
  expect(above("read", null, null)).toBeNull();
  expect(above("unreviewed", null, true)).toBeNull();
});

test("slugs are lower case and unique", () => {
  expect(slugify("My Docs Server!")).toBe("my-docs-server");
  expect(slugify("", ["server"])).toBe("server-2");
});

test("tools needing review come first, changed ones before new ones", () => {
  const t = (name: string, risk: McpServerTool["risk"], changed_at: string | null = null) =>
    ({ name, risk, changed_at, reviewed_at: null }) as McpServerTool;
  expect(
    toolsInReviewOrder([
      t("b", "read"),
      t("c", "unreviewed"),
      t("a", "write"),
      t("d", "unreviewed", "2026-12-09T00:00:00Z"),
    ]).map((x) => x.name),
  ).toEqual(["d", "c", "a", "b"]);
});

test("a tool is held only while its change is newer than its review", () => {
  const changed = "2026-12-09T00:00:00Z";
  const none = { changed_at: null, schema_changed_at: null, hints_changed_at: null };
  expect(changedSinceReview({ ...none, reviewed_at: null })).toBe(false);
  expect(changedSinceReview({ ...none, changed_at: changed, reviewed_at: null })).toBe(true);
  expect(changedSinceReview({ ...none, changed_at: changed, reviewed_at: "2026-12-08T00:00:00Z" })).toBe(true);
  expect(changedSinceReview({ ...none, changed_at: changed, reviewed_at: "2026-12-10T00:00:00Z" })).toBe(false);
  // Each kind of change counts alone, and only what a server's settings hold holds the calls.
  const t = { ...none, schema_changed_at: changed, hints_changed_at: changed, reviewed_at: "2026-12-08T00:00:00Z" };
  expect(changesSinceReview(t)).toEqual(["schema", "hints"]);
  expect(holdsChanges({ description: "hold", schema: "run", hints: "run" }, t)).toBe(false);
  expect(holdsChanges({ description: "run", schema: "run", hints: "hold" }, t)).toBe(true);
});

test("a changed hint reads as before and now, and one the server never gave is not a no", () => {
  const t = {
    read_only_hint: null,
    destructive_hint: true,
    previous_read_only_hint: null,
    previous_destructive_hint: null,
  };
  expect(hintChanges(t)).toEqual([{ label: "Destructive", before: "Not stated", now: "Yes" }]);
  expect(hintChanges({ ...t, read_only_hint: false, previous_read_only_hint: true })[0]).toEqual({
    label: "Read-only",
    before: "Yes",
    now: "No",
  });
});

test("a server has one change exception per subject", () => {
  const e = { subject_kind: "agent", subject_id: "bot", description: "run", schema: "run", hints: "run" } as const;
  const one = policyWith(policyWith(HOLD_ALL, e), { ...e, hints: "hold" });
  expect(one.exceptions).toEqual([{ ...e, hints: "hold" }]);
  expect(policyWithout(one, e).exceptions).toEqual([]);
});

test("the tools notices tell a held changed tool apart from one nobody reviewed", () => {
  const t = (risk: McpServerTool["risk"], changed_at: string | null = null) =>
    ({ name: "x", risk, changed_at, reviewed_at: null }) as McpServerTool;
  expect(toolNotices([t("read")], true)).toEqual([]);
  const [held, fresh] = toolNotices([t("unreviewed", "2026-12-09T00:00:00Z"), t("unreviewed"), t("unreviewed")], true);
  expect(held).toMatch(/^1 tool changed since its review, so its calls are held until you review it again\.$/);
  expect(fresh).toMatch(/^2 tools not reviewed yet\. Until then only a rule that names them, or covers all tools/);
  // A server that keeps running such calls says so.
  const run = { ...HOLD_ALL, description: "run" as const };
  expect(toolNotices([t("read", "2026-12-09T00:00:00Z")], true, run)).toEqual([
    "1 tool changed since its review. Its calls keep running, as this server's settings say.",
  ]);
  // A member is told who releases it.
  expect(toolNotices([t("unreviewed", "2026-12-09T00:00:00Z")], false)[0]).toMatch(
    /until an owner or admin reviews it again/,
  );
});

test("in the sample check a changed tool that a rule allows is held", () => {
  const st = sampleState();
  const server = st.servers[0]!;
  const tools = st.tools[server.id]!;
  const all = rule({ id: "all", subject_kind: "everyone", tools: "all", effect: "allow" });
  const by = Object.fromEntries(sampleCheck(server, tools, [all], "bot").tools.map((x) => [x.name, x.decision]));
  expect(by["merge_pull_request"]).toBe("approve");
  expect(by["run_workflow"]).toBe("allow");
  // An exception keeps one agent's calls running.
  const e = { subject_kind: "agent", subject_id: "bot", description: "run", schema: "run", hints: "run" } as const;
  const kept = { ...server, when_tool_changes: { ...HOLD_ALL, exceptions: [e] } };
  const merge = (agent: string) =>
    sampleCheck(kept, tools, [all], agent).tools.find((x) => x.name === "merge_pull_request");
  expect(merge("bot")).toMatchObject({ decision: "allow", held_for_change: false });
  expect(merge("other")).toMatchObject({ decision: "approve", held_for_change: true });
});

test("the sample check: a guardrail wins, the defaults cover what no exception does, an agent's own rule beats everyone's", () => {
  const st = sampleState();
  const server = st.servers[0]!;
  const tools = st.tools[server.id]!;
  const rules = [
    ...st.rules[server.id]!,
    rule({
      id: "mine",
      subject_kind: "agent",
      subject_id: "bot",
      tools: "named",
      tool_names: ["get_issue"],
      effect: "approve",
    }),
  ];
  const by = (c: ReturnType<typeof sampleCheck>) => Object.fromEntries(c.tools.map((t) => [t.name, t]));
  const other = by(sampleCheck(server, tools, rules, "someone"));
  expect(other["get_issue"]).toMatchObject({ decision: "allow", rule_id: null, reason: "default" });
  expect(other["delete_repository"]).toMatchObject({ decision: "hide", reason: "denied" });
  expect(other["run_workflow"]).toMatchObject({ decision: "hide", reason: "no_rule" });
  expect(by(sampleCheck(server, tools, rules, "bot"))["get_issue"]).toMatchObject({
    decision: "approve",
    rule_id: "mine",
  });
  const off: McpServer = { ...server, enabled: false };
  const c = sampleCheck(off, tools, rules, "bot");
  expect(c.reachable).toBe(false);
  expect(c.tools.every((t) => t.reason === "server_off")).toBe(true);
});

test("dates are the viewer's own days, from the browser's time zone, not UTC", () => {
  // 00:30 on Dec 12 local time is still Dec 11 in UTC anywhere east of UTC, and the field must say Dec 12.
  expect(localDay(new Date(2026, 11, 12, 0, 30))).toBe("2026-12-12");
  expect(localDay(new Date(2026, 0, 5, 23, 59))).toBe("2026-01-05");
  const end = new Date(endOfLocalDay("2026-12-20"));
  expect([end.getFullYear(), end.getMonth(), end.getDate(), end.getHours(), end.getMinutes()]).toEqual([
    2026, 11, 20, 23, 59,
  ]);
});

test("skills are the catalogue entries named skill.<name>, and a new version hides one until it is reviewed", () => {
  expect(isSkill({ name: "skill.triage" })).toBe(true);
  expect(isSkill({ name: "skills_list" })).toBe(false);
  expect(skillName({ name: "skill.triage" })).toBe("triage");
  expect(skillName({ name: "get_issue" })).toBe("get_issue");
  const changed = {
    name: "skill.triage",
    risk: "read",
    changed_at: "2026-12-10T00:00:00Z",
    reviewed_at: "2026-12-09T00:00:00Z",
  } as McpServerTool;
  expect(skillNotices([changed], true)).toEqual([
    "1 skill has a new version since its review, so agents do not get it until you review it again.",
  ]);
});

test("OAuth comes first where a server has it, and last where it needs a client ID", () => {
  const of = (key: string) => signInChoices(SAMPLE_CATALOG.find((e) => e.catalog_key === key)!);
  expect(of("notion")).toEqual(["oauth"]);
  expect(of("linear")).toEqual(["oauth", "secret_header"]);
  expect(of("context7")).toEqual(["oauth", "secret_header", "none"]);
  expect(of("github")).toEqual(["secret_header", "oauth"]);
  expect(of("drawio")).toEqual(["none"]);
});

test("an OAuth sign-in counts for the address it was made at, and is sent by its id", () => {
  const url = "https://mcp.example.com/mcp";
  const f = { ...formFromCatalog(null), displayName: "Docs", slug: "docs", url };
  expect(formProblems(f)).toEqual({ signIn: "Sign in first." });
  const done = { ...f, flowId: "oaf_1", signedInUrl: url };
  expect(formProblems(done)).toEqual({});
  expect(newServerBody(done).credential).toEqual({ auth: "oauth", flow_id: "oaf_1" });
  expect(formProblems({ ...done, url: "https://other.example.com/mcp" })).toEqual({ signIn: "Sign in first." });

  // A saved server keeps its sign-in until someone signs in anew or moves it.
  const saved = sampleState().servers.find((s) => s.auth === "oauth")!;
  const same = formFromServer(saved);
  expect(formProblems(same, true)).toEqual({});
  expect(serverPatch(saved, same)).toEqual({});
  expect(serverPatch(saved, { ...same, flowId: "oaf_2" })).toEqual({
    credential: { auth: "oauth", flow_id: "oaf_2" },
  });
});
