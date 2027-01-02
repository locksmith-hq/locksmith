// What the console learns while it is open, and the words for what happened.
import { expect, test, vi } from "vitest";
import { at, stamp, whole } from "./live.fixture";
import type { Client } from "@locksmith/control-plane-client";
import { aboutOf, labelOf, learnNew, load, onLearned, pollingAllowed, refName, targetName } from "./live";
import * as seed from "./data";
import { IDLE_MS } from "./live-updates";

test("what a connected app makes shows without a reload, and nothing is listed when nothing is new", async () => {
  const project = (id: string, name: string) => ({ id, name, description: "", ...stamp });
  let made = false;
  const event = (seq: number, kind: string, target: string, attrs: object) => ({
    seq,
    id: `e${seq}`,
    digest: "0123456789",
    at,
    kind,
    actor: "user:u1",
    target,
    outcome: "ok",
    attrs,
  });
  const place = { project_id: { id: "p2" }, environment_id: { id: "e2" } };
  const listProjects = vi.fn(async () =>
    made ? [project("p1", "shop"), project("p2", "made-by-app")] : [project("p1", "shop")],
  );
  const listSecrets = vi.fn(async () => [{ id: "sec_new", name: "PAY_KEY", current_version: 1, tags: [], ...stamp }]);
  const api = {
    getOrg: async () => ({ id: "o3", name: "Team", region: "eu", ...stamp }),
    listProjects,
    listEnvironments: async (p: string) =>
      p === "p2" ? [{ id: "e2", name: "qa", production: false, restricted: true, ...stamp }] : [],
    listSecrets,
    listAgents: async () => (made ? [{ id: "a_new", name: "app-bot", description: "", ...stamp }] : []),
    listGrants: async () => [
      { id: "g_new", agent_id: "a_new", secret_id: "sec_new", mode: "relay", expires_at: null, ...stamp },
    ],
    listAgentProfiles: async () => ({ items: [] }),
    listAuditEvents: async () => ({
      items: made
        ? [
            event(11, "grant.created", "grant:g_new", { agent_id: { id: "a_new" } }),
            event(10, "agent.created", "agent:a_new", {}),
            event(9, "secret.created", "secret:sec_new", place),
            event(8, "environment.created", "environment:e2", place),
            event(7, "project.created", "project:p2", { project_id: { id: "p2" } }),
          ]
        : [event(1, "org.created", "org:o3", {})],
    }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [{ user_id: "u1", email: "ada@real.example", role: "owner", created_at: at }],
    listInvites: async () => [],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin", projects: [] }),
    listBindings: async () => [],
  } as unknown as Client;
  const team = { id: "o3", name: "Team", role: "owner" };
  await load(whole(api), "current", { name: "Ada", email: "ada@real.example" }, { orgs: [team], chosen: team });
  listProjects.mockClear();
  expect(await learnNew()).toBeNull();
  expect(listProjects).not.toHaveBeenCalled();
  made = true;
  // Whichever page looks, the shell gets what was found.
  const shell = vi.fn();
  const stop = onLearned(shell);
  // A read that fails half-way shows nothing and loses nothing: the next look finds it all.
  listSecrets.mockRejectedValueOnce(new Error("offline"));
  await expect(learnNew()).rejects.toThrow("offline");
  expect(shell).not.toHaveBeenCalled();
  expect(seed.projects.map((p) => p.id)).not.toContain("made-by-app");
  await learnNew();
  stop();
  expect(shell).toHaveBeenCalledWith(
    expect.objectContaining({
      agents: [expect.objectContaining({ name: "app-bot" })],
      projectMembers: expect.objectContaining({ "made-by-app": expect.anything() }),
    }),
  );
  expect(seed.projects.map((p) => [p.id, p.envs])).toContainEqual(["made-by-app", ["qa"]]);
  const { useSecrets } = await import("./pages/gateway-data");
  // Its environment is restricted, so it is too; and the new agent's grant is on it.
  expect(useSecrets.get()).toContainEqual(
    expect.objectContaining({
      project: "made-by-app",
      env: "qa",
      name: "PAY_KEY",
      restricted: true,
      grants: [expect.objectContaining({ agent: "app-bot" })],
    }),
  );
  // Activity names it at once, not after a reload.
  expect(refName("secret:sec_new")).toBe("made-by-app/qa/PAY_KEY");
  // Read once: the next look finds nothing newer.
  listProjects.mockClear();
  expect(await learnNew()).toBeNull();
  expect(listProjects).not.toHaveBeenCalled();
});

test("timers read only while the page is visible and someone used it lately, so the database can pause", () => {
  const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("visible");
  const start = Date.now();
  document.dispatchEvent(new Event("keydown"));
  pollingAllowed(); // starts watching
  document.dispatchEvent(new Event("keydown"));
  expect(pollingAllowed(start + 1_000)).toBe(true);
  expect(pollingAllowed(Date.now() + IDLE_MS + 1)).toBe(false);
  visibility.mockReturnValue("hidden");
  expect(pollingAllowed(start + 1_000)).toBe(false);
  visibility.mockRestore();
});

test("ledger refs a page does not know read as words, never raw ids", () => {
  expect(refName("grant:grt_removed")).toBe("An agent's grant");
  expect(refName("workload:wid_unknown123456")).toBe("A workload identity");
  expect(refName("secret:sec_removed")).toBe("A hidden or removed secret");
  expect(refName("user:unknown")).toBe("Former user");
});

test("workspace events name the environment, project or user they are about, not the workspace", async () => {
  const ev = (seq: number, kind: string, attrs: Record<string, unknown>) => ({
    id: `evt_${seq}`,
    seq,
    at,
    kind,
    actor: "user:u91",
    target: "org:o1",
    outcome: "ok",
    digest: "0123456789abcdef",
    prev_digest: "",
    attrs,
  });
  const api = {
    getOrg: async () => ({ id: "o1", name: "Acme", region: "eu", ...stamp }),
    listProjects: async () => [{ id: "p91", name: "depot", description: "", ...stamp }],
    listEnvironments: async () => [
      { id: "e91", project_id: "p91", name: "staging", description: "", production: false, ...stamp },
    ],
    listSecrets: async () => [],
    listGrants: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({
      items: [
        ev(5, "environment.created", { project_id: { id: "p91" }, environment_id: { id: "e91" } }),
        ev(4, "environment.deleted", { project_id: { id: "p91" }, environment_id: { id: "unknown" } }),
        ev(3, "project.created", { project_id: { id: "p91" } }),
        ev(2, "member.role_changed", { member_id: { id: "u92" }, role: { text: "admin" } }),
        ev(1, "member.removed", { member_id: { id: "unknown" } }),
        ev(0, "org.renamed", {}),
        ev(-1, "project.deleted", { project_id: { id: "unknown" } }),
      ],
    }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [
      { user_id: "u91", email: "ida@real.example", role: "owner", created_at: at },
      { user_id: "u92", email: "dina@real.example", role: "admin", created_at: at },
    ],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [],
  } as unknown as Client;
  await load(whole(api), "o1", { name: "Ada", email: "ida@real.example" });

  const rows = Object.fromEntries(seed.events.map((e) => [e.seq, targetName(e.target)]));
  expect(rows).toEqual({
    5: "depot/staging",
    4: "depot/a removed environment",
    3: "depot",
    2: "dina@real.example",
    1: "Former user",
    0: "This workspace",
    [-1]: "A removed project",
  });
  // A user and the place they got access to read together; an event about no one thing keeps its target.
  expect(targetName("user:u92 environment:p91/e91")).toBe("dina@real.example on depot/staging");
  expect(aboutOf({ target: "secret:s1", attrs: { project_id: { id: "p91" } } })).toBeUndefined();
  expect(refName("project:prj_gone")).toBe("A removed project");
  expect(refName("environment:unknown/unknown")).toBe("A removed environment");
});

test("an environment change is named after what it changed", () => {
  const label = (attrs: Record<string, { code: string }>) => labelOf({ kind: "environment.changed", attrs });
  expect(label({ change: { code: "approvers" } })).toBe("environment.approvers_set");
  expect(label({ change: { code: "agent_approvers" } })).toBe("environment.agent_approvers_set");
  expect(label({ change: { code: "approval_policy" } })).toBe("environment.approval_policy_set");
  expect(label({ require_approval: { code: "on" } })).toBe("environment.approval_on");
  expect(label({ change: { code: "agent_limits" } })).toBe("environment.agent_limits_set");
  expect(label({ change: { code: "comparison" } })).toBe("environment.comparison_set");
  expect(label({ require_approval: { code: "off" } })).toBe("environment.approval_off");
  expect(label({ production: { code: "on" } })).toBe("environment.tagged_production");
  expect(label({ production: { code: "off" } })).toBe("environment.untagged_production");
  expect(label({})).toBe("environment.changed");
});
