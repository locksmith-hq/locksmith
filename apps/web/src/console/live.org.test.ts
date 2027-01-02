// Which workspace and projects open, and for whom.
import { expect, test } from "vitest";
import { chooseOrg, linkedOrg, load, openWorkspace, openableOrgs, rememberOrg, startWorkspace, write } from "./live";
import { at, stamp, whole } from "./live.fixture";
import type { Client } from "@locksmith/control-plane-client";
import * as seed from "./data";
import { opensByGrantOnly } from "./permissions";

test("a link to an export or to a workspace's page names the workspace, and no other address does", () => {
  expect(linkedOrg("#/export/org_1/wex_1")).toBe("org_1");
  expect(linkedOrg("#/workspace/org_1/billing")).toBe("org_1");
  for (const hash of ["", "#/home", "#/export", "#/export/org_1", "#/workspace/org_1", "#/secrets/export/x"])
    expect(linkedOrg(hash)).toBeUndefined();
  // On one workspace alone (sample data, the dev org header) there is no other to open.
  expect(openWorkspace("org_1")).toBe("open");
});

test("the console opens the organization this browser last chose, if the person is still in it", async () => {
  const orgs = [
    { id: "o1", name: "Ada's workspace", role: "owner" },
    { id: "o2", name: "Acme", role: "admin" },
  ];
  localStorage.clear();
  expect(chooseOrg(orgs)?.id).toBe("o1"); // nothing chosen yet: the first one
  rememberOrg("o2");
  expect(chooseOrg(orgs)?.id).toBe("o2");
  expect(chooseOrg([orgs[0]!])?.id).toBe("o1"); // removed from Acme since: back to the one left
  expect(chooseOrg([])).toBeUndefined();
  localStorage.removeItem("locksmith.org");
  expect(chooseOrg(orgs, "o2")?.id).toBe("o2"); // the single sign-on workspace when nothing was chosen

  const api = {
    getOrg: async () => ({ id: "o2", name: "Acme", region: "eu", ...stamp }),
    listProjects: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => [],
  } as unknown as Client;
  const renamed: unknown[][] = [];
  Object.assign(api, { renameOrg: async (...a: unknown[]) => void renamed.push(a) });
  await load(whole(api), "current", { name: "Ada", email: "ada@real.example" }, { orgs, chosen: orgs[1]! });
  // The switcher offers every organization, and the console starts on the chosen one.
  expect(seed.workspaces).toEqual([
    { name: "Ada's workspace", sub: "Owner" },
    { name: "Acme", sub: "Admin", region: "eu" },
  ]);
  expect(startWorkspace()).toBe(1);

  // Renaming goes to the organization the console is showing.
  let done = false;
  write(
    (r) => r.renameOrg("Acme Ltd"),
    () => void (done = true),
    () => {},
  );
  await new Promise((r) => setTimeout(r));
  expect([renamed, done]).toEqual([[["o2", "Acme Ltd"]], true]);
});

test("a member's console opens without the invite list, which only owners and admins may read", async () => {
  let asked = false;
  const api = {
    getOrg: async () => ({ id: "o2", name: "Team", region: "eu", ...stamp }),
    listProjects: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [{ user_id: "u2", email: "bob@real.example", role: "member", created_at: at }],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [{ name: "prod", production: true }],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: "admin" as const, projects: [] }),
    listBindings: async () => [],
    listInvites: async () => {
      asked = true;
      throw new Error("Forbidden");
    },
  } as unknown as Client;
  const team = { id: "o2", name: "Team", role: "member" };
  await load(
    whole(api),
    "current",
    { name: "Bob", email: "bob@real.example" },
    {
      orgs: [{ id: "o1", name: "Ada's workspace", role: "owner" }, team],
      chosen: team,
    },
  );
  expect(asked).toBe(false);
  expect(seed.members.map((m) => [m.email, m.role])).toEqual([["bob@real.example", "Member"]]);
});

test("a member opens the projects their project roles give them, with that role", async () => {
  const project = (id: string, name: string) => ({ id, name, description: "", ...stamp });
  const api = {
    getOrg: async () => ({ id: "o2", name: "Team", region: "eu", ...stamp }),
    listProjects: async () => [project("p1", "shop"), project("p2", "billing")],
    listEnvironments: async () => [],
    listAgents: async () => [],
    listAuditEvents: async () => ({ items: [] }),
    listMcpTools: async () => [],
    listMcpClients: async () => [],
    listMembers: async () => [{ user_id: "u2", email: "bob@real.example", role: "member", created_at: at }],
    listWorkloadIdentities: async () => [],
    listDefaultEnvironments: async () => [],
    listAgentSessions: async () => [],
    getAgentPause: async () => false,
    getOrgIcon: async () => null,
    projectRoles: async () => ({ everywhere: null, projects: [{ project_id: "p2", role: "viewer" }] }),
    listBindings: async () => [],
  } as unknown as Client;
  const team = { id: "o2", name: "Team", role: "member" };
  await load(whole(api), "current", { name: "Bob", email: "bob@real.example" }, { orgs: [team], chosen: team });
  expect(seed.projectMembers).toEqual({ billing: { "bob@real.example": "Viewer" } });
  // A role opens the whole project; without one, single secrets of it do not, so its keys are not asked for.
  expect(opensByGrantOnly("billing")).toBe(false);
  expect(opensByGrantOnly("shop")).toBe(true);
});

test("every workspace shows, and one whose single sign-on the person came through opens first", () => {
  const older = { id: "o1", name: "Ada's workspace", role: "owner" };
  const workspace = { id: "o2", name: "Acme", role: "member" };
  expect(openableOrgs([older, workspace], workspace.id)).toEqual({
    orgs: [older, workspace],
    ssoWorkspace: workspace.id,
  });
  // Any other sign-in, or a workspace the person is not in: nothing opens first.
  expect(openableOrgs([older, workspace], null)).toEqual({ orgs: [older, workspace], ssoWorkspace: null });
  expect(openableOrgs([older, workspace], "org_elsewhere")).toEqual({ orgs: [older, workspace], ssoWorkspace: null });
});
