// What each call puts on the wire. Every id is a string, so the types do not notice one in another's place, and most of
// these calls give, take away or delete: the test names the exact address and body, and what comes back out of the answer.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  auditOutcomeMatches,
  buildWorkloadIdentity,
  createClient,
  hasPrefixCondition,
  type AuditEvent,
  type Client,
} from "./index";

afterEach(() => vi.unstubAllGlobals());

const answer = (body: unknown) =>
  body === undefined ? new Response(null, { status: 204 }) : new Response(JSON.stringify(body), { status: 200 });
const listed = { items: [{ id: "one" }], next: null };
const items = [{ id: "one" }];

type Case = [
  call: (c: Client) => Promise<unknown>,
  request: string,
  sent: unknown,
  answered: unknown,
  returned?: unknown,
];
const CASES: Record<string, Case[]> = {
  "users and their agents": [
    [(c) => c.getMember("usr_1"), "GET /v1/orgs/current/members/usr_1", undefined, { user_id: "usr_1" }],
    [
      (c) => c.blockMemberAgents("usr_1", { minutes: 60 } as never),
      "PUT /v1/orgs/current/members/usr_1/agent-block",
      { minutes: 60 },
      { user_id: "usr_1" },
    ],
    [(c) => c.unblockMemberAgents("usr_1"), "DELETE /v1/orgs/current/members/usr_1/agent-block", undefined, {}],
    [(c) => c.blockAgent("agt_1", {} as never), "PUT /v1/agents/agt_1/block", {}, { id: "agt_1" }],
    [(c) => c.unblockAgent("agt_1"), "DELETE /v1/agents/agt_1/block", undefined, { id: "agt_1" }],
    [
      (c) => c.findInviteCandidates("dana & co"),
      "GET /v1/orgs/current/invite-candidates?q=dana%20%26%20co",
      undefined,
      { items: [] },
    ],
    [(c) => c.rotateEnrollment("agt_1"), "POST /v1/agents/agt_1/enrollment-secret", undefined, { id: "agt_1" }],
    [(c) => c.listGrants("agt_1"), "GET /v1/agents/agt_1/grants", undefined, listed, items],
    [
      (c) => c.createGrant("agt_1", { secret_id: "sec_1" } as never),
      "POST /v1/agents/agt_1/grants",
      { secret_id: "sec_1" },
      { id: "gra_1" },
    ],
    [(c) => c.revokeGrant("agt_1", "gra_1"), "DELETE /v1/agents/agt_1/grants/gra_1", undefined, undefined],
  ],
  "who may reach what": [
    [
      (c) => c.listAccessGrants({ project_id: "prj_1" } as never),
      "GET /v1/access-grants?project_id=prj_1",
      undefined,
      listed,
      items,
    ],
    [(c) => c.giveAccessGrant({ role: "read" } as never), "POST /v1/access-grants", { role: "read" }, { id: "acg_1" }],
    [
      (c) => c.changeAccessGrant("acg_1", { role: "write" } as never),
      "PATCH /v1/access-grants/acg_1",
      { role: "write" },
      { id: "acg_1" },
    ],
    [(c) => c.removeAccessGrant("acg_1"), "DELETE /v1/access-grants/acg_1", undefined, undefined],
    [(c) => c.giveGrants({ agents: ["agt_1"] } as never), "POST /v1/grants", { agents: ["agt_1"] }, { created: 1 }],
    [(c) => c.listAgentScopeGrants("agt_1"), "GET /v1/agent-scope-grants?agent_id=agt_1", undefined, listed, items],
    [(c) => c.listAgentScopeGrants(), "GET /v1/agent-scope-grants", undefined, listed, items],
    [(c) => c.revokeAgentScopeGrant("asg_1"), "DELETE /v1/agent-scope-grants/asg_1", undefined, undefined],
    [(c) => c.listProductionAccess("prj_1"), "GET /v1/projects/prj_1/production-access", undefined, { items: [] }],
    [
      (c) => c.giveProductionAccess("prj_1", { user_id: "usr_1" } as never),
      "POST /v1/projects/prj_1/production-access",
      { user_id: "usr_1" },
      { id: "pac_1" },
    ],
    [
      (c) => c.removeProductionAccess("prj_1", "pac_1"),
      "DELETE /v1/projects/prj_1/production-access/pac_1",
      undefined,
      undefined,
    ],
    [(c) => c.projectRoles(), "GET /v1/orgs/current/project-roles", undefined, { items: [] }],
    [(c) => c.myPermissions(), "GET /v1/orgs/current/permissions", undefined, { role: "owner" }],
    [(c) => c.listPolicies(), "GET /v1/policies", undefined, listed, items],
    [
      (c) => c.setPolicy("protect_production" as never, false),
      "PUT /v1/policies/protect_production",
      { enabled: false },
      {},
    ],
  ],
  "secrets and their environments": [
    [(c) => c.listEnvironments("prj_1"), "GET /v1/projects/prj_1/environments", undefined, listed, items],
    [
      (c) => c.setSecretRestricted("prj_1", "env_1", "sec_1", true),
      "PUT /v1/projects/prj_1/environments/env_1/secrets/sec_1/restricted",
      { restricted: true },
      undefined,
    ],
    [
      (c) => c.setEnvironmentRestricted("prj_1", "env_1", false),
      "PUT /v1/projects/prj_1/environments/env_1/restricted",
      { restricted: false },
      undefined,
    ],
    [
      (c) => c.restoreSecretVersion("prj_1", "env_1", "sec_1", 3),
      "POST /v1/projects/prj_1/environments/env_1/secrets/sec_1/versions/3/restore",
      undefined,
      { version: 4 },
    ],
    [
      (c) => c.listSecretUsages("prj_1", "env_1", "sec_1"),
      "GET /v1/projects/prj_1/environments/env_1/secrets/sec_1/usages",
      undefined,
      listed,
      items,
    ],
    [(c) => c.getKmsPublicKey("key_1"), "GET /v1/kms/keys/key_1/public-key", undefined, { pem: "p" }],
    [(c) => c.getKmsPublicKey("key_1", 2), "GET /v1/kms/keys/key_1/public-key?version=2", undefined, { pem: "p" }],
  ],
  "share links": [
    [(c) => c.listShares("prj_1"), "GET /v1/shares?project_id=prj_1", undefined, listed, items],
    [(c) => c.createShare({ secret_id: "sec_1" } as never), "POST /v1/shares", { secret_id: "sec_1" }, { id: "shr_1" }],
    [(c) => c.revokeShare("shr_1"), "DELETE /v1/shares/shr_1", undefined, undefined],
    // The link's own key never goes to the API: only the lookup made from it does.
    [(c) => c.checkShare("lookup"), "POST /v1/shares/check", { lookup: "lookup" }, undefined],
    [(c) => c.openShare("lookup"), "POST /v1/shares/open", { lookup: "lookup" }, { sealed: "s" }],
  ],
  "connections and syncs": [
    [(c) => c.listIntegrationProviders(), "GET /v1/integrations/providers", undefined, listed, items],
    [(c) => c.listConnections("prj_1"), "GET /v1/projects/prj_1/connections", undefined, listed, items],
    [(c) => c.listWorkspaceConnections(), "GET /v1/connections", undefined, listed, items],
    [(c) => c.getWorkspaceSealKey(), "GET /v1/integrations/seal-key", undefined, { key: "k" }],
    [
      (c) => c.getProjectIntegrationSealKey("prj_1"),
      "GET /v1/projects/prj_1/integration-seal-key",
      undefined,
      { key: "k" },
    ],
    [
      (c) => c.createWorkspaceIntegrationCredential({ sealed: "s" } as never),
      "POST /v1/integrations/credentials",
      { sealed: "s" },
      { credential_ref: "ref_1" },
      "ref_1",
    ],
    [
      (c) => c.createIntegrationCredential("prj_1", { sealed: "s" } as never),
      "POST /v1/projects/prj_1/integration-credentials",
      { sealed: "s" },
      { credential_ref: "ref_2" },
      "ref_2",
    ],
    [
      (c) => c.startWorkspaceOAuthFlow("vercel"),
      "POST /v1/integrations/oauth-flows",
      { provider: "vercel" },
      { id: "flw_1" },
    ],
    [
      (c) => c.startOAuthFlow("prj_1", "vercel"),
      "POST /v1/projects/prj_1/oauth-flows",
      { provider: "vercel" },
      { id: "flw_1" },
    ],
    [(c) => c.getOAuthFlow("flw_1"), "GET /v1/integrations/oauth-flows/flw_1", undefined, { state: "done" }],
    [(c) => c.listOAuthApps(), "GET /v1/integrations/oauth-apps", undefined, { providers: ["vercel"] }, ["vercel"]],
    [(c) => c.getAwsRole(), "GET /v1/integrations/aws-role", undefined, { external_id: "x" }],
    [
      (c) => c.getSecretAwsRole("prj_1", "env_1", "se_1"),
      "GET /v1/projects/prj_1/environments/env_1/secrets/se_1/aws-role",
      undefined,
      { external_id: "se_1" },
    ],
    [
      (c) => c.testSecretAwsRole("prj_1", "env_1", "se_1", { role_arn: "arn", region: "eu-west-1" }),
      "POST /v1/projects/prj_1/environments/env_1/secrets/se_1/aws-role/test",
      { role_arn: "arn", region: "eu-west-1" },
      { account_id: "123456789012" },
    ],
    [
      (c) => c.getSecretGcpAccess("prj_1", "env_1", "se_1"),
      "GET /v1/projects/prj_1/environments/env_1/secrets/se_1/gcp-access",
      undefined,
      { subject: "se_1" },
    ],
    [
      (c) => c.testSecretGcpAccess("prj_1", "env_1", "se_1", { provider: "p" }),
      "POST /v1/projects/prj_1/environments/env_1/secrets/se_1/gcp-access/test",
      { provider: "p" },
      { project_number: "123" },
    ],
    [(c) => c.testGatewayBinding("b_1"), "POST /v1/gateway-bindings/b_1/test", undefined, { superuser: false }],
    [(c) => c.getGcpServiceAccount(), "GET /v1/integrations/gcp-service-account", undefined, { email: "e" }],
    [(c) => c.getGithubApp(), "GET /v1/integrations/github-app", undefined, { state: "none" }],
    [
      (c) => c.startGithubAppSetup("acme"),
      "POST /v1/integrations/github-app/setups",
      { organization: "acme" },
      { url: "u" },
    ],
    [(c) => c.startGithubAppSetup(), "POST /v1/integrations/github-app/setups", {}, { url: "u" }],
    [(c) => c.createConnection({ name: "n" } as never), "POST /v1/connections", { name: "n" }, { id: "con_1" }],
    [
      (c) => c.updateConnection("con_1", { name: "m" } as never),
      "PATCH /v1/connections/con_1",
      { name: "m" },
      { id: "con_1" },
    ],
    [
      (c) => c.connectionOptions("con_1", "environment", "acme/shop"),
      "GET /v1/connections/con_1/options/environment?repository=acme%2Fshop",
      undefined,
      listed,
      items,
    ],
    [(c) => c.listServiceAccounts(), "GET /v1/service-accounts", undefined, listed, items],
    [(c) => c.createServiceAccount("ci"), "POST /v1/service-accounts", { name: "ci" }, { id: "svc_1" }],
    [(c) => c.renameServiceAccount("svc_1", "cd"), "PATCH /v1/service-accounts/svc_1", { name: "cd" }, { id: "svc_1" }],
    [
      (c) => c.setServiceAccountPaused("svc_1", true),
      "PUT /v1/service-accounts/svc_1/pause",
      undefined,
      { id: "svc_1" },
    ],
    [
      (c) => c.setServiceAccountPaused("svc_1", false),
      "DELETE /v1/service-accounts/svc_1/pause",
      undefined,
      { id: "svc_1" },
    ],
    [(c) => c.deleteServiceAccount("svc_1"), "DELETE /v1/service-accounts/svc_1", undefined, undefined],
    [(c) => c.listServiceAccountTrusts("svc_1"), "GET /v1/service-accounts/svc_1/trusts", undefined, listed, items],
    [
      (c) => c.createServiceAccountTrust("svc_1", { platform: "oidc", issuer: "i", subject: "s" }),
      "POST /v1/service-accounts/svc_1/trusts",
      { platform: "oidc", issuer: "i", subject: "s" },
      { id: "sat_1" },
    ],
    [
      (c) => c.deleteServiceAccountTrust("svc_1", "sat_1"),
      "DELETE /v1/service-accounts/svc_1/trusts/sat_1",
      undefined,
      undefined,
    ],
    [(c) => c.listServiceAccountGrants("svc_1"), "GET /v1/service-accounts/svc_1/grants", undefined, listed, items],
    [
      (c) => c.giveServiceAccountGrant("svc_1", { project_id: "prj_1", environment_id: "env_1" }),
      "POST /v1/service-accounts/svc_1/grants",
      { project_id: "prj_1", environment_id: "env_1" },
      { id: "sag_1" },
    ],
    [
      (c) => c.removeServiceAccountGrant("svc_1", "sag_1"),
      "DELETE /v1/service-accounts/svc_1/grants/sag_1",
      undefined,
      undefined,
    ],
    [(c) => c.connectionOptions("con_1", "team"), "GET /v1/connections/con_1/options/team", undefined, listed, items],
    [(c) => c.checkConnection("con_1"), "POST /v1/connections/con_1/check", undefined, { ok: true }],
    // Left out, "all projects" keeps what the connection had; sent, it changes it.
    [
      (c) => c.shareConnection("con_1", ["prj_1"]),
      "PUT /v1/connections/con_1/projects",
      { project_ids: ["prj_1"] },
      {},
    ],
    [
      (c) => c.shareConnection("con_1", [], true),
      "PUT /v1/connections/con_1/projects",
      { project_ids: [], all_projects: true },
      {},
    ],
    [(c) => c.deleteConnection("con_1"), "DELETE /v1/connections/con_1", undefined, undefined],
    [(c) => c.listSyncs("prj_1"), "GET /v1/projects/prj_1/syncs", undefined, listed, items],
    [(c) => c.createSync({ name: "s" } as never), "POST /v1/syncs", { name: "s" }, { id: "syn_1" }],
    [
      (c) => c.updateSync("syn_1", { paused: true } as never),
      "PATCH /v1/syncs/syn_1",
      { paused: true },
      { id: "syn_1" },
    ],
    // The company's copies of the keys go only when that was asked for.
    [(c) => c.deleteSync("syn_1", false), "DELETE /v1/syncs/syn_1", undefined, undefined],
    [(c) => c.deleteSync("syn_1", true), "DELETE /v1/syncs/syn_1?remove_keys=true", undefined, undefined],
    [(c) => c.runSync("syn_1"), "POST /v1/syncs/syn_1/run", undefined, { id: "syn_1" }],
  ],
  "secret scanning": [
    [(c) => c.listScanSources(), "GET /v1/scan/sources", undefined, listed, items],
    [(c) => c.createScanSource("acme/api"), "POST /v1/scan/sources", { name: "acme/api" }, { id: "scs_1" }],
    [(c) => c.deleteScanSource("scs_1"), "DELETE /v1/scan/sources/scs_1", undefined, undefined],
    [
      (c) => c.listScanFindings({ state: "open", search: "a b" }),
      "GET /v1/scan/findings?state=open&search=a%20b",
      undefined,
      listed,
    ],
    [(c) => c.getScanFinding("fnd_1"), "GET /v1/scan/findings/fnd_1", undefined, { id: "fnd_1" }],
    [
      (c) => c.decideScanFinding("fnd_1", { state: "resolved", reason: "rotated" }),
      "PATCH /v1/scan/findings/fnd_1",
      { state: "resolved", reason: "rotated" },
      { id: "fnd_1" },
    ],
    [(c) => c.getScanSettings(), "GET /v1/scan/settings", undefined, { rules_off: [], ignore_paths: [] }],
    [
      (c) => c.setScanSettings({ rules_off: ["a"], ignore_paths: [] }),
      "PUT /v1/scan/settings",
      { rules_off: ["a"], ignore_paths: [] },
      { rules_off: ["a"], ignore_paths: [] },
    ],
  ],
  "MCP servers and sign-ins without a secret": [
    [(c) => c.listMcpCatalog(), "GET /v1/mcp-catalog", undefined, listed, items],
    [(c) => c.listMcpServers(), "GET /v1/mcp-servers", undefined, listed, items],
    [(c) => c.getMcpServer("mcs_1"), "GET /v1/mcp-servers/mcs_1", undefined, { id: "mcs_1" }],
    [(c) => c.createMcpServer({ name: "n" } as never), "POST /v1/mcp-servers", { name: "n" }, { id: "mcs_1" }],
    [
      (c) => c.updateMcpServer("mcs_1", { name: "m" } as never),
      "PATCH /v1/mcp-servers/mcs_1",
      { name: "m" },
      { id: "mcs_1" },
    ],
    [
      (c) => c.checkMcpServerConnection("mcs_1"),
      "POST /v1/mcp-servers/mcs_1/connection-check",
      undefined,
      { ok: true },
    ],
    [
      (c) => c.probeMcpServer("https://mcp.example"),
      "POST /v1/mcp-servers/probe",
      { url: "https://mcp.example" },
      { ok: true },
    ],
    [
      (c) => c.startMcpSignIn({ url: "https://mcp.example" }),
      "POST /v1/mcp-servers/oauth-flows",
      { url: "https://mcp.example" },
      { id: "oaf_1" },
    ],
    [(c) => c.listMcpAccounts("mcs_1"), "GET /v1/mcp-servers/mcs_1/accounts", undefined, { items: [], agents: [] }],
    [
      (c) => c.startMcpAccountSignIn("mcs_1", { name: "Work" }),
      "POST /v1/mcp-servers/mcs_1/accounts/oauth-flows",
      { name: "Work" },
      { id: "oaf_1" },
    ],
    [
      (c) => c.updateMcpAccount("mcs_1", "acc_1", { is_default: true }),
      "PATCH /v1/mcp-servers/mcs_1/accounts/acc_1",
      { is_default: true },
      { id: "acc_1" },
    ],
    [(c) => c.deleteMcpAccount("mcs_1", "acc_1"), "DELETE /v1/mcp-servers/mcs_1/accounts/acc_1", undefined, undefined],
    [
      (c) => c.setMcpAgentAccount("mcs_1", "agt_1", null),
      "PUT /v1/mcp-servers/mcs_1/agents/agt_1/account",
      { account_id: null },
      undefined,
    ],
    [(c) => c.deleteMcpServer("mcs_1"), "DELETE /v1/mcp-servers/mcs_1", undefined, undefined],
    [(c) => c.listMcpRules("mcs_1"), "GET /v1/mcp-servers/mcs_1/rules", undefined, listed, items],
    [
      (c) => c.previewMcpAccess("mcs_1", { rules: [] } as never),
      "POST /v1/mcp-servers/mcs_1/access-preview",
      { rules: [] },
      { items: [] },
    ],
    [(c) => c.listHubConnections(), "GET /v1/mcp/connections", undefined, listed, items],
    [
      (c) => c.updateHubConnection("hub_1", { enabled: false } as never),
      "PATCH /v1/mcp/connections/hub_1",
      { enabled: false },
      {},
    ],
    [(c) => c.listWorkloadIdentities(), "GET /v1/workload-identities", undefined, listed, items],
    [
      (c) => c.createWorkloadIdentity({ name: "ci" } as never),
      "POST /v1/workload-identities",
      { name: "ci" },
      { id: "wid_1" },
    ],
    [(c) => c.deleteWorkloadIdentity("wid_1"), "DELETE /v1/workload-identities/wid_1", undefined, undefined],
  ],
  "the workspace and the person": [
    [(c) => c.getOrg("org_1"), "GET /v1/orgs/org_1", undefined, { id: "org_1" }],
    [(c) => c.auditStatus(), "GET /v1/audit/status", undefined, { ok: true }],
    [(c) => c.entitlements(), "GET /v1/entitlements", undefined, { plan: "free" }],
    [(c) => c.flags(), "GET /v1/flags", undefined, {}],
    [(c) => c.getAgentHooks(), "GET /v1/orgs/current/agent-hooks", undefined, { required: true }],
    [(c) => c.setAgentHooks(true), "PUT /v1/orgs/current/agent-hooks", { required: true }, { required: true }],
    [(c) => c.getAgentSignIn(), "GET /v1/orgs/current/agent-sign-in", undefined, { days: 30 }],
    [(c) => c.setAgentSignIn(7 as never), "PUT /v1/orgs/current/agent-sign-in", { days: 7 }, { days: 7 }],
    [(c) => c.listHolds(), "GET /v1/orgs/current/holds", undefined, listed, items],
    [
      (c) => c.placeHold("agents" as never, { reason: "incident" } as never),
      "PUT /v1/orgs/current/holds/agents",
      { reason: "incident" },
      listed,
      items,
    ],
    [(c) => c.liftHold("agents" as never), "DELETE /v1/orgs/current/holds/agents", undefined, undefined],
    [(c) => c.getInstallUpdate(), "GET /v1/install/update", undefined, { latest: null }],
    [(c) => c.getMe(), "GET /v1/me", undefined, { user_id: "usr_1" }],
    [(c) => c.setDisplayName("Dana"), "PATCH /v1/me", { display_name: "Dana" }, {}],
    [(c) => c.setTimeZone("Europe/Paris"), "PATCH /v1/me", { time_zone: "Europe/Paris" }, {}],
    [(c) => c.setMyAvatar("data:image/png;base64,AA"), "PUT /v1/me/avatar", { avatar: "data:image/png;base64,AA" }, {}],
    [(c) => c.setMyAvatar(null), "DELETE /v1/me/avatar", undefined, {}],
    [(c) => c.setProjectAvatar("prj_1", null), "PUT /v1/projects/prj_1/avatar", { avatar: null }, {}],
  ],
};

describe.each(Object.entries(CASES))("%s", (_, cases) => {
  it.each(cases.map((c) => [c[1], c] as const))("%s", async (_name, [call, request, sent, answered, returned]) => {
    const f = vi.fn(async (_url: string, _init: RequestInit) => answer(answered));
    vi.stubGlobal("fetch", f);
    const got = await call(createClient("org_1", "http://x", () => "tok"));
    expect(f).toHaveBeenCalledTimes(1);
    const [url, init] = f.mock.calls[0]!;
    expect(`${init.method} ${url.replace("http://x", "")}`).toBe(request);
    expect(init.body === undefined ? undefined : JSON.parse(String(init.body))).toEqual(sent);
    expect(got).toEqual(returned ?? answered);
  });
});

describe("the live stream", () => {
  it("opens with the token and the workspace, and hands back the open answer", async () => {
    const res = new Response("data: x\n\n");
    const f = vi.fn(async () => res);
    vi.stubGlobal("fetch", f);
    const stop = new AbortController();
    expect(await createClient("org_1", "http://x", () => "tok").openLiveStream(stop.signal)).toBe(res);
    expect(f).toHaveBeenCalledWith("http://x/v1/live/stream", {
      headers: { accept: "text/event-stream", authorization: "Bearer tok", "x-locksmith-org": "org_1" },
      signal: stop.signal,
      cache: "no-store",
    });
  });

  it("says when a cookie sign-in ended", async () => {
    vi.stubGlobal("fetch", async () => new Response(null, { status: 401 }));
    const onUnauthorized = vi.fn();
    const c = createClient("", "", undefined, { onUnauthorized } as never);
    await c.openLiveStream(new AbortController().signal);
    expect(onUnauthorized).toHaveBeenCalledOnce();
    await expect(c.getMe()).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledTimes(2);
  });
});

it("agent profiles are read to the last page, with that page's word on network details", async () => {
  const pages = [
    { items: [{ id: "a" }], next: "c2", network: false },
    { items: [{ id: "b" }], next: null, network: true },
  ];
  vi.stubGlobal("fetch", async () => answer(pages.shift()));
  const got = await createClient("org_1", "http://x", () => "tok").listAgentProfiles();
  expect(got).toEqual({ items: [{ id: "a" }, { id: "b" }], network: true });
});

describe("a workload's sign-in rule", () => {
  const base = { name: " ci ", agentId: "agt_1", audience: " locksmith " };

  it("pins a GitHub job by what was filled in", () => {
    const made = buildWorkloadIdentity({
      ...base,
      preset: "github",
      repository: "acme/api",
      ref: "refs/heads/*",
      environment: " ",
    });
    expect(made).toEqual({
      name: "ci",
      agent_id: "agt_1",
      audience: "locksmith",
      issuer_kind: "github",
      conditions: [
        { claim: "repository", pattern: "acme/api" },
        { claim: "ref", pattern: "refs/heads/*" },
      ],
    });
    expect(hasPrefixCondition(made.conditions)).toBe(true);
    expect(hasPrefixCondition([{ claim: "ref", pattern: "refs/heads/main" }])).toBe(false);
  });

  it("pins a Kubernetes service account, and never half of one", () => {
    const form = { ...base, preset: "kubernetes" as const, issuer: " https://k8s.example " };
    expect(buildWorkloadIdentity({ ...form, namespace: "prod", serviceaccount: "api" })).toMatchObject({
      issuer_kind: "oidc",
      issuer: "https://k8s.example",
      conditions: [{ claim: "sub", pattern: "system:serviceaccount:prod:api" }],
    });
    expect(buildWorkloadIdentity({ ...form, namespace: "prod" }).conditions).toEqual([]);
  });
});

it("the audit log's outcome filter counts a denied relay as a denial", () => {
  const event = (kind: string, outcome: string) => ({ kind, outcome }) as AuditEvent;
  const events = [event("relay.denied", "ok"), event("secret.read", "denied"), event("relay.ok", "redaction_failed")];
  const kept = (f: "all" | "denied" | "redaction_failed") => events.filter((e) => auditOutcomeMatches(e, f)).length;
  expect([kept("all"), kept("denied"), kept("redaction_failed")]).toEqual([3, 2, 1]);
});
