import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, bindingDetails, buildAgentPlatform, createClient } from "./index";
import { bindingSummaries, forbidden, inviteCreated, lastOwner, members, notFound, pendingInvite } from "./fixtures";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

afterEach(() => vi.unstubAllGlobals());

function stub(...responses: Response[]) {
  const f = vi.fn();
  for (const r of responses) f.mockResolvedValueOnce(r);
  vi.stubGlobal("fetch", f);
  return f;
}

describe("a platform with few request slots", () => {
  /** What AWS Lambda answers when every run its account allows is taken: the API never saw the request. */
  const throttled = () =>
    json(
      {
        Reason: "ConcurrentInvocationLimitExceeded",
        message: "Rate Exceeded.",
      },
      429,
    );
  afterEach(() => vi.useRealTimers());

  it("sends at most six requests at a time, over all clients", async () => {
    let open = 0;
    let most = 0;
    vi.stubGlobal("fetch", async () => {
      most = Math.max(most, ++open);
      await new Promise((r) => setTimeout(r, 5));
      open--;
      return json({ items: [] });
    });
    const clients = [createClient("", "http://x", () => "tok"), createClient("org", "http://x", () => "tok")];
    await Promise.all(Array.from({ length: 13 }, (_, i) => clients[i % 2]!.listProjects()));
    expect(most).toBe(6);
  });

  it("sends a request again when the platform refused it before the API", async () => {
    vi.useFakeTimers();
    const f = stub(throttled(), throttled(), json({ id: "org_1", name: "New" }));
    const renamed = createClient("org", "http://x", () => "tok").renameOrg("org_1", "New");
    await vi.runAllTimersAsync();
    expect(await renamed).toMatchObject({ name: "New" });
    expect(f).toHaveBeenCalledTimes(3);
    expect(f.mock.calls[2]).toEqual(f.mock.calls[0]);
  });

  it("gives up after a few tries", async () => {
    vi.useFakeTimers();
    const f = vi.fn(async () => throttled());
    vi.stubGlobal("fetch", f);
    const failed = expect(createClient("org", "http://x", () => "tok").listProjects()).rejects.toMatchObject({
      status: 429,
    });
    await vi.runAllTimersAsync();
    await failed;
    expect(f).toHaveBeenCalledTimes(5);
  });

  it("does not repeat a request the API itself refused with 429", async () => {
    const f = stub(
      new Response(JSON.stringify({ detail: "Too many codes. Wait and try again." }), {
        status: 429,
        headers: { "content-type": "application/problem+json" },
      }),
    );
    const c = createClient("org", "http://x", () => "tok");
    await expect(c.listProjects()).rejects.toThrow("Too many codes. Wait and try again.");
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("frees its slot when a request fails", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("offline")));
    const c = createClient("org", "http://x", () => "tok");
    await Promise.allSettled(Array.from({ length: 7 }, () => c.listProjects()));
    stub(json({ items: [{ id: "p1" }] }));
    expect(await c.listProjects()).toHaveLength(1);
  });
});

describe("console client", () => {
  it("lists projects across pages with the bearer token", async () => {
    const f = stub(json({ items: [{ id: "p1" }], next: "c2" }), json({ items: [{ id: "p2" }], next: null }));
    const c = createClient("org", "http://x", () => "tok");
    expect((await c.listProjects()).map((p) => p.id)).toEqual(["p1", "p2"]);
    expect(f.mock.calls[1]![0]).toBe("http://x/v1/projects?cursor=c2");
    expect((f.mock.calls[0]![1] as RequestInit).headers).toMatchObject({
      authorization: "Bearer tok",
    });
  });

  it("puts an agent's limits, and takes them off with null", async () => {
    const f = stub(json({ id: "agt_1", limits: null }), json({ id: "agt_1", limits: null }));
    const c = createClient("org", "http://x", () => "tok");
    const limits = {
      v: 1,
      rules: [{ methods: ["GET"], effect: "allow" as const }],
    };
    await c.setAgentLimits("agt_1", limits);
    await c.setAgentLimits("agt_1", null);
    expect(f.mock.calls[0]![0]).toBe("http://x/v1/agents/agt_1/limits");
    const sent = (i: number) => JSON.parse(String((f.mock.calls[i]![1] as RequestInit).body));
    expect(sent(0)).toEqual({ limits });
    expect(sent(1)).toEqual({ limits: null });
  });

  it("reads every page of agent approvals and decides one", async () => {
    const f = stub(
      json({ items: [{ id: "apv_1" }], next: "c2" }),
      json({ items: [{ id: "apv_2" }], next: null }),
      json({ id: "apv_1", state: "approved" }),
      json({ id: "apv_2", state: "denied" }),
    );
    const c = createClient("org", "http://x", () => "tok");
    expect((await c.listAgentApprovals({ state: "open" })).map((a) => a.id)).toEqual(["apv_1", "apv_2"]);
    expect(f.mock.calls[0]![0]).toBe("http://x/v1/agent-approvals?state=open&limit=100");
    expect(f.mock.calls[1]![0]).toBe("http://x/v1/agent-approvals?state=open&limit=100&cursor=c2");
    await c.approveAgentApproval("apv_1", { scope: "rule", minutes: 240 });
    await c.denyAgentApproval("apv_2", "not now");
    expect(f.mock.calls[2]![0]).toBe("http://x/v1/agent-approvals/apv_1/approve");
    expect(JSON.parse(String((f.mock.calls[2]![1] as RequestInit).body))).toEqual({ scope: "rule", minutes: 240 });
    expect(JSON.parse(String((f.mock.calls[3]![1] as RequestInit).body))).toEqual({ note: "not now" });
  });

  it("reads the pages of access requests up to the most asked for, and answers, sends and ends one", async () => {
    const f = stub(
      json({ items: [{ id: "acr_1" }], next: "c2" }),
      json({ items: [{ id: "acr_2" }, { id: "acr_3" }], next: "c3" }),
      ...Array.from({ length: 7 }, () => json({ id: "acr_1" })),
    );
    const c = createClient("org", "http://x", () => "tok");
    const some = await c.listAccessRequests({
      for: "me",
      waiting: true,
      max: 2,
    });
    expect(some.map((r) => r.id)).toEqual(["acr_1", "acr_2"]);
    expect(f.mock.calls[1]![0]).toBe("http://x/v1/access-requests?for=me&waiting=true&limit=2&cursor=c2");
    const asked = {
      project_id: "prj_1",
      environment_id: "env_1",
      minutes: 60,
      reason: "the move",
    };
    await c.askForAccess(asked);
    await c.getAccessRequest("acr_1");
    await c.sendAccessRequest("acr_1");
    await c.answerAccessRequest("acr_1", { decision: "approve", minutes: 60 });
    await c.withdrawAccessRequest("acr_1");
    await c.askForMoreTime("acr_1", { minutes: 30, reason: "still at it" });
    await c.endRequestedAccess("acr_1");
    expect(f.mock.calls.slice(2).map((x) => String(x[0]).replace("http://x/v1/access-requests", ""))).toEqual([
      "",
      "/acr_1",
      "/acr_1/send",
      "/acr_1/decision",
      "/acr_1/withdraw",
      "/acr_1/extend",
      "/acr_1/end",
    ]);
    const sent = (i: number) => JSON.parse(String((f.mock.calls[i]![1] as RequestInit).body));
    expect(sent(2)).toEqual(asked);
    expect(sent(5)).toEqual({ decision: "approve", minutes: 60 });
    expect(sent(7)).toEqual({ minutes: 30, reason: "still at it" });
  });

  it("sends audit filters as comma-separated query values and leaves empty ones out", async () => {
    const f = stub(json({ items: [] }));
    await createClient("org", "http://x", () => "tok").listAuditEvents({
      limit: 100,
      filter: {
        kind: ["relay.*", "auth.sign_in"],
        actor_type: [],
        result: ["failed"],
        project: ["p1"],
        session: ["s1"],
        q: "",
      },
    });
    const url = new URL(f.mock.calls[0]![0] as string);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      kind: "relay.*,auth.sign_in",
      result: "failed",
      project: "p1",
      session: "s1",
      limit: "100",
    });
  });

  it("sends diagnostics filters as query values and downloads an export under the server's file name", async () => {
    const f = stub(
      json({ items: [], held: 0, capacity: 10_000 }),
      new Response('{"body":"a"}\n', {
        status: 200,
        headers: {
          "content-type": "application/x-ndjson",
          "content-disposition": 'attachment; filename="locksmith-logs-20261201T100000Z.ndjson"',
        },
      }),
    );
    const c = createClient("org", "http://x", () => "tok");
    await c.listDiagnosticLogs({
      limit: 50,
      filter: { level: ["warn", "critical"], q: "", flow: "secret.read" },
    });
    const url = new URL(f.mock.calls[0]![0] as string);
    expect(url.pathname).toBe("/v1/admin/diagnostics/logs");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      level: "warn,critical",
      flow: "secret.read",
      limit: "50",
    });
    const file = await c.exportDiagnosticLogs("ndjson", {
      from: "2026-12-01T00:00:00Z",
    });
    expect(file).toEqual({
      name: "locksmith-logs-20261201T100000Z.ndjson",
      type: "application/x-ndjson",
      text: '{"body":"a"}\n',
    });
    const exportUrl = new URL(f.mock.calls[1]![0] as string);
    expect(Object.fromEntries(exportUrl.searchParams)).toEqual({
      from: "2026-12-01T00:00:00Z",
      format: "ndjson",
    });
  });

  it("names the organization only on a signed-in request, and only when one is chosen", async () => {
    const headers = (f: ReturnType<typeof stub>) =>
      (f.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    let f = stub(json({ items: [] }));
    await createClient("o2", "http://x", () => "tok").listProjects();
    expect(headers(f)).toMatchObject({
      authorization: "Bearer tok",
      "x-locksmith-org": "o2",
    });
    expect(headers(f)["x-locksmith-dev-org"]).toBeUndefined();
    // No organization chosen: the control plane uses the one the person last opened.
    f = stub(json({ items: [] }));
    await createClient("", "http://x", () => "tok").listProjects();
    expect(headers(f)["x-locksmith-org"]).toBeUndefined();
    // Without a token only the dev header is sent.
    f = stub(json({ items: [] }));
    await createClient("o2", "http://x").listProjects();
    expect(headers(f)).toMatchObject({ "x-locksmith-dev-org": "o2" });
    expect(headers(f)["x-locksmith-org"]).toBeUndefined();
  });

  it("signed in by the session cookie, names the organization with no token or dev header, and reports a 401", async () => {
    const headers = (f: ReturnType<typeof stub>) =>
      (f.mock.calls[0]![1] as RequestInit).headers as Record<string, string>;
    const ended = vi.fn();
    let f = stub(json({ items: [] }));
    await createClient("o2", "", undefined, {
      onUnauthorized: ended,
    }).listProjects();
    expect(headers(f)).toMatchObject({ "x-locksmith-org": "o2" });
    expect(headers(f)["x-locksmith-dev-org"]).toBeUndefined();
    expect(headers(f)["authorization"]).toBeUndefined();
    expect(ended).not.toHaveBeenCalled();
    f = stub(json({ type: "about:blank", title: "Unauthorized", status: 401 }, 401));
    await expect(
      createClient("o2", "", undefined, {
        onUnauthorized: ended,
      }).listProjects(),
    ).rejects.toThrow();
    expect(ended).toHaveBeenCalledOnce();
  });

  it("sends a request to a route it has no method for, with the same headers and errors", async () => {
    const f = stub(
      json({ id: "g1" }, 201),
      new Response(null, { status: 204 }),
      json(
        {
          type: "urn:locksmith:problem:forbidden",
          title: "Forbidden",
          status: 403,
        },
        403,
      ),
    );
    const c = createClient("o2", "http://x", () => "tok");
    expect(await c.send("POST", "/v1/groups", { name: "Platform" })).toEqual({
      id: "g1",
    });
    const init = f.mock.calls[0]![1] as RequestInit;
    expect(f.mock.calls[0]![0]).toBe("http://x/v1/groups");
    expect(init.method).toBe("POST");
    expect(init.body).toBe(JSON.stringify({ name: "Platform" }));
    expect(init.headers).toMatchObject({
      authorization: "Bearer tok",
      "x-locksmith-org": "o2",
    });
    expect(await c.send("DELETE", "/v1/groups/g1")).toBeUndefined();
    const err = await c.send("GET", "/v1/groups").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(403);
  });

  it("keeps the API's problem on a refusal from send, status and detail included", async () => {
    stub(
      json(
        {
          type: "urn:locksmith:problem:conflict",
          title: "Conflict",
          status: 409,
          detail: "This licence ends on 2027-01-01, before the one in use.",
        },
        409,
      ),
    );
    const err = await createClient("o2", "http://x", () => "tok")
      .send("PUT", "/v1/licence", { licence: "x" })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).problem).toMatchObject({
      status: 409,
      type: "urn:locksmith:problem:conflict",
      detail: "This licence ends on 2027-01-01, before the one in use.",
    });
  });

  it("lists the caller's orgs and the bound org's members", async () => {
    const org = { id: "o1", name: "Ada's workspace", role: "owner" };
    const member = {
      user_id: "u1",
      email: "a@acme.test",
      role: "member",
      created_at: "2026-01-01T00:00:00.000Z",
    };
    const f = stub(json({ items: [org] }), json({ items: [member], next: "c2" }), json({ items: [] }));
    const c = createClient("org", "http://x", () => "tok");
    expect(await c.listOrgs()).toEqual([org]);
    expect(await c.listMembers()).toEqual([member]);
    expect(f.mock.calls.map((x) => x[0])).toEqual([
      "http://x/v1/orgs",
      "http://x/v1/orgs/current/members",
      "http://x/v1/orgs/current/members?cursor=c2",
    ]);
  });

  it("creates an org with no org of its own, and renames and deletes one bound to that org", async () => {
    const org = {
      id: "o2",
      name: "Acme",
      region: "us-east-1",
      created_at: "t",
      updated_at: "t",
    };
    const f = stub(json(org, 201), json({ ...org, name: "Acme 2" }), new Response(null, { status: 204 }));
    const c = createClient("", "http://x", () => "tok");
    expect(await c.createOrg("Acme")).toEqual(org);
    expect((await c.renameOrg("o2", "Acme 2")).name).toBe("Acme 2");
    expect(await c.deleteOrg("o2")).toBeUndefined();
    const sent = f.mock.calls.map((x) => {
      const init = x[1] as RequestInit;
      return [init.method, x[0], init.body, (init.headers as Record<string, string>)["x-locksmith-org"]];
    });
    expect(sent).toEqual([
      ["POST", "http://x/v1/orgs", '{"name":"Acme"}', undefined],
      ["PATCH", "http://x/v1/orgs/o2", '{"name":"Acme 2"}', "o2"],
      ["DELETE", "http://x/v1/orgs/o2", undefined, "o2"],
    ]);
  });

  it("manages members and invites, sending the invite token in the body only", async () => {
    const f = stub(
      json(members[1]),
      new Response(null, { status: 204 }),
      json(inviteCreated, 201),
      json({ items: [pendingInvite] }),
      new Response(null, { status: 204 }),
      json({ org_id: "o1", role: "member" }),
    );
    const c = createClient("org", "http://x", () => "tok");
    expect(await c.setMemberRole("u2", "admin")).toEqual(members[1]);
    await c.removeMember("u3");
    expect(await c.createInvite("new@acme.test", "member")).toEqual(inviteCreated);
    expect(await c.listInvites()).toEqual([pendingInvite]);
    await c.revokeInvite("i1");
    expect(await c.acceptInvite(inviteCreated.token)).toEqual({
      org_id: "o1",
      role: "member",
    });
    const sent = f.mock.calls.map((x) => [(x[1] as RequestInit).method, x[0], (x[1] as RequestInit).body]);
    expect(sent).toEqual([
      ["PATCH", "http://x/v1/orgs/current/members/u2", '{"role":"admin"}'],
      ["DELETE", "http://x/v1/orgs/current/members/u3", undefined],
      ["POST", "http://x/v1/orgs/current/invites", '{"email":"new@acme.test","role":"member"}'],
      ["GET", "http://x/v1/orgs/current/invites", undefined],
      ["DELETE", "http://x/v1/orgs/current/invites/i1", undefined],
      ["POST", "http://x/v1/invites/accept", JSON.stringify({ token: inviteCreated.token })],
    ]);
    for (const [, url] of sent) expect(url).not.toContain(inviteCreated.token);
  });

  it("reads and changes which differences between environments are on purpose", async () => {
    const dev = { environment_id: "e1", compared: true, not_needed: ["KEY"] };
    const f = stub(json({ environments: [dev] }), json(dev));
    const c = createClient("org", "http://x", () => "tok");
    expect(await c.getEnvironmentComparison("p1")).toEqual({
      environments: [dev],
    });
    expect(await c.updateEnvironmentComparison("p1", "e1", { not_needed: ["KEY"] })).toEqual(dev);
    expect(f.mock.calls.map((a) => [(a[1] as RequestInit).method, a[0], (a[1] as RequestInit).body])).toEqual([
      ["GET", "http://x/v1/projects/p1/comparison", undefined],
      ["PATCH", "http://x/v1/projects/p1/environments/e1/comparison", '{"not_needed":["KEY"]}'],
    ]);
  });

  it("turns a refused member action into an ApiError with the status", async () => {
    stub(json(forbidden, 403), json(notFound, 404), json(lastOwner, 409));
    const c = createClient("org", "http://x", () => "tok");
    await expect(c.createInvite("a@acme.test", "owner")).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
    });
    await expect(c.acceptInvite("nope")).rejects.toMatchObject({ status: 404 });
    await expect(c.removeMember("u1")).rejects.toMatchObject({
      status: 409,
      message: lastOwner.detail,
    });
  });

  it("uses the right method and path for project and environment writes", async () => {
    const f = stub(
      json({}),
      json({}),
      new Response(null, { status: 204 }),
      json({}),
      json({}),
      new Response(null, { status: 204 }),
      json({ items: [{ name: "dev", production: false }] }),
      json({ items: [{ name: "prd", production: true }] }),
    );
    const c = createClient("org");
    await c.createProject({ name: "a" });
    await c.updateProject("p/1", { name: "b" });
    await c.deleteProject("p1");
    await c.createEnvironment("p1", { name: "dev" });
    await c.updateEnvironment("p1", "e1", { name: "x" });
    await c.deleteEnvironment("p1", "e1");
    expect(await c.listDefaultEnvironments()).toEqual([{ name: "dev", production: false }]);
    expect(await c.setDefaultEnvironments([{ name: "prd", production: true }])).toEqual([
      { name: "prd", production: true },
    ]);
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "POST /v1/projects",
      "PATCH /v1/projects/p%2F1",
      "DELETE /v1/projects/p1?delete_secrets=true",
      "POST /v1/projects/p1/environments",
      "PATCH /v1/projects/p1/environments/e1",
      "DELETE /v1/projects/p1/environments/e1?delete_secrets=true",
      "GET /v1/orgs/current/default-environments",
      "PUT /v1/orgs/current/default-environments",
    ]);
  });

  it("lists live agent sessions, revokes one or all, and pauses and resumes agents (T8)", async () => {
    const live = {
      id: "s1",
      agent_id: "a1",
      agent_name: "bot",
      used: [{ kind: "mcp", slug: "agent" }],
      conversation: "c-1",
      started_at: "t",
      last_seen_at: "t",
    };
    const f = stub(
      json({ items: [live] }),
      json(live),
      new Response(null, { status: 204 }),
      json({ revoked: 3 }),
      json({ paused: false }),
      json({ paused: true }),
    );
    const c = createClient("org");
    expect(await c.listAgentSessions()).toEqual([live]);
    expect(await c.getAgentSession("s/1")).toEqual(live);
    expect(await c.revokeAgentSession("s/1")).toBeUndefined();
    expect(await c.revokeAllAgentSessions()).toBe(3);
    expect(await c.getAgentPause()).toBe(false);
    expect(await c.setAgentPause(true)).toBe(true);
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/agent-sessions",
      "GET /v1/agent-sessions/s%2F1",
      "POST /v1/agent-sessions/s%2F1/revoke",
      "POST /v1/agent-sessions/revoke-all",
      "GET /v1/orgs/current/agent-pause",
      "PUT /v1/orgs/current/agent-pause",
    ]);
  });

  it("lists, creates, replaces and deletes gateway bindings (GW-1)", async () => {
    const spec = {
      secret_id: "s",
      origin: "https://api.example.com",
      header: "Authorization",
      template: "Bearer {secret}",
    };
    const b = {
      id: "b/1",
      kind: "http" as const,
      name: "api",
      spec,
      created_at: "t",
      updated_at: "t",
    };
    const f = stub(json({ items: [b] }), json(b, 201), json(b), new Response(null, { status: 204 }));
    const c = createClient("org");
    expect(await c.listGatewayBindings()).toEqual([b]);
    expect(await c.createGatewayBinding({ kind: "http", name: "api", spec })).toEqual(b);
    expect(await c.replaceGatewayBinding("b/1", { name: "api", spec })).toEqual(b);
    expect(await c.deleteGatewayBinding("b/1")).toBeUndefined();
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/gateway-bindings",
      "POST /v1/gateway-bindings",
      "PUT /v1/gateway-bindings/b%2F1",
      "DELETE /v1/gateway-bindings/b%2F1",
    ]);
  });

  it("manages KMS keys, their versions and grants with the right methods and paths", async () => {
    const key = {
      id: "k1",
      name: "orders",
      spec: "aes-256-gcm",
      state: "enabled",
    };
    const grant = {
      id: "g1",
      key_id: "k1",
      agent_id: "a1",
      operations: ["encrypt"],
      created_at: "t",
    };
    const f = stub(
      json({ items: [key] }),
      json(key, 201),
      json(key),
      json(key),
      json(key),
      json({ ...key, state: "pending_deletion" }),
      json(key),
      json({
        items: [
          {
            version: 1,
            retired: false,
            has_public_key: false,
            created_at: "t",
          },
        ],
      }),
      json({ items: [grant] }),
      json(grant, 201),
      json(grant),
      new Response(null, { status: 204 }),
      json(key),
    );
    const c = createClient("org");
    expect(await c.listKmsKeys("p1")).toEqual([key]);
    expect(
      await c.createKmsKey({
        project_id: "p1",
        name: "orders",
        spec: "aes-256-gcm",
      }),
    ).toEqual(key);
    await c.getKmsKey("k1");
    await c.updateKmsKey("k1", { rotation_days: 0 });
    await c.rotateKmsKey("k1");
    expect((await c.scheduleKmsKeyDeletion("k1", 7)).state).toBe("pending_deletion");
    await c.cancelKmsKeyDeletion("k1");
    expect((await c.listKmsKeyVersions("k1")).map((v) => v.version)).toEqual([1]);
    expect(await c.listKmsGrants("k1")).toEqual([grant]);
    await c.createKmsGrant("k1", { agent_id: "a1", operations: ["encrypt"] });
    await c.updateKmsGrant("k1", "g1", { operations: ["encrypt", "decrypt"] });
    expect(await c.deleteKmsGrant("k1", "g1")).toBeUndefined();
    await c.scheduleKmsKeyDeletion("k1");
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/projects/p1/kms/keys",
      "POST /v1/kms/keys",
      "GET /v1/kms/keys/k1",
      "PATCH /v1/kms/keys/k1",
      "POST /v1/kms/keys/k1/rotate",
      "POST /v1/kms/keys/k1/deletion",
      "DELETE /v1/kms/keys/k1/deletion",
      "GET /v1/kms/keys/k1/versions",
      "GET /v1/kms/keys/k1/grants",
      "POST /v1/kms/keys/k1/grants",
      "PATCH /v1/kms/keys/k1/grants/g1",
      "DELETE /v1/kms/keys/k1/grants/g1",
      "POST /v1/kms/keys/k1/deletion",
    ]);
    const body = (i: number) => JSON.parse((f.mock.calls[i]![1] as RequestInit).body as string);
    expect(body(3)).toEqual({ rotation_days: 0 });
    expect(body(5)).toEqual({ waiting_days: 7 });
    expect(body(9)).toEqual({ agent_id: "a1", operations: ["encrypt"] });
    // No waiting time given: an empty body, so the workspace's default wait applies.
    expect(body(12)).toEqual({});
  });

  it("reads and changes the workspace's KMS defaults", async () => {
    const f = stub(json({ rotation_days: 90, deletion_days: 30 }), json({ rotation_days: null, deletion_days: 7 }));
    const c = createClient("org");
    expect(await c.getKmsDefaults()).toEqual({
      rotation_days: 90,
      deletion_days: 30,
    });
    expect(await c.setKmsDefaults({ rotation_days: 0, deletion_days: 7 })).toEqual({
      rotation_days: null,
      deletion_days: 7,
    });
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/kms/defaults",
      "PUT /v1/kms/defaults",
    ]);
    expect(JSON.parse((f.mock.calls[1]![1] as RequestInit).body as string)).toEqual({
      rotation_days: 0,
      deletion_days: 7,
    });
  });

  it("surfaces a plan limit on a new key as an ApiError with its detail", async () => {
    stub(
      json(
        {
          type: "urn:locksmith:problem:plan_limit",
          title: "Plan limit",
          status: 403,
          detail: "Your plan allows 3 keys.",
        },
        403,
      ),
    );
    const e = await createClient("org")
      .createKmsKey({ project_id: "p1", name: "x" })
      .catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).status).toBe(403);
    expect((e as ApiError).message).toBe("Your plan allows 3 keys.");
  });

  it("reads the inbox and switches rules and email alerts (n1)", async () => {
    const page = { items: [], unread_count: 0 };
    const channels = {
      email: { available: true, enabled: true, delivery_failed: false },
      slack: { configured: false },
    };
    const rule = {
      kind: "agents.paused",
      channel: "email",
      enabled: false,
    } as const;
    const f = stub(
      json(page),
      json(page),
      new Response(null, { status: 204 }),
      new Response(null, { status: 204 }),
      json({ rules: [rule] }),
      json({ rules: [rule] }),
      json(channels),
      json(channels),
      json({ state: "queued" }),
    );
    const c = createClient("org");
    expect(await c.listNotifications()).toEqual(page);
    expect(await c.listNotifications({ unread: true })).toEqual(page);
    await c.markNotificationsRead("n/1");
    await c.markNotificationsRead();
    expect(await c.getNotificationRules()).toEqual([rule]);
    expect(await c.setNotificationRules([rule])).toEqual([rule]);
    expect(await c.getNotificationChannels()).toEqual(channels);
    expect(await c.setEmailAlerts(true)).toEqual(channels);
    expect(await c.sendTestEmail()).toBe("queued");
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/notifications",
      "GET /v1/notifications?unread=true",
      "POST /v1/notifications/n%2F1/read",
      "POST /v1/notifications/read-all",
      "GET /v1/notification-rules",
      "PUT /v1/notification-rules",
      "GET /v1/notification-channels",
      "PUT /v1/notification-channels",
      "POST /v1/notification-channels/test",
    ]);
  });

  it("reads the announcements and marks them seen", async () => {
    const list = {
      items: [
        {
          id: "a1",
          title: "Groups are here",
          body: "",
          link_url: null,
          link_label: null,
          publish_at: "2026-12-06T10:00:00Z",
        },
      ],
      seen_at: null,
      unread_count: 1,
    };
    const f = stub(json(list), json({ seen_at: "2026-12-06T11:00:00Z" }));
    const c = createClient("org");
    expect(await c.listAnnouncements()).toEqual(list);
    expect(await c.markAnnouncementsSeen()).toBe("2026-12-06T11:00:00Z");
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/announcements",
      "POST /v1/announcements/seen",
    ]);
  });

  it("reads and sets the organization's icon", async () => {
    const png = "data:image/png;base64,iVBORw0KGgo=";
    const f = stub(json({ icon: null }), json({ icon: png }), json({ icon: null }));
    const c = createClient("org");
    expect(await c.getOrgIcon()).toBeNull();
    expect(await c.setOrgIcon(png)).toBe(png);
    expect(await c.setOrgIcon(null)).toBeNull();
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/orgs/current/icon",
      "PUT /v1/orgs/current/icon",
      "PUT /v1/orgs/current/icon",
    ]);
    expect(JSON.parse(String((f.mock.calls[1]![1] as RequestInit).body))).toEqual({ icon: png });
  });

  it("reads secret metadata and versions only", async () => {
    const f = stub(json({ items: [{ id: "s1" }] }), json({ id: "s1" }), json({ items: [{ version: 1 }] }));
    const c = createClient("org");
    await c.listSecrets("p", "e");
    await c.getSecret("p", "e", "s1");
    expect(await c.listSecretVersions("p", "e", "s1")).toEqual([{ version: 1 }]);
    for (const a of f.mock.calls) expect(String(a[0])).not.toMatch(/material|value/);
    expect(f.mock.calls.every((a) => (a[1] as RequestInit).method === "GET")).toBe(true);
  });

  it("reads the lists over the whole workspace to their end", async () => {
    const f = stub(
      json({ items: [{ id: "s1" }], next: "n1" }),
      json({ items: [{ id: "s2" }] }),
      json({ items: [], next: "n2" }),
      json({ items: [{ id: "g1" }] }),
      json({ items: [{ id: "e1" }] }),
    );
    const c = createClient("org");
    expect(await c.listAllSecrets()).toEqual([{ id: "s1" }, { id: "s2" }]);
    expect(await c.listAllGrants()).toEqual([{ id: "g1" }]);
    expect(await c.listAllEnvironments()).toEqual([{ id: "e1" }]);
    expect(f.mock.calls.map((a) => String(a[0]).replace(/^.*(?=\/v1\/)/, ""))).toEqual([
      "/v1/secrets",
      "/v1/secrets?cursor=n1",
      "/v1/agent-grants",
      "/v1/agent-grants?cursor=n2",
      "/v1/environments",
    ]);
  });

  it("creates and deletes a secret's metadata; no value is ever sent", async () => {
    const f = stub(json({ id: "s1", name: "API_KEY" }, 201), new Response(null, { status: 204 }));
    const c = createClient("org");
    expect(await c.createSecret("p", "e", { name: "API_KEY" })).toMatchObject({
      id: "s1",
    });
    await c.deleteSecret("p", "e", "s1");
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "POST /v1/projects/p/environments/e/secrets",
      "DELETE /v1/projects/p/environments/e/secrets/s1",
    ]);
  });

  it("fetches a seal key and posts only sealed blobs", async () => {
    const f = stub(json({ key_ref: "k" }), json({ version: 1 }, 201));
    const c = createClient("org");
    expect(await c.getSealKey("p", "e")).toMatchObject({ key_ref: "k" });
    await c.createSealedVersion("p", "e", "s1", {
      version: 1,
      key_ref: "k",
      ciphertext: "Y3Q=",
      wrapped_dek: "d2Q=",
    });
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "GET /v1/projects/p/environments/e/seal-key",
      "POST /v1/projects/p/environments/e/secrets/s1/sealed-versions",
    ]);
    expect(Object.keys(JSON.parse((f.mock.calls[1]![1] as RequestInit).body as string)).sort()).toEqual([
      "ciphertext",
      "key_ref",
      "version",
      "wrapped_dek",
    ]);
  });

  it("surfaces the problem detail and status", async () => {
    stub(json({ title: "Conflict", detail: "name taken", status: 409 }, 409));
    const err = await createClient("o")
      .createProject({ name: "a" })
      .catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 409, message: "name taken" });
  });

  it("lists bindings with a GET and the fixtures carry no secret fields", async () => {
    const f = stub(json({ items: bindingSummaries }));
    const got = await createClient("org").listBindings();
    expect(got.map((b) => b.kind)).toEqual(["http", "git", "pg", "aws", "mcp"]);
    expect(`${(f.mock.calls[0]![1] as RequestInit).method} ${f.mock.calls[0]![0]}`).toBe("GET /v1/bindings");
    expect(JSON.stringify(bindingSummaries)).not.toMatch(/password|template|secret|token|key/i);
  });

  it("bindingDetails shows the non-secret fields per kind", () => {
    const by = Object.fromEntries(bindingSummaries.map((b) => [b.kind, bindingDetails(b)]));
    expect(by.pg).toEqual([
      ["Host", "db.internal.example.com"],
      ["Port", "5432"],
      ["User", "app"],
      ["Database", "appdb"],
      ["TLS", "verify-full"],
    ]);
    expect(by.http).toEqual([
      ["Origin", "https://api.example.com"],
      ["Header", "Authorization"],
    ]);
    expect(by.git).toEqual([
      ["Host", "github.com"],
      ["Repo", "acme"],
    ]);
    expect(by.aws).toContainEqual(["Max duration", "900s"]);
    expect(by.aws).toContainEqual(["Allowed actions", "s3:GetObject, s3:PutObject"]);
    expect(bindingDetails({ kind: "aws", name: "r", allowed_actions: [] })).toEqual([["Allowed actions", "none"]]);
    expect(by.mcp).toEqual([
      ["Upstream", "https://api.githubcopilot.com/mcp/"],
      ["Header", "Authorization"],
      ["Other tools", "hide"],
      ["Allow", "list_issues"],
      ["Hold", "create_issue"],
      ["Deny", "delete_repository"],
    ]);
    expect(by.pg!.map(([l]) => l)).not.toContain("Allowed actions");
  });
});

describe("buildAgentPlatform", () => {
  it("names no agent or audience, pins the workspace when given and keeps the starting access", () => {
    expect(
      buildAgentPlatform({
        name: " Claude ",
        issuer: " https://identity.example.com/issuers/iss_1 ",
        workspace: " wrkspc_1 ",
        access: [{ projectId: "prj_a" }, { projectId: "prj_b", environmentId: "env_b" }],
      }),
    ).toEqual({
      name: "Claude",
      issuer_kind: "wag",
      issuer: "https://identity.example.com/issuers/iss_1",
      conditions: [{ claim: "workspace", pattern: "wrkspc_1" }],
      access: [{ project_id: "prj_a" }, { project_id: "prj_b", environment_id: "env_b" }],
    });
  });
  it("pins the organization when the platform's customers share its issuer", () => {
    const f = {
      name: "p",
      issuer: "https://i.example",
      organization: " org_1 ",
      access: [],
    };
    expect(buildAgentPlatform(f).conditions).toEqual([{ claim: "tenant", pattern: "org_1" }]);
  });
  it("has no conditions without a workspace", () => {
    expect(buildAgentPlatform({ name: "p", issuer: "https://i.example", access: [] }).conditions).toEqual([]);
  });
});
