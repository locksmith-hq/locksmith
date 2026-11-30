import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, bindingDetails, createClient } from "./index";
import { bindingSummaries, forbidden, inviteCreated, lastOwner, members, notFound, pendingInvite } from "./fixtures";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

afterEach(() => vi.unstubAllGlobals());

function stub(...responses: Response[]) {
  const f = vi.fn();
  for (const r of responses) f.mockResolvedValueOnce(r);
  vi.stubGlobal("fetch", f);
  return f;
}

describe("console client", () => {
  it("lists projects across pages with the bearer token", async () => {
    const f = stub(json({ items: [{ id: "p1" }], next: "c2" }), json({ items: [{ id: "p2" }], next: null }));
    const c = createClient("org", "http://x", () => "tok");
    expect((await c.listProjects()).map((p) => p.id)).toEqual(["p1", "p2"]);
    expect(f.mock.calls[1]![0]).toBe("http://x/v1/projects?cursor=c2");
    expect((f.mock.calls[0]![1] as RequestInit).headers).toMatchObject({ authorization: "Bearer tok" });
  });

  it("names the chosen org in X-Locksmith-Org only for a signed-in person", async () => {
    const f = stub(json({ items: [] }), json({ items: [] }), json({ items: [] }));
    await createClient(
      "org",
      "http://x",
      () => "tok",
      () => "o2",
    ).listProjects();
    await createClient(
      "org",
      "http://x",
      () => "tok",
      () => undefined,
    ).listProjects();
    await createClient("org", "http://x", undefined, () => "o2").listProjects();
    const h = (i: number) => (f.mock.calls[i]![1] as RequestInit).headers as Record<string, string>;
    expect(h(0)["x-locksmith-org"]).toBe("o2");
    expect(h(0)["x-locksmith-dev-org"]).toBeUndefined();
    expect(h(1)["x-locksmith-org"]).toBeUndefined();
    expect(h(2)["x-locksmith-org"]).toBeUndefined();
    expect(h(2)["x-locksmith-dev-org"]).toBe("org");
  });

  it("lists the caller's orgs and the bound org's members", async () => {
    const org = { id: "o1", name: "Personal", personal: true, role: "owner" };
    const member = { user_id: "u1", email: "a@acme.test", role: "member", created_at: "2026-01-01T00:00:00.000Z" };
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
    expect(await c.acceptInvite(inviteCreated.token)).toEqual({ org_id: "o1", role: "member" });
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

  it("turns a refused member action into an ApiError with the status", async () => {
    stub(json(forbidden, 403), json(notFound, 404), json(lastOwner, 409));
    const c = createClient("org", "http://x", () => "tok");
    await expect(c.createInvite("a@acme.test", "owner")).rejects.toMatchObject({ name: "ApiError", status: 403 });
    await expect(c.acceptInvite("nope")).rejects.toMatchObject({ status: 404 });
    await expect(c.removeMember("u1")).rejects.toMatchObject({ status: 409, message: lastOwner.detail });
  });

  it("uses the right method and path for project and environment writes", async () => {
    const f = stub(
      json({}),
      json({}),
      new Response(null, { status: 204 }),
      json({}),
      json({}),
      new Response(null, { status: 204 }),
    );
    const c = createClient("org");
    await c.createProject({ name: "a" });
    await c.updateProject("p/1", { name: "b" });
    await c.deleteProject("p1");
    await c.createEnvironment("p1", { name: "dev" });
    await c.updateEnvironment("p1", "e1", { name: "x" });
    await c.deleteEnvironment("p1", "e1");
    expect(f.mock.calls.map((a) => `${(a[1] as RequestInit).method} ${a[0]}`)).toEqual([
      "POST /v1/projects",
      "PATCH /v1/projects/p%2F1",
      "DELETE /v1/projects/p1",
      "POST /v1/projects/p1/environments",
      "PATCH /v1/projects/p1/environments/e1",
      "DELETE /v1/projects/p1/environments/e1",
    ]);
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
