import { describe, expect, it, test } from "vitest";
import {
  type Binding,
  authOf,
  isInternalHost,
  blankFields,
  domainFields,
  domainOf,
  domainsOf,
  domainMatches,
  domainUsage,
  domainMark,
  faviconUrl,
  fieldsOf,
  fromDatabaseUrl,
  guessFor,
  hostOf,
  nameFromHost,
  pairFor,
  secretsOf,
  signInOf,
  problem,
  problems,
  publicKeyIn,
  sourceLabel,
  specOf,
  targetOf,
  uniqueName,
  usageOf,
  withAuth,
} from "./bindings-data";

const S = "0190a3b4-1111-7222-8333-444455556666";

describe("binding form", () => {
  it("builds each kind's spec as the API takes it", () => {
    const f = { ...blankFields(S), name: "stripe", origin: "https://api.stripe.com/" };
    expect(specOf(f)).toEqual({
      secret_id: S,
      origin: "https://api.stripe.com",
      header: "Authorization",
      template: "Bearer {secret}",
    });
    expect(specOf({ ...f, kind: "git", host: "GitHub.com", repoPrefix: "/acme/app/", push: true })).toEqual({
      secret_id: S,
      host: "github.com",
      repo_prefix: "acme/app",
      services: ["fetch", "push"],
    });
    expect(specOf({ ...f, kind: "aws", roleArn: "arn:aws:iam::123456789012:role/x", region: "eu-west-1" })).toEqual({
      secret_id: S,
      role_arn: "arn:aws:iam::123456789012:role/x",
      region: "eu-west-1",
      vend: false,
    });
    expect(specOf({ ...f, kind: "mcp", url: "https://mcp.example.com/mcp", decision: "deny" })).toMatchObject({
      url: "https://mcp.example.com/mcp",
      default: "deny",
    });
  });

  it("keeps an AWS role's sign-in when it is edited, without the external id Locksmith fills in", () => {
    const spec = { secret_id: S, sign_in: "role", role_arn: "arn:aws:iam::1:role/x", region: "us-east-1", vend: true };
    const binding: Binding = { id: "b", kind: "aws", name: "aws", spec: { ...spec, external_id: "sec_1" } };
    expect(specOf(fieldsOf(binding), binding.spec)).toEqual(spec);
  });

  it("keeps the fields the form does not edit when a binding is saved again", () => {
    const b: Binding = {
      id: "b",
      kind: "mcp",
      name: "linear",
      spec: {
        url: "https://mcp.linear.app/mcp",
        secret_id: S,
        header: "Authorization",
        template: "Bearer {secret}",
        default: "allow",
        tools: { list_issues: "allow" },
        version: 2,
      },
    };
    const f = fieldsOf(b);
    expect(f).toMatchObject({ kind: "mcp", name: "linear", decision: "allow", secretId: S });
    expect(specOf(f, b.spec)).toEqual(b.spec);
    const git: Binding = {
      id: "g",
      kind: "git",
      name: "gh",
      spec: { secret_id: S, host: "github.com", repo_prefix: "acme", services: ["fetch"], port: 8443 },
    };
    expect(specOf(fieldsOf(git), git.spec)).toEqual(git.spec);
  });

  it("names the first thing to fix, and nothing for a good form", () => {
    const ok = { ...blankFields(S), name: "stripe", origin: "https://api.stripe.com" };
    expect(problem(ok)).toBeNull();
    expect(problem({ ...ok, name: "Stripe" })).toMatch(/^Name/);
    expect(problem({ ...ok, secretId: "" })).toMatch(/secret/);
    expect(problem({ ...ok, origin: "http://api.stripe.com" })).toMatch(/https/);
    expect(problem({ ...ok, origin: "https://api.stripe.com/v1" })).toMatch(/no path/);
    expect(problem({ ...ok, template: "Bearer" })).toMatch(/\{secret\}/);
    expect(problem({ ...ok, kind: "git", repoPrefix: "a/b/c" })).toMatch(/^Repositories/);
    expect(problem({ ...ok, kind: "aws", roleArn: "nope" })).toMatch(/^Role/);
    expect(problem({ ...ok, cloudRole: true })).toMatch(/only signs in to AWS or Google Cloud/);
  });

  it("says where a binding sends the secret and how, without any value", () => {
    const b: Binding = {
      id: "b",
      kind: "http",
      name: "x",
      spec: specOf({ ...blankFields(S), origin: "https://a.example" }),
    };
    expect(targetOf(b)).toBe("https://a.example");
    expect(usageOf(b)).toBe("Authorization: Bearer {secret}");
  });
});

describe("binding source", () => {
  it("names who set a binding, a person by default", () => {
    expect(sourceLabel("catalog")).toBe("Known service");
    expect(sourceLabel("first_use")).toBe("First use");
    expect(sourceLabel("manual")).toBe("Manual");
    expect(sourceLabel(undefined)).toBe("Manual");
  });

  it("reads the auth type from a header and template, and writes it back", () => {
    expect(authOf("Authorization", "Bearer {secret}")).toBe("bearer");
    expect(authOf("x-api-key", "{secret}")).toBe("header");
    expect(authOf("Authorization", "{secret}")).toBe("custom");
    expect(authOf("Authorization", "Token {secret}")).toBe("custom");
    const f = { ...blankFields(S), name: "x", origin: "https://api.example.com" };
    expect(withAuth(f, "header")).toMatchObject({ auth: "header", header: "X-API-Key", template: "{secret}" });
    expect(withAuth({ ...f, header: "Api-Key" }, "header")).toMatchObject({ header: "Api-Key" });
    expect(withAuth(withAuth(f, "header"), "bearer")).toMatchObject({
      header: "Authorization",
      template: "Bearer {secret}",
    });
    // Every auth type that is offered round-trips through the spec the API stores.
    for (const auth of ["bearer", "header"] as const) {
      const spec = specOf(withAuth(f, auth));
      expect(fieldsOf({ id: "b", kind: "http", name: "x", spec }).auth).toBe(auth);
    }
  });

  it("an MCP upstream takes the key in a header only", () => {
    const f = { ...blankFields(S), name: "jira", origin: "https://acme.atlassian.net" };
    expect(problems(f)).toEqual({});
    expect(problems({ ...f, kind: "mcp", url: "https://mcp.example.com/mcp", auth: "basic" }).header).toMatch(
      /MCP server/,
    );
  });

  it("builds and reads back Basic, query and OAuth client specs (SB-1, SB-5)", () => {
    const U = "0190a3b4-2222-7222-8333-444455556666";
    const f = { ...blankFields(S), name: "jira", origin: "https://acme.atlassian.net/" };
    const cases = [
      {
        f: { ...f, auth: "basic" as const, userFrom: "secret" as const, userSecretId: U },
        spec: { secret_id: S, origin: "https://acme.atlassian.net", auth: "basic", username: { secret_id: U } },
      },
      {
        f: { ...f, auth: "basic" as const, userFrom: "value" as const, username: " bot@acme.com " },
        spec: {
          secret_id: S,
          origin: "https://acme.atlassian.net",
          auth: "basic",
          username: { value: "bot@acme.com" },
        },
      },
      {
        f: { ...f, auth: "basic" as const, userFrom: "split" as const },
        spec: {
          secret_id: S,
          origin: "https://acme.atlassian.net",
          auth: "basic",
          field: "pass",
          username: { secret_id: S, field: "user" },
        },
      },
      {
        f: { ...f, auth: "query" as const, param: "key" },
        spec: { secret_id: S, origin: "https://acme.atlassian.net", auth: "query", param: "key" },
      },
      {
        f: {
          ...f,
          auth: "oauth" as const,
          clientId: "abc",
          tokenUrl: "https://auth.example.com/oauth/token",
          scope: "read",
        },
        spec: {
          secret_id: S,
          origin: "https://acme.atlassian.net",
          auth: "oauth_client",
          client_id: { value: "abc" },
          token_url: "https://auth.example.com/oauth/token",
          scope: "read",
        },
      },
    ];
    for (const c of cases) {
      expect(problems(c.f)).toEqual({});
      expect(specOf(c.f)).toEqual(c.spec);
      const back = fieldsOf({ id: "b", kind: "http", name: "jira", spec: c.spec });
      expect(specOf(back)).toEqual(c.spec);
    }
    expect(secretsOf({ spec: cases[0]!.spec })).toEqual([S, U]);
    expect(secretsOf({ spec: cases[2]!.spec })).toEqual([S]);
    expect(usageOf({ id: "b", kind: "http", name: "j", spec: cases[3]!.spec })).toBe("?key= in the URL");
  });

  it("asks for what each auth type needs", () => {
    const f = { ...blankFields(S), name: "jira", origin: "https://acme.atlassian.net" };
    expect(problems({ ...f, auth: "basic" }).username).toMatch(/username/);
    expect(problems({ ...f, auth: "basic", userFrom: "secret", userSecretId: S }).username).toMatch(/another/);
    expect(problems({ ...f, auth: "query", param: "a b" }).param).toBeTruthy();
    expect(
      problems({ ...f, auth: "oauth", clientId: "c", tokenUrl: "http://auth.example.com/t" }).tokenUrl,
    ).toBeTruthy();
    expect(problems({ ...f, auth: "oauth", tokenUrl: "https://auth.example.com/t" }).client).toBeTruthy();
  });

  it("pairs secrets saved apart, by name, in the same environment", () => {
    const sec = (id: string, name: string, env = "production") => ({ id, name, project: "acme", env });
    const all = [
      sec("1", "JIRA_API_TOKEN"),
      sec("2", "JIRA_USER"),
      sec("3", "JIRA_USER", "staging"),
      sec("4", "AUTH0_CLIENT_SECRET"),
      sec("5", "AUTH0_CLIENT_ID"),
      sec("6", "OPENAI_API_KEY"),
    ];
    expect(pairFor(all[0]!, all)).toEqual({ kind: "basic", other: all[1] });
    expect(pairFor(all[3]!, all)).toEqual({ kind: "oauth", other: all[4] });
    expect(pairFor(all[5]!, all)).toBeNull();
  });

  it("fills in a new binding from a secret's name or the host it was used with, never its value", () => {
    expect(guessFor("STRIPE_SECRET_KEY", [])).toMatchObject({
      from: "Stripe",
      name: "stripe",
      patch: { origin: "https://api.stripe.com", auth: "bearer" },
    });
    expect(guessFor("ANTHROPIC_API_KEY", [])?.patch).toMatchObject({ header: "x-api-key", auth: "header" });
    expect(guessFor("MAPBOX_TOKEN", [{ host: "api.mapbox.com", names: ["MAPBOX_TOKEN"] }])).toMatchObject({
      from: "api.mapbox.com",
      name: "mapbox",
      patch: { origin: "https://api.mapbox.com" },
    });
    expect(guessFor("AWS_DEPLOY_KEYS", [])?.kind).toBe("aws");
    expect(guessFor("TAX_API_KEY", [])).toBeNull();
  });

  it("names a binding from its host, unique in the workspace", () => {
    expect(nameFromHost("api.mapbox.com")).toBe("mapbox");
    expect(nameFromHost("localhost")).toBe("localhost");
    expect(uniqueName("stripe", ["stripe", "stripe-2"])).toBe("stripe-3");
    expect(uniqueName("jira", ["stripe"])).toBe("jira");
  });
});

test("a Google binding is read back as it was saved, and belongs to its project", () => {
  const spec = {
    secret_id: S,
    provider: "projects/123/locations/global/workloadIdentityPools/locksmith/providers/gateway",
    service_account: "reports@acme.iam.gserviceaccount.com",
  };
  const b = { id: "b", kind: "gcp" as const, name: "google", spec };
  const f = fieldsOf(b);
  expect(problem(f)).toBeNull();
  expect(specOf(f)).toEqual(spec);
  // The subject has access itself when no account is named.
  expect(specOf({ ...f, account: " " })).toEqual({ secret_id: S, provider: spec.provider });
  expect(problem({ ...f, cloudRole: false })).toMatch(/needs a cloud role/);
  expect(problem({ ...f, account: "me@example.com" })).toMatch(/service account's email/);
  // Handing out a token is kept, and needs an account to be a token of.
  const out = { ...b, spec: { ...spec, vend: true } };
  expect(specOf(fieldsOf(out))).toEqual(out.spec);
  expect(signInOf(out)).toBe("reports@acme.iam.gserviceaccount.com, tokens handed to the agent");
  expect(problem({ ...fieldsOf(out), account: "" })).toMatch(/name one/);
  expect(domainOf(b)).toEqual({ key: "gcp:123", label: "Google Cloud project 123" });
  expect(targetOf(b)).toBe(spec.provider);
  expect(hostOf(b)).toBeNull();
  expect(signInOf(b)).toBe("reports@acme.iam.gserviceaccount.com, calls signed in by Locksmith");
});

test("a binding's host comes from its origin, URL or host; an AWS role has none", () => {
  const b = (kind: Binding["kind"], spec: Record<string, unknown>) => ({ kind, spec });
  expect(hostOf(b("http", { origin: "https://api.stripe.com:8443" }))).toBe("api.stripe.com");
  expect(hostOf(b("mcp", { url: "https://mcp.example.com/mcp" }))).toBe("mcp.example.com");
  expect(hostOf(b("git", { host: "GitHub.com" }))).toBe("github.com");
  expect(hostOf(b("aws", { role_arn: "arn:aws:iam::1:role/r" }))).toBeNull();
  expect(hostOf(b("http", { origin: "not a url" }))).toBeNull();
});

describe("domains", () => {
  const A = "0190a3b4-aaaa-7222-8333-444455556666";
  const B = "0190a3b4-bbbb-7222-8333-444455556666";
  const U = "0190a3b4-cccc-7222-8333-444455556666";
  const bearer = (id: string, name: string, secret: string, origin = "https://api.stripe.com"): Binding => ({
    id,
    kind: "http",
    name,
    spec: { secret_id: secret, origin, header: "Authorization", template: "Bearer {secret}" },
  });
  const jira: Binding = {
    id: "j",
    kind: "http",
    name: "jira",
    spec: { secret_id: B, origin: "https://acme.atlassian.net", auth: "basic", username: { secret_id: U } },
  };
  const git: Binding = {
    id: "g",
    kind: "git",
    name: "gh",
    spec: { secret_id: A, host: "GitHub.com", repo_prefix: "acme", services: ["fetch"] },
  };
  const aws: Binding = {
    id: "a",
    kind: "aws",
    name: "deploy",
    spec: { secret_id: B, role_arn: "arn:aws:iam::123456789012:role/deploy", region: "us-east-1" },
  };

  it("groups bindings by host, one row per domain with every secret it gets", () => {
    const list = [
      bearer("2", "stripe-staging", B),
      jira,
      bearer("1", "stripe", A, "https://api.stripe.com:443"),
      git,
      aws,
    ];
    const ds = domainsOf(list);
    expect(ds.map((d) => d.label)).toEqual([
      "acme.atlassian.net",
      "api.stripe.com",
      "AWS account 123456789012",
      "github.com",
    ]);
    const stripe = ds.find((d) => d.key === "api.stripe.com");
    expect(stripe?.bindings.map((b) => b.name)).toEqual(["stripe", "stripe-staging"]);
    expect(stripe?.kinds).toEqual(["http"]);
    expect(domainOf(aws)).toEqual({ key: "aws:123456789012", label: "AWS account 123456789012" });
  });

  it("adds a secret to a domain at the same address and kind", () => {
    const [d] = domainsOf([bearer("1", "stripe", A)]);
    expect(domainFields(d!)).toEqual({ kind: "http", origin: "https://api.stripe.com" });
    const [g] = domainsOf([git]);
    expect(domainFields(g!)).toEqual({ kind: "git", host: "GitHub.com" });
  });

  it("names how each binding signs in", () => {
    expect(signInOf(bearer("1", "s", A))).toBe("Bearer token");
    expect(signInOf(jira)).toBe("Basic auth");
    expect(signInOf(git)).toBe("Clone and fetch");
  });

  it("counts a domain's calls once each, with the agents that made them in the last 7 days", () => {
    const now = 1_000_000;
    const names: Record<string, string> = { [A]: "STRIPE_KEY", [B]: "STRIPE_KEY", [U]: "JIRA_USER" };
    const r = (
      agent: string,
      name: string,
      at: number,
      host = "api.stripe.com",
      result: "Allowed" | "Blocked" = "Allowed",
    ) => ({ host, agent, name, at, result });
    const [d] = domainsOf([bearer("1", "stripe", A), bearer("2", "stripe-staging", B)]);
    const reqs = [
      r("ci", "STRIPE_KEY", now - 60),
      r("bot", "STRIPE_KEY", now - 120),
      r("old", "STRIPE_KEY", now - 8 * 86400),
      r("ci", "OTHER", now - 10),
      r("evil", "STRIPE_KEY", now - 5, "api.stripe.com", "Blocked"),
      r("ci", "STRIPE_KEY", now - 5, "pastebin.example"),
    ];
    expect(domainUsage(d!, (id) => names[id] ?? "", reqs, now)).toEqual({
      last: now - 60,
      week: 2,
      agents: ["bot", "ci"],
    });
    const [a] = domainsOf([aws]);
    expect(domainUsage(a!, () => "", reqs, now)).toBeNull();
  });
});

test("hosts on a private network are marked internal", () => {
  for (const h of [
    "10.1.2.3",
    "192.168.0.10:8443",
    "172.20.0.5",
    "gitlab",
    "vault.corp",
    "git.internal",
    "localhost",
    "[fd00::1]",
  ])
    expect(isInternalHost(h), h).toBe(true);
  for (const h of ["api.stripe.com", "8.8.8.8", "172.32.0.1", "gitlab.example.com"])
    expect(isInternalHost(h), h).toBe(false);
});

describe("domain icons", () => {
  test("a known service shows the mark the console carries, and a look-alike does not", () => {
    const mark = (host: string) => domainMark({ key: host, label: host });
    expect(mark("api.stripe.com")).toBe("stripe");
    expect(mark("*.GitHub.com")).toBe("github");
    expect(mark("gitlab.com:443")).toBe("gitlab");
    expect(mark("notstripe.com")).toBeUndefined();
    expect(mark("stripe.com.evil.test")).toBeUndefined();
    expect(domainMark({ key: "aws:123456789012", label: "AWS account 123456789012" })).toBeUndefined();
  });
  const at = (host: string) => ({ key: host, label: host });
  test("a public host name goes to Google's favicon service once the install turns that on", () => {
    expect(faviconUrl(at("api.stripe.com"), true)).toBe(
      "https://www.google.com/s2/favicons?domain=api.stripe.com&sz=32",
    );
    expect(faviconUrl(at("*.acme.io"), true)).toContain("domain=acme.io&");
    expect(faviconUrl(at("api.acme.io:8443"), true)).toContain("domain=api.acme.io&");
  });
  test("private names, addresses, AWS accounts and hosts with no address are never sent", () => {
    for (const host of ["vault.corp", "db.internal", "localhost", "jira", "10.0.0.4", "8.8.8.8", "[2001:db8::1]"])
      expect(faviconUrl(at(host), true), host).toBeNull();
    expect(faviconUrl({ key: "aws:123456789012", label: "AWS account 123456789012" }, true)).toBeNull();
    expect(faviconUrl({ key: "?:No address", label: "No address" }, true)).toBeNull();
  });
  test("nothing is sent unless the install turns favicons on", () => {
    expect(faviconUrl(at("api.stripe.com"), false)).toBeNull();
  });
});

describe("domain search and filters", () => {
  const S1 = "0190a3b4-dddd-7222-8333-444455556666";
  const d = domainsOf([
    {
      id: "s",
      kind: "http",
      name: "stripe",
      source: "first_use",
      spec: { secret_id: S1, origin: "https://api.stripe.com", header: "Authorization", template: "Bearer {secret}" },
    },
  ])[0]!;
  const name = (id: string) => (id === S1 ? "STRIPE_SECRET_KEY" : "");
  test("search finds a domain by its host or a secret's name", () => {
    expect(domainMatches(d, "", {}, name)).toBe(true);
    expect(domainMatches(d, " Stripe.com ", {}, name)).toBe(true);
    expect(domainMatches(d, "secret_key", {}, name)).toBe(true);
    expect(domainMatches(d, "openai", {}, name)).toBe(false);
  });
  test("Type and Source keep only the picked ones", () => {
    expect(domainMatches(d, "", { type: ["HTTP API"] }, name)).toBe(true);
    expect(domainMatches(d, "", { type: ["Git"] }, name)).toBe(false);
    expect(domainMatches(d, "", { source: [sourceLabel("first_use")] }, name)).toBe(true);
    expect(domainMatches(d, "", { source: [sourceLabel("manual")] }, name)).toBe(false);
  });
});

const HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBhosthosthosthosthosthosthosthosthosthost";
const LOGIN_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICloginloginloginloginloginloginloginlogi";
const RSA_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDx==";

test("a server's key is found in each way people have it", () => {
  for (const pasted of [
    HOST_KEY,
    `${HOST_KEY} root@web-1\n`,
    `[web-1.example.com]:2222 ${HOST_KEY}`,
    `# web-1:22 SSH-2.0-OpenSSH_9.6\nweb-1 ${RSA_KEY}\nweb-1 ${HOST_KEY}\n`,
  ])
    expect(publicKeyIn(pasted)).toBe(HOST_KEY);
  expect(publicKeyIn(RSA_KEY)).toBe(RSA_KEY);
  for (const wrong of ["", "ssh-ed25519", "ssh-dss AAAAB3Nz", "SHA256:abc"]) expect(publicKeyIn(wrong)).toBeNull();
});

test("an SSH server's fields go to the API and back, and each wrong one says so", () => {
  const f = {
    ...blankFields("sec_1"),
    kind: "ssh" as const,
    name: "web-1",
    host: " Web-1.example.com ",
    port: "2222",
    login: "deploy",
    hostKey: `web-1 ${HOST_KEY}`,
    publicKey: LOGIN_KEY,
  };
  expect(problems(f)).toEqual({});
  const spec = {
    secret_id: "sec_1",
    host: "web-1.example.com",
    port: 2222,
    user: "deploy",
    host_key: HOST_KEY,
    public_key: LOGIN_KEY,
  };
  expect(specOf(f)).toEqual(spec);
  const b = { id: "b", kind: "ssh" as const, name: "web-1", spec };
  expect(specOf(fieldsOf(b))).toEqual(spec);
  expect(targetOf(b)).toBe("deploy@web-1.example.com:2222");
  expect(usageOf(b)).toBe("Logs in as deploy, port 2222");
  expect(domainOf(b).label).toBe("web-1.example.com");

  const wrong = { host: "root@web-1", port: "70000", login: "-l root", hostKey: "x", publicKey: RSA_KEY };
  expect(Object.keys(problems({ ...f, ...wrong })).sort()).toEqual(["host", "hostKey", "login", "port", "publicKey"]);
  // The API's own rules: what it saved can be edited, and what it refuses is said here.
  expect(problems({ ...f, login: "deploy@corp.example" })).toEqual({});
  for (const host of ["web_1", "web..example.com", "web-.example.com", "web.", `${"a".repeat(64)}.com`])
    expect(Object.keys(problems({ ...f, host })), host).toEqual(["host"]);
  const secret = "-----BEGIN OPENSSH PRIVATE KEY-----";
  expect(problems({ ...f, hostKey: secret }).hostKey).toContain("private key");
});

test("a database's fields go to the API and back, and each wrong one says so", () => {
  const f = {
    ...blankFields("sec_1"),
    kind: "pg" as const,
    name: "shop",
    host: " DB.example.com ",
    port: "6432",
    login: "agent_read",
    database: "shop",
  };
  expect(problems(f)).toEqual({});
  const spec = {
    secret_id: "sec_1",
    host: "db.example.com",
    port: 6432,
    user: "agent_read",
    database: "shop",
    tls: "verify-full",
    read_only: true,
  };
  expect(specOf(f)).toEqual(spec);
  const b = { id: "b", kind: "pg" as const, name: "shop", spec };
  expect(specOf(fieldsOf(b))).toEqual(spec);
  const open = { ...b, spec: { ...spec, tls: "require", read_only: false } };
  expect(specOf(fieldsOf(open))).toEqual(open.spec);
  expect(targetOf(b)).toBe("agent_read@db.example.com:6432/shop");
  expect([usageOf(b), usageOf(open)]).toEqual(["shop as agent_read, read only", "shop as agent_read, read and write"]);
  expect(domainOf(b).label).toBe("db.example.com");
  const wrong = { host: "db/shop", port: "0", login: " ", database: "a\nb" };
  expect(Object.keys(problems({ ...f, ...wrong })).sort()).toEqual(["database", "host", "login", "port"]);
});

test("a connection URL is taken apart, and anything else is refused", () => {
  expect(fromDatabaseUrl("postgres://app:p%40ss@db.example.com/shop")).toEqual({
    fields: { host: "db.example.com", port: "5432", login: "app", database: "shop" },
    password: "p@ss",
  });
  expect(fromDatabaseUrl("postgresql://app@db:443")?.fields).toMatchObject({ port: "443", database: "app" });
  for (const wrong of ["", "db.example.com", "mysql://a:b@c/d", "postgres://", "postgres://a:%zz@db/x"])
    expect(fromDatabaseUrl(wrong), wrong).toBeNull();
});
