import { describe, expect, it } from "vitest";
import { REDACTED, scrubDeep, scrubText, stripUrl } from "./scrub";

// Secret-shaped test values are built at run time, so no secret scanner reads a key in this file.
const body = (n: number, c = "x") => c.repeat(n);
const fakes = {
  bearer: `Bearer ${body(30, "a")}`,
  basic: `Basic ${btoa("user:" + body(12, "p"))}`,
  jwt: ["eyJ" + body(20, "h"), "eyJ" + body(30, "p"), body(43, "s")].join("."),
  pem: ["-----BEGIN PRIVATE KEY-----", body(64, "M"), body(64, "N"), "-----END PRIVATE KEY-----"].join("\n"),
  akia: "AKIA" + body(16, "Z"),
  asia: "ASIA" + body(16, "Q"),
  ghp: "ghp_" + body(36, "g"),
  githubPat: "github_pat_" + body(60, "G"),
  slack: "xoxb-" + body(12, "1") + "-" + body(24, "s"),
  stripe: "sk_live_" + body(24, "k"),
  restricted: "rk_test_" + body(24, "r"),
  anthropic: "sk-ant-" + body(40, "a"),
  enrollment: "lse_" + body(32, "e"),
  workload: "lsw_" + body(22, "w"),
  proxy: "lsk_" + body(32, "p"),
  shortLived: "lsst_" + body(32, "t"),
  authCode: "lsac_" + body(40, "c"),
  cluster: "lskc_" + body(43, "k"),
  userKey: "lsuk_" + body(71, "u"),
  serviceKey: "lssk_" + body(71, "s"),
};

describe("scrubText", () => {
  it.each(Object.entries(fakes))("replaces a %s", (_name, secret) => {
    const out = scrubText(`request failed with ${secret} attached`);
    expect(out).not.toContain(secret);
    expect(out).toContain(REDACTED);
    expect(out.startsWith("request failed with ")).toBe(true);
  });

  it("keeps the auth scheme and the label of a labelled secret", () => {
    expect(scrubText(fakes.bearer)).toBe(`Bearer ${REDACTED}`);
    expect(scrubText(`password=${body(10, "h")}`)).toBe(`password=${REDACTED}`);
    expect(scrubText(`{"token": "${body(20, "t")}"}`)).toBe(`{"token": "${REDACTED}"}`);
    expect(scrubText(`aws_secret_access_key = ${body(40, "S")}`)).toBe(`aws_secret_access_key = ${REDACTED}`);
  });

  it("leaves ordinary text, ids and trace ids alone", () => {
    for (const plain of [
      "Basic information about your plan",
      "Token expired, sign in again",
      "Could not load sec_01HZX5 in prod",
      "trace 4bf92f3577b34da6a3ce929d0e0e4736 span 00f067aa0ba902b7",
      "session 3b241101-e2bb-4255-8caf-4136c566a962",
      "task-runner renamed",
    ])
      expect(scrubText(plain)).toBe(plain);
  });

  it("drops the query, fragment and userinfo of URLs in text", () => {
    expect(scrubText("GET https://app.example/console?code=abc&state=xyz failed")).toBe(
      "GET https://app.example/console failed",
    );
    expect(scrubText("open https://app.example/#/s/" + body(43, "K") + " now")).toBe("open https://app.example/ now");
    expect(scrubText("https://user:pw@db.example/x")).toBe("https://db.example/x");
    expect(scrubText("GET /v1/secrets?cursor=abc 500")).toBe("GET /v1/secrets 500");
  });

  it("replaces a console token route in a bare fragment", () => {
    for (const route of ["s", "reset", "invite", "setup"])
      expect(scrubText(`at #/${route}/${body(43, "k")}`)).toBe(`at #/${route}/${REDACTED}`);
    expect(scrubText("at #/home")).toBe("at #/home");
  });
});

describe("stripUrl", () => {
  it("keeps the origin and path only", () => {
    expect(stripUrl("https://app.example/connect?client_id=1&state=2#x")).toBe("https://app.example/connect");
    expect(stripUrl("/v1/orgs?x=1")).toBe("/v1/orgs");
    expect(stripUrl("#/s/" + body(43, "K"))).toBe("");
    expect(stripUrl("https://u:p@app.example/a")).toBe("https://app.example/a");
  });
});

describe("scrubDeep", () => {
  it("scrubs an event: URL fields, deny-listed fields, every string, and drops query fields", () => {
    const event = {
      message: `boom ${fakes.proxy}`,
      request: { url: "https://app.example/?ls_theme=dark#/s/" + body(43, "K"), query_string: "a=1" },
      breadcrumbs: [{ category: "navigation", data: { from: "/#/reset/abc", to: "/#/home?x=1" } }],
      extra: { accessToken: "abcdefghijkl", apiKey: "zzzzzzzzzzzz", count: 3, note: fakes.jwt },
      contexts: { trace: { trace_id: "4bf92f3577b34da6a3ce929d0e0e4736" } },
      tags: { "ls.session_id": "3b241101-e2bb-4255-8caf-4136c566a962" },
    };
    const out = scrubDeep(event);
    expect(JSON.stringify(out)).not.toMatch(/lsk_|eyJ|abcdefghijkl|zzzzzzzzzzzz|ls_theme|#\/s\/|query_string/);
    expect(out.request.url).toBe("https://app.example/");
    expect(out.breadcrumbs[0]!.data).toEqual({ from: "/", to: "/" });
    expect(out.extra.count).toBe(3);
    expect(out.contexts.trace.trace_id).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(out.tags["ls.session_id"]).toBe("3b241101-e2bb-4255-8caf-4136c566a962");
  });

  it("walks a cycle once", () => {
    const a: Record<string, unknown> = { s: fakes.ghp };
    a["self"] = a;
    expect(() => scrubDeep(a)).not.toThrow();
    expect(a["s"]).toBe(REDACTED);
  });

  it("has no depth limit: a secret 2,000 levels down is scrubbed", () => {
    let leaf: Record<string, unknown> = { text: `deep ${fakes.enrollment}`, href: "https://app.example/#/s/key" };
    const bottom = leaf;
    for (let i = 0; i < 1000; i++) leaf = { childNodes: [leaf] };
    scrubDeep(leaf);
    expect(bottom).toEqual({ text: `deep ${REDACTED}`, href: "https://app.example/" });
  });
});
