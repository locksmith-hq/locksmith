import { describe, expect, it } from "vitest";
import { AwsSpec, GitSpec, HttpSpec, McpSpec, NewGatewayBinding } from "./gateway-bindings.schemas.js";

// The API's rules mirror the gateway's (config.rs, git.rs, aws_policy.rs), stricter where the shared gateway is.
const S = "0190a3b4-1111-7222-8333-444455556666";
const ok = (schema: { safeParse: (v: unknown) => { success: boolean } }, v: unknown) =>
  expect(schema.safeParse(v).success).toBe(true);
const bad = (schema: { safeParse: (v: unknown) => { success: boolean } }, v: unknown) =>
  expect(schema.safeParse(v).success).toBe(false);

describe("binding specs", () => {
  const http = {
    secret_id: S,
    origin: "https://api.example.com",
    header: "Authorization",
    template: "Bearer {secret}",
  };

  it("takes an https origin with a port and refuses http, a path, credentials, a wildcard and private-host flags", () => {
    ok(HttpSpec, http);
    ok(HttpSpec, { ...http, origin: "https://api.example.com:8443" });
    bad(HttpSpec, { ...http, origin: "http://api.example.com" });
    bad(HttpSpec, { ...http, origin: "https://api.example.com/v1" });
    bad(HttpSpec, { ...http, origin: "https://user:pw@api.example.com" });
    bad(HttpSpec, { ...http, origin: "https://api.example.com?x=1" });
    bad(HttpSpec, { ...http, origin: "https://*.example.com" });
    bad(HttpSpec, { ...http, allow_private_hosts: false });
    bad(HttpSpec, { ...http, secret_id: "nope" });
  });

  it("needs exactly one {secret} in a template, with no control character, and a plain header name", () => {
    bad(HttpSpec, { ...http, template: "Bearer" });
    bad(HttpSpec, { ...http, template: "{secret}:{secret}" });
    bad(HttpSpec, { ...http, template: "Bearer {secret}\r\nX-Evil: 1" });
    bad(HttpSpec, { ...http, header: "X Token" });
    bad(HttpSpec, { ...http, header: "" });
  });

  it("checks Git hosts, repository prefixes and services, and never offers plain http", () => {
    const git = { secret_id: S, host: "github.com", repo_prefix: "acme/app", services: ["fetch"] };
    ok(GitSpec, git);
    ok(GitSpec, { ...git, repo_prefix: "acme", port: 8443, version: 2 });
    bad(GitSpec, { ...git, host: "GitHub.com" });
    bad(GitSpec, { ...git, host: "github.com:443" });
    bad(GitSpec, { ...git, repo_prefix: "acme/app/extra" });
    bad(GitSpec, { ...git, repo_prefix: "../app" });
    bad(GitSpec, { ...git, services: [] });
    bad(GitSpec, { ...git, services: ["fetch", "fetch"] });
    bad(GitSpec, { ...git, plain_http: true });
    bad(GitSpec, { ...git, port: 0 });
  });

  it("checks AWS role ARNs, regions, external ids and the duration bounds", () => {
    const aws = { secret_id: S, role_arn: "arn:aws:iam::123456789012:role/path/deploy", region: "eu-west-1" };
    ok(AwsSpec, aws);
    ok(AwsSpec, { ...aws, role_arn: "arn:aws-us-gov:iam::123456789012:role/x", max_duration_secs: 3600, vend: true });
    bad(AwsSpec, { ...aws, role_arn: "arn:aws:iam::12345:role/x" });
    bad(AwsSpec, { ...aws, role_arn: "arn:aws:iam::123456789012:user/x" });
    bad(AwsSpec, { ...aws, region: "useast1" });
    bad(AwsSpec, { ...aws, max_duration_secs: 899 });
    bad(AwsSpec, { ...aws, external_id: "x" });
  });

  it("checks MCP upstream URLs and tool rules", () => {
    const mcp = {
      url: "https://mcp.example.com/mcp",
      secret_id: S,
      header: "Authorization",
      template: "Bearer {secret}",
    };
    ok(McpSpec, mcp);
    ok(McpSpec, { ...mcp, default: "deny", tools: { "issues.list": "allow", create_issue: "hold" } });
    bad(McpSpec, { ...mcp, url: "http://mcp.example.com/mcp" });
    bad(McpSpec, { ...mcp, url: "https://mcp.example.com/mcp?token=1" });
    bad(McpSpec, { ...mcp, tools: { "bad name": "allow" } });
    bad(McpSpec, { ...mcp, default: "maybe" });
    bad(McpSpec, { ...mcp, name: "x" });
  });

  it("names a binding like an MCP upstream path segment and refuses an unknown kind", () => {
    ok(NewGatewayBinding, { kind: "http", name: "stripe-1", spec: http });
    bad(NewGatewayBinding, { kind: "http", name: "Stripe", spec: http });
    bad(NewGatewayBinding, { kind: "http", name: "-x", spec: http });
    bad(NewGatewayBinding, { kind: "http", name: "a".repeat(33), spec: http });
    bad(NewGatewayBinding, { kind: "pg", name: "db", spec: http });
    bad(NewGatewayBinding, { kind: "http", name: "x", spec: http, extra: 1 });
  });
});
