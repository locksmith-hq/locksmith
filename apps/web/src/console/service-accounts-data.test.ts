import { expect, test } from "vitest";
import {
  NO_TRUST,
  readsProduction,
  setupLines,
  trustProblems,
  trustedName,
  trustedOf,
  trustedPlace,
  type Trusted,
} from "./service-accounts-data";

const github = { ...NO_TRUST, platform: "github" as const, repository: "acme/shop", repositoryId: "712345678" };

test("a trust for a repository alone is refused: anyone who can push a branch could sign in", () => {
  expect(trustProblems(github).environment).toMatch(/environment, a branch or both/);
  expect(trustProblems({ ...github, branch: "main" })).toEqual({});
  expect(trustProblems({ ...github, environment: "production" })).toEqual({});
});

test("a pattern, a missing number and a full ref are refused on their own field", () => {
  expect(Object.keys(trustProblems(NO_TRUST))).toEqual(["platform"]);
  expect(Object.keys(trustProblems({ ...NO_TRUST, platform: "github" })).sort()).toEqual([
    "environment",
    "repository",
    "repositoryId",
  ]);
  expect(trustProblems({ ...github, branch: "release/*" }).branch).toMatch(/without \*/);
  expect(trustProblems({ ...github, branch: "refs/heads/main" }).branch).toMatch(/such as main/);
  expect(trustProblems({ ...NO_TRUST, platform: "gitlab", projectId: "shop", branch: "main" })).toHaveProperty(
    "projectId",
  );
  expect(
    trustProblems({ ...NO_TRUST, platform: "gitlab", projectId: "12", branch: "main", issuer: "http://gitlab.test" }),
  ).toHaveProperty("issuer");
  const oidc = { ...NO_TRUST, platform: "oidc" as const };
  expect(Object.keys(trustProblems(oidc)).sort()).toEqual(["issuer", "subject"]);
  expect(trustProblems({ ...oidc, issuer: "https://oidc.example.com", subject: "job:*" })).toHaveProperty("subject");
});

test("a trust is sent trimmed, with nothing of another platform in it", () => {
  expect(trustedOf({ ...github, repository: " acme/shop ", branch: "main", issuer: "x" })).toEqual({
    platform: "github",
    repository: "acme/shop",
    repository_id: "712345678",
    environment: null,
    branch: "main",
  });
  expect(trustedOf({ ...NO_TRUST, platform: "gitlab", projectId: "12", environment: "prod" })).toEqual({
    platform: "gitlab",
    project_id: "12",
    issuer: null,
    environment: "prod",
    branch: null,
  });
});

test("a GitHub job outside an environment cannot read production", () => {
  expect(readsProduction(trustedOf({ ...github, branch: "main" }))).toBe(false);
  expect(readsProduction(trustedOf({ ...github, environment: "production" }))).toBe(true);
  expect(readsProduction({ platform: "gitlab", project_id: "12", branch: "main" })).toBe(true);
});

test("each kind of trust reads in one line", () => {
  const t: Trusted[] = [
    trustedOf({ ...github, environment: "production", branch: "main" }),
    { platform: "gitlab", project_id: "12", branch: "main" },
    { platform: "hcp_terraform", organization_id: "org-1", workspace_id: "ws-1", run_phase: "plan" },
    { platform: "oidc", issuer: "https://oidc.example.com", subject: "job:deploy" },
  ];
  expect(t.map((x) => [trustedName(x), trustedPlace(x)])).toEqual([
    ["acme/shop", "Environment production, Branch main"],
    ["Project 12", "Branch main"],
    ["ws-1 (plan)", "org-1"],
    ["job:deploy", "https://oidc.example.com"],
  ]);
});

test("the setup lines carry the trust and the address, and a name cannot break out of the command", () => {
  const url = "https://locksmith.example.com";
  const audience = `${url}/v1/oauth`;
  const lines = (trusted: Trusted, project = "shop") =>
    setupLines({ handle: "lst_1", audience, trusted }, { project, env: "production" }).text;
  const gh = lines(trustedOf({ ...github, environment: "prod: eu" }));
  expect(gh).toContain('environment: "prod: eu"');
  expect(gh).toContain("trust: lst_1");
  expect(gh).toContain(`control-plane-url: ${url}\n`);
  expect(gh).toContain("id-token: write");
  expect(gh).toContain("smith run --server --project shop --env production -- ./deploy.sh");
  expect(lines(trustedOf({ ...github, branch: "main" }))).not.toContain("environment:");
  expect(lines({ platform: "gitlab", project_id: "1", branch: "main" })).toContain(`aud: ${audience}`);
  expect(lines({ platform: "oidc", issuer: url, subject: "s" }, "a'; rm -rf /")).toContain(
    `--project 'a'\\''; rm -rf /'`,
  );
  expect(
    setupLines({ handle: "lst_1", audience, trusted: { platform: "oidc", issuer: url, subject: "s" } }, undefined).text,
  ).toContain("--project PROJECT --env ENVIRONMENT");
});
