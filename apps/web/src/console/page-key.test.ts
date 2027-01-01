import { expect, test } from "vitest";
import { decodePart, pageKey, projectRoute } from "./page-key";

const key = (hash: string) => pageKey(hash.split("/").filter(Boolean));

test("switching environments on a project's first tab is not a new page", () => {
  // A project opened from its card has no tab in the address; the environment toggle then adds tab and env.
  expect(key("secrets/acme")).toBe(key("secrets/acme/secrets/dev"));
  expect(key("secrets/acme/secrets/dev")).toBe(key("secrets/acme/secrets/prod"));
  expect(key("secrets/acme/secrets")).toBe(key("secrets/acme/secrets/prod"));
});

test("another tab or another project is a new page", () => {
  expect(key("secrets/acme")).not.toBe(key("secrets/acme/history"));
  expect(key("secrets/acme")).not.toBe(key("secrets/other"));
  expect(key("secrets")).not.toBe(key("secrets/acme"));
});

test("Agent Gateway without a tab is its first tab", () => {
  expect(key("access")).toBe(key("access/sessions"));
  expect(key("access/sessions")).toBe(key("access/sessions/abc"));
  expect(key("access/sessions")).not.toBe(key("access/agents"));
});

test("pages with tabs of their own keep one key across tabs", () => {
  expect(key("members")).toBe(key("members/teams"));
  expect(key("environments/production")).toBe(key("environments/production/settings"));
  expect(key("environments/production")).not.toBe(key("environments/staging"));
});

test("a project named with a space opens from an encoded address", () => {
  expect(projectRoute(["secrets", "Web%20App", "secrets", "dev"])).toEqual(["secrets", "Web App", "secrets", "dev"]);
  expect(projectRoute(["projects", "Web%20App", "settings"])).toEqual(["projects", "Web App", "settings"]);
  expect(pageKey(projectRoute(["secrets", "Web%20App"]))).toBe(pageKey(["secrets", "Web App", "secrets"]));
});

test("old links by name keep working, and a public id opens its project", () => {
  const nameOf = (id: string) => (id === "prj_83nure423j33n" ? "Web App" : undefined);
  expect(projectRoute(["secrets", "acme"], nameOf)).toEqual(["secrets", "acme"]);
  expect(projectRoute(["secrets", "prj_83nure423j33n", "history"], nameOf)).toEqual(["secrets", "Web App", "history"]);
  // An id the workspace does not know stays as it is, so the page says there is no such project.
  expect(projectRoute(["projects", "prj_unknown", "settings"], nameOf)).toEqual([
    "projects",
    "prj_unknown",
    "settings",
  ]);
});

test("only project pages are rewritten, and a bad escape stays as typed", () => {
  expect(projectRoute(["access", "grants", "a%20b"])).toEqual(["access", "grants", "a%20b"]);
  expect(projectRoute(["projects", "new"])).toEqual(["projects", "new"]);
  expect(decodePart("100%")).toBe("100%");
});

test("the tabs of single sign-on and SCIM provisioning are one page each", () => {
  expect(key("settings/scim/logs")).toBe(key("settings/scim"));
  expect(key("settings/sso/access")).not.toBe(key("settings/scim/access"));
});
