import { expect, test } from "vitest";
import { navModel, type NavInput } from "./nav";
import { products, spaces } from "./data";
import { matchScore, searchEntries, valueOf } from "./page-search";

const nav = (over: Partial<NavInput> = {}) =>
  navModel({
    spaces,
    products: products.map((p) => ({ ...p, planned: !p.href })),
    project: "acme-api",
    projectAdmin: true,
    can: () => true,
    ...over,
  });
// The entries a search finds with the menu's own filter, best first.
const find = (word: string, over?: Partial<NavInput>, planned = true) =>
  searchEntries(nav(over), { planned })
    .map((e) => [matchScore(valueOf(e), word, e.keywords), e] as const)
    .filter(([s]) => s > 0)
    .sort((a, b) => b[0] - a[0])
    .map(([, e]) => [e.title, e.href]);

test("sso, scim, licence and kms each lead to their page or setting", () => {
  // Single sign-on and SCIM go by their old addresses, which open Authentication with their card in view.
  expect(find("sso")).toEqual([["Single sign-on (SSO)", "#/settings/sso"]]);
  expect(find("scim")).toEqual([["SCIM provisioning", "#/settings/scim"]]);
  // Settings that sit on the page they act on are found there.
  expect(find("siem")).toEqual([["Audit streaming", "#/activity"]]);
  expect(find("restore")).toContainEqual(["Deleted projects", "#/projects"]);
  expect(find("refresh token")).toEqual([["Agent sign-in length", "#/access/settings"]]);
  expect(find("licence")).toEqual([["Plan and billing", "#/billing"]]);
  expect(find("kms").map(([, href]) => href)).toContain("#/app/keys/keys");
});

test("every sidebar page and tab is listed once", () => {
  const all = searchEntries(nav(), { planned: true });
  const pages = all.filter((e) => e.group === "Pages").map((e) => e.href);
  expect(new Set(pages).size).toBe(pages.length);
  expect(pages).toEqual(expect.arrayContaining(["#/home", "#/access/sessions", "#/access/activity", "#/members"]));
});

test("members see no workspace settings, and a self-hosted install no planned products", () => {
  const member = searchEntries(nav({ can: () => false, billing: false }), { planned: true });
  expect(member.filter((e) => e.group === "Settings")).toEqual([]);
  expect(find("kms", undefined, false)).toEqual([]);
});

test("deleting the workspace is found only by whoever may delete it", () => {
  const titles = (canDelete: boolean) => searchEntries(nav(), { planned: true, canDelete }).map((e) => e.title);
  expect(titles(true)).toContain("Delete workspace");
  expect(titles(false)).not.toContain("Delete workspace");
});

test("letters scattered through a word do not match", () => {
  expect(matchScore("Sessions · Agent Gateway", "sso")).toBe(0);
  expect(matchScore("Single sign-on · Administration / Settings / Single sign-on", "sign")).toBeGreaterThan(0);
  expect(matchScore("Grants · Agent Gateway", "agent grants")).toBeGreaterThan(0);
});

test("syncs lead to the Integrations tab of the project in scope, and to nothing with no project", () => {
  expect(find("syncs")).toContainEqual(["Integrations", "#/projects/acme-api/integrations"]);
  expect(find("syncs", { project: undefined }).map(([, href]) => href)).not.toContain(
    "#/projects/acme-api/integrations",
  );
});
