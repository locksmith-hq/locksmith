import { readFileSync } from "node:fs";
import { afterEach, expect, test } from "vitest";
import * as seed from "./data";
import { paid, registerPaid } from "./paid";
import { can, managesProject, opensPaid, setManagedProjects, setPermissions } from "./permissions";

afterEach(() => {
  setPermissions(null);
  setManagedProjects(null);
  delete paid.needs;
});

test("the API's answer decides, whatever the built-in role is", () => {
  // The sample's viewer is an owner.
  expect(can("audit.view")).toBe(true);
  setPermissions(["members.view"]);
  expect(can("members.view")).toBe(true);
  expect(can("audit.view")).toBe(false);
  setPermissions([]);
  expect(can("members.view")).toBe(false);
});

test("without an answer the built-in role decides", () => {
  const as = (role: string) => ({ ...seed.members[0]!, role });
  expect(can("policies.manage", as("Owner"))).toBe(true);
  expect(can("policies.manage", as("Admin"))).toBe(false);
  expect(can("members.roles", as("Admin"))).toBe(true);
  expect(can("members.view", as("Member"))).toBe(false);
  // The answer is about the viewer, never about another member the sample previews.
  setPermissions(["members.view"]);
  expect(can("members.view", as("Member"))).toBe(false);
});

test("every permission the console asks for is one the API has, and the owners' own match", () => {
  const lock = readFileSync("../../services/control-plane/authz.lock", "utf8");
  const holder = new Map([...lock.matchAll(/^([a-z_]+\.[a-z_]+) \((\w+)\)$/gm)].map((m) => [m[1]!, m[2]!]));
  expect(holder.size).toBeGreaterThan(20);
  const source = readFileSync("src/console/permissions.ts", "utf8");
  const type = source.slice(
    source.indexOf("export type PermissionKey"),
    source.indexOf(";", source.indexOf("export type")),
  );
  const asked = [...type.matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
  expect(asked.filter((k) => !holder.has(k))).toEqual([]);
  const admin = { ...seed.members[0]!, role: "Admin" };
  for (const [key, kind] of holder) expect([key, can(key, admin)]).toEqual([key, kind !== "OwnerOnly"]);
});

test("a paid page opens for whoever holds the permission its build names, and is undecided when it names none", () => {
  setPermissions(["made.view"]);
  expect(opensPaid("settings/made")).toBeUndefined();
  registerPaid({ needs: { "settings/made": "made.view" } });
  registerPaid({ needs: { "settings/other": "other.view" } });
  expect(opensPaid("settings/made")).toBe(true);
  expect(opensPaid("settings/other")).toBe(false);
});

test("a member manages only the projects they are an admin of, an owner or admin all of them", () => {
  setPermissions([]);
  setManagedProjects(["shop"]);
  expect(managesProject("shop")).toBe(true);
  expect(managesProject("billing")).toBe(false);
  setPermissions(["projects.all"]);
  expect(managesProject("billing")).toBe(true);
});
