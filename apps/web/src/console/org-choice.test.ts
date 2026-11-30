import { afterEach, expect, test, vi } from "vitest";
import { chooseOrg, chosenOrg } from "./org-choice";

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

test("the chosen org is remembered and can be forgotten", () => {
  expect(chosenOrg()).toBeUndefined();
  chooseOrg("o2");
  expect(chosenOrg()).toBe("o2");
  chooseOrg();
  expect(chosenOrg()).toBeUndefined();
});

test("blocked storage means no choice, never an error", () => {
  const blocked = {
    getItem: () => {
      throw new Error("blocked");
    },
    setItem: () => {
      throw new Error("blocked");
    },
    removeItem: () => {
      throw new Error("blocked");
    },
  };
  vi.stubGlobal("localStorage", blocked);
  expect(chosenOrg()).toBeUndefined();
  expect(() => chooseOrg("o2")).not.toThrow();
  expect(() => chooseOrg()).not.toThrow();
});
