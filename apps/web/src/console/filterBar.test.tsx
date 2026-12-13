// The kit FilterBar's default: more than two filters collapse into one Filter button, fewer keep a button each.
import { FilterBar } from "@locksmith-hq/ui/filter-bar";
import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";

const f = (n: number) => Array.from({ length: n }, (_, i) => ({ key: `k${i}`, label: `F${i}`, options: ["a", "b"] }));

it("collapses more than two filters into one Filter button", () => {
  render(<FilterBar filters={f(3)} />);
  expect(screen.getByRole("button", { name: /^Filter/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "F0" })).toBeNull();
});

it("keeps a button per filter for two or fewer", () => {
  render(<FilterBar filters={f(2)} />);
  expect(screen.getByRole("button", { name: "F0" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "F1" })).toBeTruthy();
});

it("keeps a button per filter when collapsed is false", () => {
  render(<FilterBar filters={f(4)} collapsed={false} />);
  expect(screen.getByRole("button", { name: "F3" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Filter/ })).toBeNull();
});
