// The pricing page: what a visitor reads and can switch on it, and the rules its words keep.
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it } from "vitest";
import { COMPARE, PLAN_NAMES, PLANS } from "./plans";
import { Pricing } from "./sections/Pricing";
import { stubFrames } from "./test-canvas";

beforeEach(() => void stubFrames());
const column = (name: string) => screen.getByRole("heading", { level: 2, name }).closest("li")!;

it("Free costs nothing, and every paid plan says Soon where its price would be", () => {
  const { container } = render(<Pricing />);
  expect(column("Free")).toHaveTextContent("$0up to 3 usersNo credit card required");
  for (const name of ["Team", "Business", "Enterprise"]) expect(within(column(name)).getByText("Soon")).toBeVisible();
  expect(container.textContent!.match(/\$\d+/g)).toEqual(["$0"]);
});

it("until the cloud opens, every plan's button leads to the waiting list, and the open core can be installed", () => {
  render(<Pricing />);
  expect(screen.getByText(/Locksmith Cloud is in development/)).toBeInTheDocument();
  for (const n of PLAN_NAMES)
    expect(within(column(n)).getByRole("link", { name: "Join the waiting list" })).toHaveAttribute("href", "#join");
  expect(screen.getByRole("link", { name: /Install the beta/ })).toHaveAttribute(
    "href",
    expect.stringContaining("self-hosting/quick-start"),
  );
});

it("the table compares the four plans, and a phone picks the one to read", async () => {
  render(<Pricing />);
  const table = screen.getByRole("table", { name: "Compare plans" });
  const row = (name: RegExp) => within(table).getByRole("row", { name });
  const cells = (name: RegExp) =>
    within(row(name))
      .getAllByRole("cell")
      .map((c) => c.textContent);
  expect(cells(/^SCIM provisioning/)).toEqual(["Not included", "Not included", "Included", "Included"]);
  expect(cells(/^Single sign-on/)).toEqual(["Not included", "1 connection", "3 connections", "Unlimited"]);
  const shown = () => [
    ...new Set([...table.querySelectorAll("td[data-shown]")].map((c) => c.getAttribute("data-plan"))),
  ];
  expect(shown()).toEqual(["Team"]);
  await userEvent.click(within(screen.getByLabelText("Plan to show")).getByText("Enterprise"));
  expect(shown()).toEqual(["Enterprise"]);
});

it("a column and the table say the same numbers", () => {
  const value = (name: string) => COMPARE.flatMap((g) => g.rows).find((r) => r.name === name)!.cells;
  PLANS.forEach((p, i) => {
    const fact = (name: string) => p.facts.find(([n]) => n === name)![1];
    expect(value("Users")[i]).toBe(fact("Users"));
    expect(value("AI agents")[i]).toBe(fact("Agents"));
    expect(value("Projects")[i]).toBe(fact("Projects"));
    expect(value("Environments per project")[i]).toBe(fact("Environments").replace(" per project", ""));
    expect(value("Gateway requests per month")[i]).toBe(fact("Requests / month"));
    expect(value("Audit log retention")[i]).toBe(fact("Audit retention"));
  });
});
