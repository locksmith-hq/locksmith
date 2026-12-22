import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { Head, UnderTabs } from "./kit";

test("a header shows the title, then its tools, then its actions, and no description", () => {
  const { container } = render(
    <Head title="Bindings" tools={<input aria-label="Search" />}>
      <button type="button">Add</button>
    </Head>,
  );
  const head = container.querySelector("[data-slot=page-header]")!;
  expect(screen.getByRole("heading", { level: 1, name: "Bindings" })).toBeTruthy();
  expect([...head.children].map((c) => c.textContent || c.querySelector("input")?.getAttribute("aria-label"))).toEqual([
    "Bindings",
    "Search",
    "Add",
  ]);
  expect(head.querySelector(".ls-lede")).toBeNull();
});

test("under a tab of the same name the header drops its title and keeps the tools and actions", () => {
  const { container } = render(
    <UnderTabs.Provider value={["Secrets", "History"]}>
      <Head title="Secrets" tools={<input aria-label="Environment" />}>
        <button type="button">Add secret</button>
      </Head>
    </UnderTabs.Provider>,
  );
  expect(screen.queryByRole("heading")).toBeNull();
  const head = container.querySelector("[data-slot=page-header]")!;
  expect(head.getAttribute("data-level")).toBe("2");
  expect(head.querySelector(".ls-head-tools input")?.getAttribute("aria-label")).toBe("Environment");
  expect(head.querySelector("[data-tour=actions]")?.textContent).toBe("Add secret");
});
