// Every component, through its demo on this site: it renders, and axe finds no accessibility violation in it.
// One file covers the whole kit, so a new component is tested the moment it has a page.
import { cleanup, render } from "@testing-library/react";
import axe from "axe-core";
import { afterEach, expect, test } from "vitest";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { TooltipProvider } from "@locksmith-hq/ui/tooltip";
import { DEMOS } from "./demos";

afterEach(cleanup);

// jsdom has no layout, so the rules that need one cannot run; region is about whole pages, not fragments.
const RULES = { "color-contrast": { enabled: false }, region: { enabled: false } };

test.each(Object.keys(DEMOS))("%s renders with no accessibility violations", async (name) => {
  // The app wraps its root in one TooltipProvider, as the site does.
  const { container } = render(<TooltipProvider>{DEMOS[name][1]}</TooltipProvider>);
  expect(container.firstChild).not.toBeNull();
  const { violations } = await axe.run(container, { rules: RULES });
  expect(violations.map((v) => `${v.id}: ${v.help} (${v.nodes[0]?.html.slice(0, 120)})`)).toEqual([]);
});

// Page tabs are links, not Radix tabs: a named nav, no tab roles (no panel to point at), the open one is the page.
test("page-tabs is a nav of links with the open one marked as the current page", () => {
  const { getByRole, queryAllByRole } = render(DEMOS["page-tabs"][1]);
  expect(getByRole("navigation", { name: "Access" })).toBeTruthy();
  expect(queryAllByRole("tab")).toEqual([]);
  const links = queryAllByRole("link");
  expect(links.map((a) => a.getAttribute("aria-current"))).toEqual([null, "page", null]);
  expect(links[1]?.getAttribute("data-state")).toBe("active");
});

// The icon is an extra: it is hidden from screen readers and the window keeps the name its title gives it.
test("a header's icon does not change the dialog's name, and a dangerous confirmation warns by itself", () => {
  const { getByRole, rerender } = render(
    <ConfirmDialog open danger title="Delete payments?" onClose={() => {}} onConfirm={() => {}} />,
  );
  const icon = () => document.querySelector('[data-slot="header-icon"]');
  expect(getByRole("alertdialog", { name: "Delete payments?" })).toBeTruthy();
  expect(icon()?.getAttribute("data-tone")).toBe("danger");
  expect(icon()?.getAttribute("aria-hidden")).toBe("true");
  rerender(<ConfirmDialog open title="Pause deploy-bot?" onClose={() => {}} onConfirm={() => {}} />);
  expect(getByRole("alertdialog", { name: "Pause deploy-bot?" })).toBeTruthy();
  expect(icon()).toBeNull();
});
