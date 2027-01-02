import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import * as seed from "./data";
import { paid, registerPaid } from "./paid";
import { goTo, openConsole, page, pickAction, rowOf } from "./test-console";

test.each([
  ["#/home", /Acme home/],
  ["#/projects", /^Projects/],
  ["#/environments", /^Environments/],
  ["#/integrations", /^Integrations/],
  ["#/sharing", /^Secret sharing/],
  ["#/sm/overview", /^Secrets/],
  ["#/sm/activity", /^Secrets/],
  ["#/activity", /^Activity/],
  ["#/settings/general", /^Settings/],
  ["#/account", /^User settings/],
  ["#/upgrade", /^Upgrade/],
  ["#/access/sessions", /^Sessions/],
  ["#/access/grants", /^Grants/],
  ["#/access/settings", /^Policies/],
  ["#/access/approvals", /^Agents/],
  ["#/app/broker", /^Resources/],
])("%s opens the page of that name", async (at, title) => {
  await openConsole(at);
  expect((await page().findAllByRole("heading", { name: title }))[0]).toBeInTheDocument();
});

test.each(["#/nope", "#/projects/acme-api/nope", "#/app/nope", "#/billing"])(
  "%s says the page is not there",
  async (at) => {
    const { user } = await openConsole(at);
    expect(await page().findByText("Page not found")).toBeInTheDocument();
    await user.click(page().getByRole("link", { name: "Back to home" }));
    expect(location.hash).toBe("#/home");
  },
);

test.each([
  ["secrets", "secrets-lobby/made", "#/sm/made", "#/sm/overview"],
  ["access", "access/made", "#/access/made", "#/access/sessions"],
  ["scan", "scan/made", "#/app/scan/made", "#/app/scan/overview"],
  ["workspace", "hub/made", "#/made", "#/members"],
])("a page a paid build adds to %s opens from its menu", async (product, key, href, from) => {
  paid.pages[key] = () => <p>The made page</p>;
  paid.menu = [{ product, id: "made", label: "Made", icon: "doc", tabs: [["made", "All made"]] }];
  try {
    const { user } = await openConsole(from);
    const link = screen.getAllByRole("link", { name: "Made" }).find((l) => l.getAttribute("href") === href);
    await user.click(link!);
    expect(await page().findByText("The made page")).toBeInTheDocument();
  } finally {
    delete paid.pages[key];
    delete paid.menu;
  }
});

test("a paid build's button stands in the top bar before the announcements", async () => {
  registerPaid({ topBar: [() => <button type="button">Made</button>] });
  try {
    await openConsole("#/home");
    const made = screen.getByRole("button", { name: "Made" });
    expect(made.nextElementSibling).toBe(screen.getByRole("button", { name: /^Announcements/ }));
  } finally {
    delete paid.topBar;
  }
});

test("the folded sidebar is remembered", async () => {
  const first = await openConsole("#/home");
  await first.user.click(screen.getByRole("button", { name: /sidebar/i }));
  expect(localStorage.getItem("locksmith.console.folded")).toBe("1");
  first.unmount();
  const again = await openConsole("#/home");
  expect(document.querySelector("[data-folded]")).not.toBeNull();
  await again.user.click(screen.getByRole("button", { name: /sidebar/i }));
  expect(localStorage.getItem("locksmith.console.folded")).toBe("0");
});

test("a sidebar menu folds and unfolds by its chevron, on the same page", async () => {
  const { user } = await openConsole("#/sm/overview");
  const nav = within(screen.getByRole("navigation", { name: "Console" }));
  const secrets = nav.getByRole("button", { name: "Secret Management pages" });
  const agents = nav.getByRole("button", { name: "Agent Gateway pages" });
  expect(secrets).toHaveAttribute("aria-expanded", "true");

  await user.click(secrets);
  expect(secrets).toHaveAttribute("aria-expanded", "false");
  await waitFor(() => expect(nav.queryByRole("link", { name: "Overview" })).toBeNull());

  // Another menu's chevron shows its pages without going there, and one menu is open at a time.
  await user.click(secrets);
  await user.click(agents);
  expect(agents).toHaveAttribute("aria-expanded", "true");
  expect(secrets).toHaveAttribute("aria-expanded", "false");
  expect(location.hash).toBe("#/sm/overview");

  // Opening a page of another product unfolds that product.
  await user.click(agents);
  await goTo("#/access/sessions");
  await waitFor(() => expect(agents).toHaveAttribute("aria-expanded", "true"));
});

test("the phone menu opens the same pages and closes on the way", async () => {
  const { user } = await openConsole("#/home");
  await user.click(screen.getByRole("button", { name: "Menu" }));
  const menu = await screen.findByRole("dialog", { name: "Menu" });
  await user.click(within(menu).getByRole("link", { name: "Projects" }));
  await goTo("#/projects");
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Menu" })).toBeNull());
});

test("a new workspace is made, named and opened", async () => {
  const { user } = await openConsole("#/welcome");
  const create = page().getByRole("button", { name: "Create workspace" });
  expect(create).toBeDisabled();
  await user.type(page().getByLabelText("Workspace name"), " Side project ");
  await user.click(create);
  expect(await page().findByRole("heading", { name: "Side project home" })).toBeInTheDocument();
  expect(seed.workspaces.at(-1)?.name).toBe("Side project");
});

test("another workspace asks to sign in first", async () => {
  const { user } = await openConsole("#/switch/1");
  const name = seed.workspaces[1]!.name;
  await user.click(page().getByRole("button", { name: `Sign in to ${name}` }));
  expect(await page().findByRole("heading", { name: `${name} home` })).toBeInTheDocument();
  await goTo("#/switch/99");
  expect(page().getByText("There is no such workspace")).toBeInTheDocument();
});

test("a connection is removed only after naming what stops", async () => {
  const { user } = await openConsole("#/integrations");
  const row = page().getByText("Production account").closest("li")!;
  await pickAction(user, within(row).getByRole("button", { name: /Actions/ }), "Remove");
  const ask = await screen.findByRole("alertdialog");
  expect(ask.textContent).toContain("1 target in Agent Gateway");
  await user.click(within(ask).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(page().queryByText("Production account")).toBeNull());
  await user.click(page().getByRole("radio", { name: /^Databases/ }));
  expect(page().queryByText(/GitHub organization/)).toBeNull();
});

test("the open console has no billing page and no link to one; a build that brings the page gets both", async () => {
  const link = () => document.querySelector('a[href="#/billing"]');
  await openConsole("#/members");
  expect(link()).toBeNull();
  cleanup();
  registerPaid({ billing: () => <h1>The bill</h1> });
  try {
    await openConsole("#/billing");
    expect(page().getByRole("heading", { name: "The bill" })).toBeInTheDocument();
    expect(link()).not.toBeNull();
    // Every "Upgrade" link leads there too, since that page has the prices.
    location.hash = "#/upgrade";
    await waitFor(() => expect(location.hash).toBe("#/upgrade"));
    expect(await page().findByRole("heading", { name: "The bill" })).toBeInTheDocument();
    cleanup();
    await openConsole("#/upgrade");
    expect(page().getByRole("heading", { name: "The bill" })).toBeInTheDocument();
  } finally {
    delete paid.billing;
  }
});

test("a user who may not see billing gets the upgrade page, never the bill", async () => {
  registerPaid({ billing: () => <h1>The bill</h1> });
  try {
    const { user } = await openConsole("#/members");
    await pickAction(user, within(rowOf("lea@")).getByRole("button", { name: /Actions for/ }), "Preview as Lea");
    await goTo("#/upgrade");
    expect(await page().findByRole("heading", { name: "Upgrade" })).toBeInTheDocument();
    expect(page().queryByRole("heading", { name: "The bill" })).toBeNull();
  } finally {
    delete paid.billing;
  }
});
