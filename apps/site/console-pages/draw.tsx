// Draws the console on its sample data and saves the page's HTML, one file for each screen of the home page's
// Walkthrough. build.mjs runs it in Vitest, whose jsdom is the browser; it is not a test.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { SCREENS } from "../src/screens";

// "ago" labels and times count from here, so drawing again changes only what changed in the console.
vi.hoisted(() => vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-31T15:00:00Z") }));

const out = process.env.CONSOLE_PAGES_OUT!;
mkdirSync(out, { recursive: true });
localStorage.setItem("locksmith.console.onboarding", '{"Acme":"off"}'); // no setup guide over the page

/** The console's address of each screen. */
const ADDRESS: Record<(typeof SCREENS)[number], string> = {
  sessions: "#/access/sessions",
  secrets: "#/secrets/acme-api/secrets",
  grants: "#/access/grants",
  approvals: "#/approvals",
  activity: "#/access/activity",
};

it.each(SCREENS)("%s", async (name) => {
  const { openConsole } = await import("../../web/src/console/test-console");
  await openConsole(ADDRESS[name]);
  if (name === "secrets") {
    // The project opens on development; production holds the secrets the other screens speak of.
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    const named = (selector: string, text: string) =>
      [...document.querySelectorAll<HTMLElement>(selector)].find((e) => e.textContent?.includes(text))!;
    await user.click(named("main button", "development"));
    await user.click(named("[role=option], [role=menuitem], [role=menuitemradio]", "production"));
    expect(document.querySelector("main")).toHaveTextContent("STRIPE_SECRET_KEY");
  }
  await new Promise((done) => setTimeout(done, 500)); // what a page adds after its first paint
  // The badge of the sample workspace's plan: not something to advertise on the home page.
  for (const badge of document.querySelectorAll("aside [data-slot=badge].tier")) badge.remove();
  writeFileSync(join(out, `${name}.html`), document.body.innerHTML);
  cleanup();
});
