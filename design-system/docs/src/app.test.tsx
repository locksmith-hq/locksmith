// The kit's site: every component has a page that opens, the navigation finds it, and the demo can be frozen in a state.
import { act, fireEvent, screen, within } from "@testing-library/react";
import { afterAll, beforeAll, expect, test, vi } from "vitest";
import API from "./api.json";
import { DEMOS } from "./demos";

beforeAll(async () => {
  document.body.innerHTML = '<div id="root"></div>';
  window.scrollTo = vi.fn();
  Object.defineProperty(navigator, "clipboard", { value: { writeText: async () => {} } });
  await act(async () => void (await import("./app")));
});

const go = (hash: string) =>
  act(async () => {
    location.hash = hash;
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
// The site is one app that is never unmounted. Leave the last demo, so its timers stop, and let React finish what it
// has queued: work that runs after jsdom is gone fails the run with "window is not defined".
afterAll(async () => {
  await go("#/");
  await new Promise((done) => setTimeout(done, 50));
});
const nav = () => screen.getAllByRole("navigation", { name: "Components" })[0]!;
const camel = (name: string) => name.replace(/(^|-)(\w)/g, (_, _dash, c: string) => c.toUpperCase());

test("every component and foundation opens on a page of its own, with its demo and what it exports", async () => {
  const api = API as unknown as Record<string, { package: string }>;
  for (const name of new Set([...Object.keys(DEMOS), "type", "motion"])) {
    await go(`#/${name}`);
    const main = screen.getByRole("main", { hidden: true });
    expect(main.querySelector("h1")?.textContent, name).toBe(camel(name));
    expect(main.querySelector(".stage-body")?.childElementCount, name).toBeGreaterThan(0);
    expect(document.title).toBe(`${camel(name)} · Locksmith kit`);
    if (api[name]) expect(main.textContent).toContain(api[name].package);
  }
}, 60_000);

test("the filter finds a component from the keyboard, and says when none matches", async () => {
  await go("#/");
  fireEvent.keyDown(document.body, { key: "/" });
  const filter = within(nav()).getByRole("textbox", { name: "Filter components" });
  expect(document.activeElement).toBe(filter);
  fireEvent.change(filter, { target: { value: "daterange" } });
  expect(
    within(nav())
      .getAllByRole("link")
      .map((a) => a.textContent),
  ).toContain("DateRangePicker");
  expect(within(nav()).queryByRole("link", { name: "Button" })).toBeNull();
  fireEvent.change(filter, { target: { value: "zzz" } });
  expect(within(nav()).getByText("No components match “zzz”.")).toBeTruthy();
  fireEvent.change(filter, { target: { value: "" } });
});

test("a category folds, and stays as it was left", async () => {
  await go("#/");
  const fold = [...nav().querySelectorAll("details")].at(-1)!;
  const was = fold.open;
  fireEvent.click(fold.querySelector("summary")!);
  expect(fold.open).toBe(!was);
  fireEvent.click(fold.querySelector("summary")!);
  expect(fold.open).toBe(was);
  expect(JSON.parse(localStorage.getItem("ls-nav-open")!)).toBeInstanceOf(Array);
});

test("the site's theme is kept, and System hands it back to the computer", async () => {
  const pick = (name: string) => fireEvent.click(within(nav()).getByRole("radio", { name }));
  pick("Dark");
  expect([document.documentElement.dataset.theme, localStorage.getItem("ls-theme")]).toEqual(["dark", "Dark"]);
  pick("System");
  expect(document.documentElement.dataset.theme).toBeUndefined();
});

test("a demo can be frozen in a state and shown in the other theme", async () => {
  await go("#/button");
  const stage = screen.getByRole("region", { name: "Demo" });
  fireEvent.click(within(stage).getByRole("radio", { name: "Hover" }));
  expect(stage.querySelector(".stage-body")!.getAttribute("data-force")).toBe("hover");
  fireEvent.click(within(stage).getByRole("radio", { name: "Dark" }));
  expect(stage.dataset.theme).toBe("dark");
  fireEvent.click(within(stage).getByRole("radio", { name: "Live" }));
  expect(stage.querySelector(".stage-body")!.hasAttribute("data-force")).toBe(false);
});

test("an unknown address is the overview, and the gallery holds every demo", async () => {
  await go("#/no-such-thing");
  expect(document.title).toBe("Locksmith kit");
  expect(screen.getByRole("region", { name: "Example: the grants on one secret" })).toBeTruthy();
  await go("#/gallery");
  expect(document.querySelectorAll(".gallery > section")).toHaveLength(Object.keys(DEMOS).length);
}, 30_000);

// A demo is there to be tried: every control on it is pressed, and none may break the page.
test.each(["ideas", ...Object.keys(DEMOS)])(
  "%s survives every control on it being pressed",
  async (name) => {
    await go(`#/${name}`);
    const main = () => screen.getByRole("main", { hidden: true });
    const heading = main().querySelector("h1")!.textContent;
    const controls = [...main().querySelectorAll<HTMLElement>("button, summary, [role=tab], [role=switch]")].slice(
      0,
      60,
    );
    for (const control of controls) {
      if (!control.isConnected) continue;
      await act(async () => {
        control.focus();
        fireEvent.click(control);
      });
    }
    expect(main().querySelector("h1")!.textContent).toBe(heading);
  },
  30_000,
);
